package outboundgroup

import (
	"context"
	"fmt"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// #270 item 22: a capability/liveness/paced stamp far in the future (wall
// clock rolled back after it was written) must not read as fresh until the
// clock catches up. Within the skew tolerance it still counts.
func TestVanePRD_FutureStampsAreNotFresh(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	defer func() { _ = group.Close() }()
	now := clock.Now()
	lease := vaneMemberLease{name: "alpha", identity: alpha.identity}

	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
		lowerBoundBPS: 50_000_000, observedAt: now.Add(time.Hour),
	}
	group.racingRuntime.mu.Unlock()
	require.Empty(t, group.snapshotFreshCapabilities(now), "future capability is not fresh evidence")
	require.Empty(t, group.snapshotCapabilitiesForScoring(now), "future capability does not score")
	require.Zero(t, vaneProbeEvidenceFreshness(now, now.Add(time.Hour)))
	require.Equal(t, 1.0, vaneProbeEvidenceFreshness(now, now.Add(time.Minute)),
		"inside the skew tolerance the stamp still counts")

	flow := &vaneFlow{pacedAt: now.Add(time.Hour), pacedChecks: 1, limitedAt: now.Add(time.Hour)}
	require.False(t, flow.pacedVerifiedLocked(now), "future paced verdict does not vouch")
	require.False(t, flow.limitedVerdictActiveLocked(now), "future limited verdict does not gate")

	// Liveness: a future-stamped cached verdict must not be trusted; the
	// handshake runs again.
	var checks atomic.Int32
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
		checks.Add(1)
		return true
	}
	group.racingRuntime.mu.Lock()
	group.racingRuntime.liveness[vaneLivenessKey{name: "alpha", identity: alpha.identity, target: "a.example", port: 443}] =
		vaneLivenessState{at: now.Add(time.Hour), ok: false, trust: vaneLivenessTrustMax}
	group.racingRuntime.mu.Unlock()
	liveFlow := &vaneFlow{candidate: "alpha", identity: alpha.identity, target: "a.example", port: 443}
	dead, verified := group.nodePathDead(liveFlow, now)
	require.False(t, dead)
	require.True(t, verified)
	require.Equal(t, int32(1), checks.Load(), "the future verdict was re-measured, not trusted")
}

// #270 item 23: a probe that started before a newer measurement landed
// must not overwrite it when it finishes late.
func TestVanePRD_CapabilityWriteDoesNotClobberNewer(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	defer func() { _ = group.Close() }()
	now := clock.Now()
	lease := vaneMemberLease{name: "alpha", identity: "test:alpha"}

	group.racingRuntime.mu.Lock()
	defer group.racingRuntime.mu.Unlock()
	require.True(t, group.recordCapabilityLocked(lease,
		vaneCapabilityRecord{lowerBoundBPS: 50_000_000, observedAt: now}, now.Add(-time.Second)))
	// Older window finishing late: refused.
	require.False(t, group.recordCapabilityLocked(lease,
		vaneCapabilityRecord{lowerBoundBPS: 5_000_000, observedAt: now.Add(time.Second)}, now.Add(-time.Minute)))
	require.Equal(t, 50_000_000.0, group.racingRuntime.capabilities[lease].lowerBoundBPS)
	// A window that started after the incumbent: lands.
	require.True(t, group.recordCapabilityLocked(lease,
		vaneCapabilityRecord{lowerBoundBPS: 60_000_000, observedAt: now.Add(2 * time.Second)}, now.Add(time.Second)))
	require.Equal(t, 60_000_000.0, group.racingRuntime.capabilities[lease].lowerBoundBPS)
	// A future-stamped incumbent is corrupt and never blocks.
	group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
		lowerBoundBPS: 1, observedAt: now.Add(time.Hour),
	}
	require.True(t, group.recordCapabilityLocked(lease,
		vaneCapabilityRecord{lowerBoundBPS: 7_000_000, observedAt: now.Add(3 * time.Second)}, now))
}

// #270 item 24: the diagnostics budget snapshot rolls over at the hour
// boundary and exposes the sub-quota slices; preflight/capacity bytes are
// counted beside ProbeBytes.
func TestVanePRD_DiagnosticsBudgetRolloverAndSubQuotas(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	defer func() { _ = group.Close() }()
	now := clock.Now()

	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget = vaneRacingBudget{
		startedAt: now.Add(-2 * time.Hour), used: 12345,
		capacityUsed: 111, reprobeUsed: 222,
	}
	group.racingRuntime.mu.Unlock()

	snapshot := group.VaneDiagnostics()
	require.Zero(t, snapshot.Runtime.RacingBudgetUsedBytes,
		"last hour's spend is not reported as this hour's")
	require.Zero(t, snapshot.Runtime.RacingCapacityUsedBytes)
	require.Zero(t, snapshot.Runtime.RacingReprobeUsedBytes)
	require.EqualValues(t, 1, snapshot.Runtime.RacingBudgetResets)

	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget.capacityUsed = 333
	group.racingRuntime.budget.capacityReserved = 444
	group.racingRuntime.budget.reprobeUsed = 555
	group.racingRuntime.budget.reprobeReserved = 666
	group.racingRuntime.mu.Unlock()
	snapshot = group.VaneDiagnostics()
	require.EqualValues(t, 333, snapshot.Runtime.RacingCapacityUsedBytes)
	require.EqualValues(t, 444, snapshot.Runtime.RacingCapacityReservedBytes)
	require.EqualValues(t, 555, snapshot.Runtime.RacingReprobeUsedBytes)
	require.EqualValues(t, 666, snapshot.Runtime.RacingReprobeReservedBytes)

	group.diagnostics.record(vaneDiagnosticRecord{kind: "preflight-probe", reason: "ok", totalBytes: 1000})
	group.diagnostics.record(vaneDiagnosticRecord{kind: "capacity-check", reason: "paced", totalBytes: 2000})
	snapshot = group.VaneDiagnostics()
	require.EqualValues(t, 1, snapshot.Counters.PreflightCount)
	require.EqualValues(t, 1000, snapshot.Counters.PreflightBytes)
	require.EqualValues(t, 2000, snapshot.Counters.CapacityBytes)
}

// #270 item 26: when the round ctx gives up, probes that already finished
// are banked instead of dropped. Beta's absorb is parked on a.mu while
// gamma's outcome queues and the ctx cancels, so both the outcome and
// ctx.Done are ready when the loop resumes; either select branch must
// bank gamma.
func TestVanePRD_RaceCancelBanksCompletedProbes(t *testing.T) {
	for i := 0; i < 4; i++ {
		group, _, _, _, _ := newVaneRacingEvidenceGroup(t)
		group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
		betaStarted := make(chan struct{})
		releaseBeta := make(chan struct{})
		group.racing.probe = func(ctx context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
			if proxy.Name() == "beta" {
				close(betaStarted)
				<-releaseBeta
				return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 1_500_000}
			}
			<-ctx.Done()
			return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 1_400_000}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.True(t, scheduled, reason)
		<-betaStarted
		group.mu.Lock()
		close(releaseBeta)
		// Give beta's outcome time to reach absorb, which parks in
		// validateRaceWinner on the held a.mu.
		time.Sleep(50 * time.Millisecond)
		group.racingRuntime.mu.Lock()
		for _, cancel := range group.racingRuntime.activeTasks {
			cancel()
		}
		group.racingRuntime.mu.Unlock()
		// Gamma's outcome queues while absorb is still parked.
		time.Sleep(50 * time.Millisecond)
		group.mu.Unlock()
		waitVaneRaceIdle(t, group)
		group.racingRuntime.mu.Lock()
		names := make([]string, 0, len(group.racingRuntime.capabilities))
		for lease := range group.racingRuntime.capabilities {
			names = append(names, lease.name)
		}
		group.racingRuntime.mu.Unlock()
		require.ElementsMatch(t, []string{"beta", "gamma"}, names,
			"iteration %d: completed probes are banked on cancel", i)
		_ = group.Close()
	}
}

// #270 item 27/53: a node missing from the pool is unverified, not a
// verified dead verdict, and spends no liveness slot.
func TestVanePRD_LivenessNilProxyIsUnverified(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	defer func() { _ = group.Close() }()
	var checks atomic.Int32
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
		checks.Add(1)
		return true
	}
	flow := &vaneFlow{candidate: "ghost", identity: "test:ghost", target: "a.example", port: 443}
	dead, verified := group.nodePathDead(flow, clock.Now())
	require.True(t, dead, "silence is still judged on its own")
	require.False(t, verified, "no proxy means no measurement")
	require.Zero(t, checks.Load())
	require.Zero(t, group.livenessThisTick.Load(), "no tick slot spent")
	group.racingRuntime.mu.Lock()
	defer group.racingRuntime.mu.Unlock()
	require.Empty(t, group.racingRuntime.liveness, "no dead verdict recorded")
	require.Empty(t, group.racingRuntime.livenessPending, "no pending mark claimed")
}

// #270 item 80 (charge half): a zero-byte failed probe pays the minimum
// reservation; valid, byte-carrying and canceled probes pay actuals.
func TestVanePRD_ZeroByteFailureCharge(t *testing.T) {
	ticket := vaneBudgetTicket{bytes: vaneVerifyProbeBytes}
	require.Equal(t, vaneProbeFailureFloorBytes,
		vaneProbeChargeBytes(ticket, vaneProbeResult{reason: "dial-failed"}))
	require.Zero(t, vaneProbeChargeBytes(ticket, vaneProbeResult{reason: "canceled"}))
	require.EqualValues(t, 1234,
		vaneProbeChargeBytes(ticket, vaneProbeResult{reason: "zero-progress", bytes: 1234}))
	require.Zero(t, vaneProbeChargeBytes(ticket,
		vaneProbeResult{valid: true, reason: "time-hit", bytes: 0}))
	small := vaneBudgetTicket{bytes: 4096}
	require.EqualValues(t, 4096,
		vaneProbeChargeBytes(small, vaneProbeResult{reason: "dial-failed"}),
		"the floor never exceeds the ticket")
}

// #270 item 80 (cooldown half): after an invalid capacity probe the node
// is not re-probed by the next low window until the cooldown passes, and
// the failed probe still charges the budget floor.
func TestVanePRD_CapacityFailCooldown(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	var calls atomic.Int32
	group.racing.capacity = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		calls.Add(1)
		return vaneProbeResult{reason: "dial-failed"}
	}
	sample := vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second}
	group.verifyFlowCapacity(flow, sample, clock.Now(), sample.BitsPerSecond, false)
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "capacity-check", "probe-invalid") == 1
	}, time.Second, time.Millisecond)
	group.racingRuntime.mu.Lock()
	used := group.racingRuntime.budget.used
	capacityUsed := group.racingRuntime.budget.capacityUsed
	group.racingRuntime.mu.Unlock()
	require.Equal(t, vaneProbeFailureFloorBytes, used, "zero-byte failure pays the floor")
	require.Equal(t, vaneProbeFailureFloorBytes, capacityUsed)

	group.verifyFlowCapacity(flow, sample, clock.Now(), sample.BitsPerSecond, false)
	require.Never(t, func() bool { return calls.Load() > 1 }, 50*time.Millisecond, 5*time.Millisecond,
		"the node cools down instead of being re-dialed")

	clock.Advance(vaneCapacityFailCooldown + time.Second)
	group.verifyFlowCapacity(flow, sample, clock.Now(), sample.BitsPerSecond, false)
	require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, time.Millisecond,
		"after the cooldown the node is measured again")
}

// #270 item 81: eviction drops the verdict with the least trust remaining,
// not simply the oldest.
func TestVanePRD_LivenessEvictsLeastRemainingTrust(t *testing.T) {
	clock := newVaneConnTestClock()
	a := &Vane{clock: clock}
	a.racingRuntime = newVaneRacingRuntime()
	now := clock.Now()
	// Old but long-trust: expiry far in the future.
	a.racingRuntime.liveness[vaneLivenessKey{name: "old-long", identity: "id", target: "a.example", port: 443}] =
		vaneLivenessState{at: now.Add(-time.Minute), ok: true, trust: vaneLivenessTrustMax}
	// Newer but nearly expired.
	a.racingRuntime.liveness[vaneLivenessKey{name: "new-short", identity: "id", target: "a.example", port: 443}] =
		vaneLivenessState{at: now.Add(-25 * time.Second), ok: false, trust: vaneLivenessTrustMin}
	for i := 2; i < vaneLivenessStateLimit; i++ {
		a.racingRuntime.liveness[vaneLivenessKey{
			name: fmt.Sprintf("node-%03d", i), identity: "id", target: "a.example", port: 443,
		}] = vaneLivenessState{at: now, ok: true, trust: vaneLivenessTrustMax}
	}
	a.recordLiveness("newcomer", "id", "a.example", 443, true)
	require.Len(t, a.racingRuntime.liveness, vaneLivenessStateLimit)
	_, oldLong := a.racingRuntime.liveness[vaneLivenessKey{name: "old-long", identity: "id", target: "a.example", port: 443}]
	require.True(t, oldLong, "a long-trust verdict survives a newer nearly-expired one")
	_, newShort := a.racingRuntime.liveness[vaneLivenessKey{name: "new-short", identity: "id", target: "a.example", port: 443}]
	require.False(t, newShort, "the least remaining trust is evicted first")
}

// #270 item 82: the preflight pool is eight wide but at most
// vaneRacingPreflightMaxConcurrent handshakes run at once.
func TestVanePRD_PreflightConcurrencyBounded(t *testing.T) {
	clock := newVaneConnTestClock()
	proxies := make([]C.Proxy, 0, vaneRacingPreflightCandidates)
	for i := 0; i < vaneRacingPreflightCandidates; i++ {
		proxies = append(proxies, newVaneTestProxy(fmt.Sprintf("node-%d", i), true, true))
	}
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, proxies...)
	defer func() { _ = group.Close() }()
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	group.racing.preflight = func(context.Context, C.Proxy, *url.URL, int64) vanePreflightResult {
		current := inFlight.Add(1)
		for {
			old := peak.Load()
			if current <= old || peak.CompareAndSwap(old, current) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		return vanePreflightResult{ok: true, reason: "ok", bytes: 1024}
	}
	candidates := make([]vaneRaceCandidate, 0, len(proxies))
	for _, proxy := range proxies {
		candidates = append(candidates, vaneRaceCandidate{
			proxy:  proxy,
			member: vaneMemberLease{name: proxy.Name(), identity: "test:" + proxy.Name()},
		})
	}
	done := make(chan []vaneRaceCandidate, 1)
	go func() {
		passed, _ := group.preflightRaceCandidatesWithCursor(context.Background(), candidates)
		done <- passed
	}()
	require.Eventually(t, func() bool {
		return inFlight.Load() == 4
	}, time.Second, time.Millisecond, "the first wave fills the concurrency bound")
	require.Never(t, func() bool {
		return inFlight.Load() > 4
	}, 50*time.Millisecond, 5*time.Millisecond)
	close(release)
	select {
	case passed := <-done:
		require.Len(t, passed, vaneRacingPreflightCandidates, "the whole pool still runs")
	case <-time.After(2 * time.Second):
		t.Fatal("preflight pool did not finish")
	}
	require.EqualValues(t, 4, peak.Load(), "at most four handshakes at once")
	snapshot := group.VaneDiagnostics()
	require.EqualValues(t, vaneRacingPreflightCandidates, snapshot.Counters.PreflightCount)
	require.EqualValues(t, vaneRacingPreflightCandidates*1024, snapshot.Counters.PreflightBytes)
}

// #270 item 84: the churn expiry sweep is throttled instead of scanning
// the whole table on every tiny close; expiry still happens.
func TestVanePRD_ChurnPruneThrottled(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	defer func() { _ = group.Close() }()
	now := clock.Now()
	group.churnMu.Lock()
	group.churn = map[vaneChurnKey]*vaneChurnState{
		{target: "old.example", port: 443, candidate: "alpha", identity: "test:alpha"}: {
			stamps: []time.Time{now.Add(-time.Hour)}, lastUpdated: now.Add(-time.Hour),
		},
	}
	group.pruneChurnLocked(now)
	require.Empty(t, group.churn, "first sweep expires the stale state")
	group.churn[vaneChurnKey{target: "old2.example", port: 443, candidate: "alpha", identity: "test:alpha"}] =
		&vaneChurnState{stamps: []time.Time{now.Add(-time.Hour)}, lastUpdated: now.Add(-time.Hour)}
	group.pruneChurnLocked(now.Add(time.Second))
	require.Len(t, group.churn, 1, "inside the interval the table is not rescanned")
	group.pruneChurnLocked(now.Add(vaneChurnPruneInterval))
	require.Empty(t, group.churn, "after the interval the sweep runs again")
	group.churnMu.Unlock()
}
