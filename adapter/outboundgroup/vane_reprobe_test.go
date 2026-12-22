package outboundgroup

import (
	"context"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func newVaneReprobeGroup(t *testing.T, proxies ...C.Proxy) (*Vane, *vaneConnTestClock) {
	t.Helper()
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 100, 24*time.Hour, proxies...)
	t.Cleanup(func() { _ = group.Close() })
	endpoint, err := url.Parse("https://example.test/down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = 64 * 1024 * 1024
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 50_000_000, capHit: true}
	}
	return group, clock
}

func runVaneReprobeBatch(group *Vane) {
	group.runReprobeBatch(context.Background(), make(chan struct{}))
}

func vaneReprobeCapability(group *Vane, name string) (vaneCapabilityRecord, bool) {
	group.racingRuntime.mu.Lock()
	defer group.racingRuntime.mu.Unlock()
	for member, record := range group.racingRuntime.capabilities {
		if member.name == name {
			return record, true
		}
	}
	return vaneCapabilityRecord{}, false
}

func waitVaneReprobeDone(t *testing.T, group *Vane) {
	t.Helper()
	group.racingRuntime.mu.Lock()
	done := group.racingRuntime.reprobeDone
	group.racingRuntime.mu.Unlock()
	require.NotNil(t, done)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("re-probe batch did not finish")
	}
}

func TestVaneReprobeMissingAndStaleNodes(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	delta := newVaneTestProxy("delta", true, true)
	epsilon := newVaneTestProxy("epsilon", true, true)
	zeta := newVaneTestProxy("zeta", true, true)
	group, clock := newVaneReprobeGroup(t, alpha, beta, gamma, delta, epsilon, zeta)
	now := clock.Now()
	group.racingRuntime.capabilities[vaneMemberLease{name: "beta", identity: "test:beta"}] = vaneCapabilityRecord{
		lowerBoundBPS: 5_000_000, bytes: 1024, observedAt: now.Add(-31 * time.Minute),
	}
	group.racingRuntime.capabilities[vaneMemberLease{name: "gamma", identity: "test:gamma"}] = vaneCapabilityRecord{
		lowerBoundBPS: 40_000_000, bytes: 1024, observedAt: now.Add(-time.Minute),
	}
	// Past the race-admission TTL but inside the pick fade window: race
	// admission already ignores this record, so re-probe refreshes it.
	group.racingRuntime.capabilities[vaneMemberLease{name: "epsilon", identity: "test:epsilon"}] = vaneCapabilityRecord{
		lowerBoundBPS: 6_000_000, bytes: 1024, observedAt: now.Add(-vaneRacingCapabilityTTL - time.Minute),
	}
	// Still inside the TTL: fresh evidence, left alone.
	group.racingRuntime.capabilities[vaneMemberLease{name: "zeta", identity: "test:zeta"}] = vaneCapabilityRecord{
		lowerBoundBPS: 40_000_000, bytes: 1024, observedAt: now.Add(-vaneRacingCapabilityTTL + time.Minute),
	}
	for i := 0; i < 10; i++ {
		group.observeThroughput("delta", vaneTransportTCP, now, 30_000_000)
	}
	var probed []string
	var mu sync.Mutex
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		mu.Lock()
		probed = append(probed, proxy.Name())
		mu.Unlock()
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 50_000_000, capHit: true}
	}

	missingScore := scoreVaneMetricsFlat(vaneMetricsSnapshot{})
	runVaneReprobeBatch(group)

	require.ElementsMatch(t, []string{"alpha", "beta", "epsilon"}, probed,
		"only missing and stale-capability nodes are re-probed; fresh capability and confident throughput are left alone")
	alphaRecord, ok := vaneReprobeCapability(group, "alpha")
	require.True(t, ok, "a missing node gains a real capability sample")
	require.Equal(t, 50_000_000.0, alphaRecord.lowerBoundBPS)
	require.True(t, alphaRecord.observedAt.Equal(now))
	betaRecord, ok := vaneReprobeCapability(group, "beta")
	require.True(t, ok)
	require.Equal(t, 50_000_000.0, betaRecord.lowerBoundBPS, "a stale capability is refreshed")
	require.True(t, betaRecord.observedAt.Equal(now))
	gammaRecord, ok := vaneReprobeCapability(group, "gamma")
	require.True(t, ok)
	require.Equal(t, 40_000_000.0, gammaRecord.lowerBoundBPS, "a fresh capability is not rewritten")
	epsilonRecord, ok := vaneReprobeCapability(group, "epsilon")
	require.True(t, ok)
	require.Equal(t, 50_000_000.0, epsilonRecord.lowerBoundBPS,
		"capability past the race-admission TTL is refreshed even inside the pick fade window")
	require.True(t, epsilonRecord.observedAt.Equal(now))
	zetaRecord, ok := vaneReprobeCapability(group, "zeta")
	require.True(t, ok)
	require.Equal(t, 40_000_000.0, zetaRecord.lowerBoundBPS, "capability inside the TTL is not rewritten")
	_, ok = vaneReprobeCapability(group, "delta")
	require.False(t, ok, "confident real throughput needs no probe evidence")

	// No double counting: the controlled probe must not write passive
	// throughput into the learned profile.
	group.mu.Lock()
	alphaState := group.nodes["alpha"]
	group.mu.Unlock()
	if alphaState != nil {
		require.False(t, alphaState.snapshot(vaneTransportTCP, now).throughput.valid,
			"re-probe records capability evidence only, never passive throughput")
	}

	// The recorded capability replaces the missing prior in pick scoring via
	// the existing probeHint path.
	capSnapshot := group.snapshotCapabilitiesForScoring(now)
	defer releaseVaneScoringCapabilities(capSnapshot)
	latest := capSnapshot[vaneCapNameIdentity{name: "alpha", identity: "test:alpha"}]
	require.Equal(t, 50_000_000.0, latest.bps)
	measured := vaneMetricsSnapshot{probeHint: vaneMetricEstimate{
		value: vaneLogClamp(latest.bps, 8_192, 1_000_000_000), evidence: 1, confidence: 1, valid: true,
	}}
	require.Greater(t, scoreVaneMetricsFlat(measured), missingScore)

	counters := group.VaneDiagnostics().Counters
	require.Equal(t, uint64(3), counters.ReprobeCount)
	require.Equal(t, uint64(3), counters.ReprobeSuccess)
	require.Equal(t, uint64(3*vaneVerifyProbeBytes), counters.ReprobeBytes)
	require.Zero(t, counters.ProbeCount, "re-probe must not inflate race probe counters")
}

func TestVaneReprobeNoMissingNodesSpendsNothing(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, clock := newVaneReprobeGroup(t, alpha, beta)
	now := clock.Now()
	group.racingRuntime.capabilities[vaneMemberLease{name: "alpha", identity: "test:alpha"}] = vaneCapabilityRecord{
		lowerBoundBPS: 40_000_000, observedAt: now,
	}
	for i := 0; i < 10; i++ {
		group.observeThroughput("beta", vaneTransportTCP, now, 30_000_000)
	}
	var probes atomic.Int32
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		probes.Add(1)
		return vaneProbeResult{valid: true, lowerBoundBPS: 50_000_000}
	}

	runVaneReprobeBatch(group)

	require.Zero(t, probes.Load())
	require.Zero(t, group.racingRuntime.budget.used)
	require.Zero(t, group.racingRuntime.budget.reserved)
	require.Zero(t, group.VaneDiagnostics().Counters.ReprobeCount)
}

func TestVaneReprobeRotationAndAttemptCooldown(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f"}
	proxies := make([]C.Proxy, 0, len(names))
	for _, name := range names {
		proxies = append(proxies, newVaneTestProxy(name, true, true))
	}
	group, clock := newVaneReprobeGroup(t, proxies...)
	var mu sync.Mutex
	var probed []string
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		mu.Lock()
		probed = append(probed, proxy.Name())
		mu.Unlock()
		return vaneProbeResult{reason: "dial-error", bytes: 1024}
	}

	runVaneReprobeBatch(group)
	require.ElementsMatch(t, []string{"a", "b", "c", "d"}, probed, "one batch is capped")

	probed = nil
	clock.Advance(15 * time.Minute)
	runVaneReprobeBatch(group)
	require.ElementsMatch(t, []string{"e", "f"}, probed,
		"funded attempts cool down, so the rotation reaches the rest of the pool")

	probed = nil
	clock.Advance(15 * time.Minute)
	runVaneReprobeBatch(group)
	require.ElementsMatch(t, []string{"a", "b", "c", "d"}, probed,
		"after the attempt cooldown the head of the pool is eligible again")
}

func TestVaneReprobeConcurrencyCap(t *testing.T) {
	proxies := []C.Proxy{
		newVaneTestProxy("a", true, true), newVaneTestProxy("b", true, true),
		newVaneTestProxy("c", true, true), newVaneTestProxy("d", true, true),
	}
	group, _ := newVaneReprobeGroup(t, proxies...)
	release := make(chan struct{})
	entered := make(chan string, len(proxies))
	var active, maximum atomic.Int32
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		current := active.Add(1)
		for {
			seen := maximum.Load()
			if current <= seen || maximum.CompareAndSwap(seen, current) {
				break
			}
		}
		entered <- proxy.Name()
		<-release
		active.Add(-1)
		return vaneProbeResult{valid: true, bytes: limit, lowerBoundBPS: 50_000_000}
	}
	done := make(chan struct{})
	go func() {
		group.runReprobeBatch(context.Background(), make(chan struct{}))
		close(done)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("re-probe probes did not start")
		}
	}
	select {
	case name := <-entered:
		t.Fatalf("probe %s started beyond the concurrency cap", name)
	case <-time.After(50 * time.Millisecond):
	}
	require.Equal(t, int32(2), maximum.Load())
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("re-probe batch did not finish after release")
	}
	require.Equal(t, int32(2), maximum.Load())
}

func TestVaneReprobeBudgetYieldsToRace(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	now := clock.Now()
	quota := group.racing.budgetBytesHour / 4
	group.racingRuntime.budget = vaneRacingBudget{
		startedAt: now, used: quota, reprobeUsed: quota,
	}
	var probes atomic.Int32
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		probes.Add(1)
		return vaneProbeResult{valid: true, lowerBoundBPS: 50_000_000}
	}

	runVaneReprobeBatch(group)

	require.Zero(t, probes.Load(), "an exhausted re-probe slice stops background probing")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.ReprobeBudgetDenied)
	group.racingRuntime.mu.Lock()
	_, stamped := group.racingRuntime.reprobeLastAttempt[vaneMemberLease{name: "alpha", identity: "test:alpha"}]
	group.racingRuntime.mu.Unlock()
	require.False(t, stamped,
		"a budget-denied candidate keeps its old attempt stamp and stays at the front of the rotation")
	limits := group.reserveRaceBudget(1, now)
	require.Len(t, limits, 1, "a real reconnect race is still funded after re-probe exhausts its slice")
	require.Equal(t, vaneRacingProbeByteCap, limits[0].bytes)
	group.settleRaceBudget(limits[0], 0)
	require.LessOrEqual(t, group.racingRuntime.budget.used+group.racingRuntime.budget.reserved, group.racing.budgetBytesHour)
}

func TestVaneReprobeBudgetTotalCapAndCrossHourSettlement(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	now := clock.Now()
	group.racingRuntime.budget = vaneRacingBudget{startedAt: now, used: group.racing.budgetBytesHour - 1024*1024}
	require.Empty(t, group.reserveReprobeBudgetBytes(1, vaneVerifyProbeBytes, now),
		"a shared hourly pool tail shorter than the window funds nothing")
	group.racingRuntime.budget = vaneRacingBudget{startedAt: now, used: group.racing.budgetBytesHour - vaneVerifyProbeBytes}
	limits := group.reserveReprobeBudgetBytes(1, vaneVerifyProbeBytes, now)
	require.Equal(t, []int64{vaneVerifyProbeBytes}, vaneTicketBytes(limits), "the shared hourly pool caps the reservation")
	group.settleReprobeBudget(limits[0], limits[0].bytes*2)
	require.Equal(t, group.racing.budgetBytesHour, group.racingRuntime.budget.used, "settlement clamps to the reservation")
	require.Zero(t, group.racingRuntime.budget.reserved)
	require.Zero(t, group.racingRuntime.budget.reprobeReserved)

	// Cross-hour: the reservation carries over rollover and the actual bytes
	// charge the settlement hour's re-probe slice, like capacity (#296).
	group.racingRuntime.budget = vaneRacingBudget{startedAt: now}
	limits = group.reserveReprobeBudgetBytes(1, vaneVerifyProbeBytes, now)
	require.Len(t, limits, 1)
	clock.Advance(time.Hour)
	group.settleReprobeBudget(limits[0], limits[0].bytes)
	budget := group.racingRuntime.budget
	require.Equal(t, limits[0].bytes, budget.used)
	require.Equal(t, limits[0].bytes, budget.reprobeUsed)
	require.Zero(t, budget.reserved)
	require.Zero(t, budget.reprobeReserved)
	require.EqualValues(t, 1, group.racingRuntime.budgetResets)
}

func TestVaneReprobeSchedulerObserveModeAndExplorationUntouched(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	group.switchMode = vaneSwitchObserve
	group.exploration = vaneExplorationConfig{enabled: true, interval: 32}

	require.False(t, group.maybeScheduleReprobe(clock.Now()), "the first batch waits for the initial delay")
	clock.Advance(vaneReprobeInitialDelay)
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	waitVaneReprobeDone(t, group)
	_, ok := vaneReprobeCapability(group, "alpha")
	require.True(t, ok, "vane:false still measures, like race probes; it just never switches")
	require.False(t, group.maybeScheduleReprobe(clock.Now()), "the next batch waits for the interval")
	for _, scope := range group.explorationScopes {
		require.Zero(t, scope.eligibleSelections)
		require.Zero(t, scope.explorationSelections)
	}
	group.mu.Lock()
	if control := group.nodeControls["alpha"]; control != nil {
		require.Zero(t, control.lastExplored)
	}
	group.mu.Unlock()
}

func TestVaneReprobeCloseCancelsBatch(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	entered := make(chan struct{}, 1)
	group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		entered <- struct{}{}
		<-ctx.Done()
		return vaneProbeResult{reason: "canceled"}
	}
	clock.Advance(vaneReprobeInitialDelay)
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("re-probe did not start")
	}
	require.NoError(t, group.Close())
	group.racingRuntime.mu.Lock()
	done := group.racingRuntime.reprobeDone
	running := group.racingRuntime.reprobeRunning
	group.racingRuntime.mu.Unlock()
	require.False(t, running, "Close leaves no re-probe batch running")
	select {
	case <-done:
	default:
		t.Fatal("Close returned before the re-probe batch exited")
	}
	_, ok := vaneReprobeCapability(group, "alpha")
	require.False(t, ok)
	// Close no longer waits for a probe that ignores cancellation: the
	// abandoned goroutine files its canceled record asynchronously.
	require.Eventually(t, func() bool {
		return group.VaneDiagnostics().Counters.ReprobeCanceled == 1
	}, 2*time.Second, time.Millisecond)
}

func TestVaneReprobeStaleGenerationDoesNotRecord(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneReprobeGroup(t, alpha)
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		// Simulate a reload superseding this group while the probe runs.
		group.mu.Lock()
		group.learningGeneration++
		group.mu.Unlock()
		return vaneProbeResult{valid: true, bytes: limit, lowerBoundBPS: 50_000_000}
	}

	runVaneReprobeBatch(group)

	_, ok := vaneReprobeCapability(group, "alpha")
	require.False(t, ok, "a superseded generation must not record probe evidence")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.ReprobeCanceled)
}

func TestVaneReprobeStaleThresholdWithinCapabilityTTL(t *testing.T) {
	require.LessOrEqual(t, vaneReprobeStaleAfter, vaneRacingCapabilityTTL,
		"the re-probe stale line must not outlive race-admission freshness")
}

func TestVaneReprobeDelayZeroNodeSkipped(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.delay = 0 // alive but no successful health check: reachability unknown
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneReprobeGroup(t, alpha, beta)
	var mu sync.Mutex
	var probed []string
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		mu.Lock()
		probed = append(probed, proxy.Name())
		mu.Unlock()
		return vaneProbeResult{valid: true, lowerBoundBPS: 50_000_000}
	}

	runVaneReprobeBatch(group)

	require.Equal(t, []string{"beta"}, probed, "delay=0 nodes are skipped like in the race pool")
}

func TestVaneReprobeDiagnosticsBytesClampedAndReasonsIsolated(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneReprobeGroup(t, alpha, beta)
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		if proxy.Name() == "alpha" {
			// Raw reads past the reservation: settlement clamps, and the
			// diagnostic byte count must match the ledger, not the raw read.
			return vaneProbeResult{valid: true, reason: "cap-hit", bytes: 3 * limit, duration: time.Second, lowerBoundBPS: 50_000_000, capHit: true}
		}
		return vaneProbeResult{reason: "dial-error", bytes: 3 * limit, duration: time.Second}
	}

	runVaneReprobeBatch(group)

	counters := group.VaneDiagnostics().Counters
	require.Equal(t, uint64(1), counters.ReprobeSuccess)
	require.Equal(t, uint64(1), counters.ReprobeInvalid)
	require.Equal(t, uint64(2*vaneVerifyProbeBytes), counters.ReprobeBytes,
		"success and invalid bytes are both the settled clamp, never the raw read")
	require.Equal(t, 2*vaneVerifyProbeBytes, group.racingRuntime.budget.used,
		"diagnostic bytes match what the budget ledger charged")
	require.Zero(t, counters.ProbeInvalid)
	require.Empty(t, counters.ProbeInvalidReasons,
		"re-probe invalid reasons must not pollute the race probe reason split")
}

func TestVaneReprobeSmallClockRollbackDoesNotFireEarly(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	now := clock.Now()
	// Due one interval out, then the wall clock steps a minute backward:
	// the wait now exceeds the interval by less than the future-stamp
	// tolerance, so no extra batch fires on the jitter.
	group.racingRuntime.reprobeNextAt = now.Add(vaneReprobeInterval + time.Minute)
	require.False(t, group.maybeScheduleReprobe(now),
		"a small backward step must not fire a batch early")
	group.racingRuntime.reprobeNextAt = now.Add(vaneReprobeInterval + vaneFutureStampTolerance)
	require.False(t, group.maybeScheduleReprobe(now),
		"a wait at the tolerance boundary is still a wait, not a rollback")
}

func TestVaneReprobeClockRollbackCountsAsDue(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	now := clock.Now()
	// Stamps an hour in the future: the wall clock stepped backward after
	// they were written. Neither the attempt cooldown nor the capability
	// stale line may stall the node for the size of the jump.
	group.racingRuntime.reprobeLastAttempt[vaneMemberLease{name: "alpha", identity: "test:alpha"}] = now.Add(time.Hour)
	group.racingRuntime.capabilities[vaneMemberLease{name: "alpha", identity: "test:alpha"}] = vaneCapabilityRecord{
		lowerBoundBPS: 5_000_000, bytes: 1024, observedAt: now.Add(time.Hour),
	}
	group.racingRuntime.reprobeNextAt = now.Add(time.Hour)

	require.True(t, group.maybeScheduleReprobe(now),
		"a due time far in the future is a rollback, not a wait")
	waitVaneReprobeDone(t, group)
	record, ok := vaneReprobeCapability(group, "alpha")
	require.True(t, ok)
	require.Equal(t, 50_000_000.0, record.lowerBoundBPS,
		"future attempt/capability stamps do not block re-probe after rollback")
}
