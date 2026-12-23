package outboundgroup

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// installVaneVideoCapacityChecker wires a fake capacity endpoint onto a rig
// group: every check measures nodeBPS, so 40M reads as headroom (paced) and
// 3M reads as the node at its limit (limited) against a 10M reference.
func installVaneVideoCapacityChecker(t *testing.T, group *Vane, nodeBPS float64) *atomic.Int32 {
	t.Helper()
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	calls := &atomic.Int32{}
	group.racing.capacity = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		calls.Add(1)
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: nodeBPS}
	}
	return calls
}

func vaneFlowPendingSignalLows(flow *vaneFlow) int {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.pendingSignalLows
}

func vaneFlowRaceToken(flow *vaneFlow) uint64 {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.raceToken
}

// vaneTargetEvidenceDegraded reads the flow's current target-evidence row:
// (bps, degraded, present).
func vaneTargetEvidenceDegraded(group *Vane, flow *vaneFlow) (float64, bool, bool) {
	group.mu.Lock()
	defer group.mu.Unlock()
	record, ok := group.targetEvidence[vaneTargetEvidenceKey{
		target: flow.targetStateKey,
		member: vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch},
	}]
	return record.bitsPerSecond, record.degraded, ok
}

// VIDEO-LOW-01 (#220): a loss low waits for a capacity verdict. With headroom
// it counts for nothing, writes no degraded evidence, and later loss windows
// are graced — the node is never blamed for loss it did not cause.
func TestVaneLossLowWaitsForCapacityVerdict(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	calls := &atomic.Int32{}
	// The verdict is delivered by an async goroutine. Gate it so the
	// pendingSignalLows assertion below runs before the paced verdict clears
	// the pending counts; without the gate the assertion races the goroutine
	// (flaky on windows with_gvisor). The buffered send in defer guarantees a
	// failing test still releases the goroutine.
	release := make(chan struct{}, 1)
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: 40_000_000}
	}

	healthy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	require.Nil(t, flow.observe(healthy))
	lossy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 25 * time.Second, Delivered: true,
		LossSupported: true, LossRate: 0.08}

	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(lossy))
	require.Zero(t, vaneFlowLowWindows(flow), "an unverified loss low must not count")
	require.Equal(t, 1, vaneFlowPendingSignalLows(flow))
	require.Equal(t, 1, countVaneEvents(group, "low-window-graced", "pending-verification"))
	// The pending count is asserted above; only now release the capacity
	// check so its paced verdict lands, resets the pending episode and makes
	// the later CapacityPaced Eventually deterministically satisfiable.
	release <- struct{}{}
	_, degraded, present := vaneTargetEvidenceDegraded(group, flow)
	require.True(t, present, "the healthy baseline still writes evidence")
	require.False(t, degraded, "an unverified loss low must not write degraded evidence")

	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		return group.VaneDiagnostics().Counters.CapacityPaced == 1
	}, time.Second, time.Millisecond, "the node has headroom over the 10M flow")
	require.Zero(t, vaneFlowLowWindows(flow))
	require.Zero(t, vaneFlowPendingSignalLows(flow))

	for i := 0; i < 2; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(lossy))
	}
	require.Zero(t, vaneFlowLowWindows(flow))
	require.Equal(t, 2, countVaneEvents(group, "low-window-graced", "verified-paced"))
	require.Equal(t, int32(1), calls.Load(), "the verdict is reused while the flow stays lossy")
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
	require.Zero(t, countVaneEvents(group, "reconnect-prepared", ""))
	require.Zero(t, countVaneEvents(group, "handoff-committed", ""))
}

// VIDEO-LOW-02 (#220): a limited verdict confirms the pending loss lows: the
// streak they waited on is counted, the degraded evidence is written, and the
// trigger still fires.
func TestVaneLimitedVerdictConfirmsPendingLossLows(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	calls := &atomic.Int32{}
	// Gate the async capacity verdict exactly like TestVaneLossLowWaitsForCapacityVerdict:
	// the "unverified low must not count yet" assertion has to run before the
	// paced verdict lands, or the goroutine races it (flaky under -race).
	release := make(chan struct{}, 1)
	defer func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}()
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: 3_000_000}
	}

	healthy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	require.Nil(t, flow.observe(healthy))
	lossy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 25 * time.Second, Delivered: true,
		LossSupported: true, LossRate: 0.08}

	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(lossy))
	require.Zero(t, vaneFlowLowWindows(flow), "an unverified loss low must not count yet")
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	release <- struct{}{}
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "capacity-check", "limited") == 1
	}, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return vaneFlowLowWindows(flow) == 1 }, time.Second, time.Millisecond,
		"a limited verdict confirms the pending low")
	require.Eventually(t, func() bool {
		_, degraded, present := vaneTargetEvidenceDegraded(group, flow)
		return present && degraded
	}, time.Second, time.Millisecond, "a confirmed loss low writes degraded evidence")

	for i := 0; i < 2; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(lossy))
	}
	require.Equal(t, vaneDefaultLowWindows, vaneFlowLowWindows(flow))
	require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""), "a confirmed lossy node still reaches the trigger")
	require.Equal(t, int32(1), calls.Load(), "a limited verdict is not re-asked within the low episode")
}

// VIDEO-LOW-03 (#220): a healthy window ends the pending episode before the
// verdict lands, so a transient loss burst cannot confirm itself later.
func TestVaneHealthyWindowClearsPendingLossLows(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	release := make(chan struct{})
	defer close(release)
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: 40_000_000}
	}

	healthy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	require.Nil(t, flow.observe(healthy))
	lossy := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 25 * time.Second, Delivered: true,
		LossSupported: true, LossRate: 0.08}
	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(lossy))
	require.Equal(t, 1, vaneFlowPendingSignalLows(flow))

	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(healthy))
	require.Zero(t, vaneFlowPendingSignalLows(flow), "a healthy window ends the pending episode")
	require.Zero(t, vaneFlowLowWindows(flow))
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
}

// VIDEO-LOW-04 (#220): latency is a rise over the flow's own RTT baseline,
// never the absolute value. A path that runs at a steady 800 ms is healthy.
func TestVaneSteadyHighRTTIsNotLow(t *testing.T) {
	_, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	slowRTT := vaneThroughputObservation{
		BitsPerSecond:    10_000_000,
		TotalBytes:       8 * 1024 * 1024,
		Age:              20 * time.Second,
		Delivered:        true,
		LatencySupported: true,
		Latency:          800 * time.Millisecond,
	}
	for i := 0; i < 3; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(slowRTT))
	}
	require.Zero(t, vaneFlowLowWindows(flow), "a steady 800 ms path is not degraded")
}

// VIDEO-LOW-05 (#218): the live repro — YouTube 480p at ~820 kbps against the
// 20M line, on a node that can run 70 Mbps. The flow's own steady rate is
// 820 kbps, so its windows are steady for the flow, not low; the capacity
// check confirms headroom and no switch is ever prepared.
func TestVaneSlowSteadyVideoFlowIsNotSwitched(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	// The deploy config: a 20M low line and 20M demand.
	group.flow.lowThroughputBPS = 20_000_000
	group.flow.demandBPS = 20_000_000
	calls := installVaneVideoCapacityChecker(t, group, 70_000_000)

	slow := func(n int) vaneThroughputObservation {
		return vaneThroughputObservation{
			BitsPerSecond: 820_000,
			TotalBytes:    int64(512_500 * n),
			Age:           time.Duration(5*n) * time.Second,
			Delivered:     true,
		}
	}
	for n := 1; n <= 3; n++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(slow(n)))
	}
	// The first two windows count (no steady rate yet); the third waits for
	// verification. Only once the paced verdict has landed may the flow be
	// judged graced — the verdict is async, so wait for it before feeding
	// more windows.
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		return group.VaneDiagnostics().Counters.CapacityPaced == 1
	}, time.Second, time.Millisecond, "the 70M node has headroom over the 820k flow")
	require.Zero(t, vaneFlowLowWindows(flow), "the paced verdict drops the opening streak")
	for n := 4; n <= 12; n++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(slow(n)))
	}
	require.Zero(t, vaneFlowLowWindows(flow), "a slow-but-steady flow must hold no streak")
	require.Positive(t, countVaneEvents(group, "low-window-graced", "verified-paced"))
	require.Zero(t, countVaneEvents(group, "reconnect-prepared", ""))
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
	require.Zero(t, countVaneEvents(group, "handoff-committed", ""))
	require.Zero(t, countVaneEvents(group, "buffer-credit-deferred", ""))
}

// VIDEO-LOW-06 (#218): a paced verdict cancels an in-flight race. The flow
// degrades against itself (10M steady, then 1M windows), a race starts, and
// the capacity check that was already running returns paced: the streak is
// dropped, the race token is cancelled, and the race's late winner is
// discarded instead of committing a handoff.
func TestVanePacedVerdictCancelsInflightRace(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	releaseCapacity := make(chan struct{})
	releaseProbe := make(chan struct{})
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		select {
		case <-releaseCapacity:
		case <-ctx.Done():
		}
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: 40_000_000}
	}
	group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		select {
		case <-releaseProbe:
		case <-ctx.Done():
		}
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: 40_000_000, capHit: true}
	}

	fast := vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	slow := vaneThroughputObservation{BitsPerSecond: 1_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	require.Nil(t, flow.observe(fast))
	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(fast))
	// P2-2 (#306): a recently-fast window no longer arms a capacity probe, so
	// let the fast sample age past vaneFastGrace before the slow windows — the
	// collapse is then an ordinary low window that arms the probe (the point of
	// this test), not a graced one.
	clock.Advance(vaneFastGrace + 5*time.Second)
	for i := 0; i < vaneDefaultLowWindows; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(slow))
	}
	require.Equal(t, vaneDefaultLowWindows, vaneFlowLowWindows(flow))
	require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""), "the degraded streak starts a race")
	require.NotZero(t, vaneFlowRaceToken(flow), "the race holds the flow's round token")

	close(releaseCapacity)
	require.Eventually(t, func() bool { return vaneFlowLowWindows(flow) == 0 }, time.Second, time.Millisecond,
		"a paced verdict drops the streak however long it has grown")
	require.Zero(t, vaneFlowRaceToken(flow), "a paced verdict cancels the in-flight race")

	close(releaseProbe)
	// The callback checks recovery before staleness: the paced verdict
	// already dropped the streak to zero, so the late winner is discarded
	// as flow-recovered, not race-stale. Either way it must not commit.
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "reconnect-rejected", "flow-recovered") == 1
	}, 10*time.Second, 10*time.Millisecond, "the race's late winner must be discarded, not committed")
	require.Zero(t, countVaneEvents(group, "handoff-committed", ""))
}

// VIDEO-LOW-07 (#218): a paced verdict vetoes a queued close. A starving plan
// (which skips the streak recheck) that was queued before the verdict must
// not fire on the verdict's watch.
func TestVanePacedVerdictVetoesQueuedClose(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	flow.mu.Lock()
	flow.lowWindows = vaneDefaultLowWindows
	flow.mu.Unlock()
	plan := vaneReconnectPlan{
		targetKey: flow.targetKey, target: flow.target, port: flow.port,
		current: flow.candidate, identity: flow.identity, nodeEpoch: flow.nodeEpoch,
		challenger: "beta", targetStateKey: flow.targetStateKey,
		generation: 1, raceID: 7, preparedAt: clock.Now(),
		skipReconnectCooldown: true,
	}
	sample := vaneThroughputObservation{BitsPerSecond: 1_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	action := flow.policyActionForPlan(plan, sample, vaneDefaultLowWindows, true)

	flow.applyCapacityVerdict(clock.Now(), vaneCapacityOutcome{
		measured: true, paced: true, bps: 40_000_000, reason: "paced", windowBPS: 1_000_000,
	}, flow.capacityEpoch)
	require.False(t, action(), "a queued close must not fire after a paced verdict")
	require.Equal(t, 1, countVaneEvents(group, "reconnect-rejected", "capacity-paced"))
	require.Zero(t, countVaneEvents(group, "handoff-committed", ""))

	// Negative control: a limited verdict is not a veto — the same queued
	// close reaches the commit path instead.
	group2, clock2, flow2 := newVaneObservationRig(t, vaneSwitchLive)
	flow2.mu.Lock()
	flow2.lowWindows = vaneDefaultLowWindows
	flow2.mu.Unlock()
	plan2 := vaneReconnectPlan{
		targetKey: flow2.targetKey, target: flow2.target, port: flow2.port,
		current: flow2.candidate, identity: flow2.identity, nodeEpoch: flow2.nodeEpoch,
		challenger: "beta", targetStateKey: flow2.targetStateKey,
		generation: 1, raceID: 7, preparedAt: clock2.Now(),
		skipReconnectCooldown: true,
	}
	action2 := flow2.policyActionForPlan(plan2, sample, vaneDefaultLowWindows, true)
	flow2.applyCapacityVerdict(clock2.Now(), vaneCapacityOutcome{
		measured: true, paced: false, bps: 3_000_000, reason: "limited", windowBPS: 1_000_000,
	}, flow2.capacityEpoch)
	_ = action2()
	require.Zero(t, countVaneEvents(group2, "reconnect-rejected", "capacity-paced"))
}
