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

// These tests pin the seven P2 flow fixes from issue #306 / #307. Each one is
// written so that restoring the old behaviour flips it red (mutation-checked).

// P2-2 (#306): a client-graced low window (backlog) must not arm a capacity
// probe, and a paced verdict must not overwrite the flow's steady rate with the
// throttled window rate. Old behaviour: a 100k backlog window seeded
// windowBPS=100k into the paced outcome, which then replaced a healthy 20M
// steady rate — a steady flow's evidence polluted by its own deferred reads.
func TestVaneP2BacklogWindowKeepsSteadyRate(t *testing.T) {
	group, _, flow := newVaneCapacityEpisodeRig(t, nil, vaneProbeResult{})
	var capacityCalls atomic.Int32
	group.racing.capacity = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		capacityCalls.Add(1)
		return vanePacedProbeResult(vaneVerifyProbeBytes)
	}

	flow.mu.Lock()
	flow.steadyBPS, flow.steadyWindows = 20_000_000, 2
	// The client is behind: unwritten bytes on the connection are direct proof
	// the 100k window measures the client, not the node.
	flow.backloggedAt = flow.group.clock.Now()
	flow.mu.Unlock()

	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 100_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true,
	}))
	// Settle any probe the window might have armed: an armed probe sets verifying
	// synchronously and only clears it when its verdict lands. Under the fix the
	// window is graced and nothing is armed, so this returns at once.
	require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) },
		2*time.Second, time.Millisecond, "any armed probe settled")

	require.Zero(t, capacityCalls.Load(), "a backlogged window must not arm a capacity probe")
	flow.mu.Lock()
	require.Equal(t, 20_000_000.0, flow.steadyBPS, "a graced low window must not overwrite the steady rate")
	flow.mu.Unlock()
}

// P2-3 (#306) no-winner path: a scheduled race is not a spent shot. When the
// race ends without a winner the long-stall one shot must be released so a
// later synthetic window can retry once cooldown/budget recover.
func TestVaneP2LongStallResetsAfterNoWinner(t *testing.T) {
	rig := newVaneLongStallRaceRig(t, vaneProbeResult{valid: false, reason: "no-rate"})
	rig.clock.Advance(vaneLongStallSilence)
	rig.idle.observeSyntheticStall(rig.clock.Now())
	require.True(t, vaneFlowLongStallPending(rig.idle),
		"the scheduled race holds the long-stall claim while it runs")
	require.False(t, vaneFlowLongStallEscalated(rig.idle),
		"a scheduled race is not a spent shot before it commits")
	waitVaneRaceIdle(t, rig.group)
	require.Eventually(t, func() bool {
		return !vaneFlowLongStallPending(rig.idle) && !vaneFlowLongStallEscalated(rig.idle)
	}, 2*time.Second, time.Millisecond,
		"a no-winner race must release the long-stall one shot so a later tick can retry")
	require.Equal(t, 1, countVaneEvents(rig.group, "long-stall-escalated", ""))

	// Once the no-winner cooldown lapses, the next synthetic window escalates
	// again and schedules a second race instead of staying blocked forever.
	rig.clock.Advance(vaneLongStallSilence)
	rig.idle.observeSyntheticStall(rig.clock.Now())
	require.Eventually(t, func() bool {
		return countVaneEvents(rig.group, "long-stall-escalated", "") == 2
	}, 2*time.Second, time.Millisecond, "the shot is retried after the cooldown")
	waitVaneRaceIdle(t, rig.group)
	require.Eventually(t, func() bool {
		return !vaneFlowLongStallPending(rig.idle) && !vaneFlowLongStallEscalated(rig.idle)
	}, 2*time.Second, time.Millisecond, "the retried race also releases its claim")
}

// P2-3 (#306) commit-rejected path: a plan that runs but whose commit is
// refused (stale/ghost challenger) also never spent the shot, so the shot must
// be released rather than leaving the flow permanently blocked.
func TestVaneP2LongStallResetsAfterCommitRejected(t *testing.T) {
	group, _, flow, plan := newSyncRecheckFlow(t)
	plan.challenger = "ghost"
	plan.longStallToken = 7
	flow.mu.Lock()
	flow.lowWindows = 3
	flow.longStallEscalated = true
	flow.longStallPending = 7
	flow.mu.Unlock()

	action := flow.policyActionForPlan(plan, syncRecheckSample(), 3, true)
	require.False(t, action(), "an unhealthy challenger rejects the commit")
	require.False(t, vaneFlowLongStallEscalated(flow),
		"a rejected commit must release the long-stall one shot")
	require.False(t, vaneFlowLongStallPending(flow),
		"a rejected commit must release any in-flight long-stall claim too")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Rejections["challenger-unhealthy"])
}

// P2-3 (#306) follow-up (#309 review): the failed-commit release is token
// scoped. An unrelated policy action (no longStallToken) that fails must not
// clear a long-stall claim another race holds in flight.
func TestVaneP2PolicyActionFailureKeepsForeignLongStallClaim(t *testing.T) {
	group, _, flow, plan := newSyncRecheckFlow(t)
	plan.challenger = "ghost"
	flow.mu.Lock()
	flow.lowWindows = 3
	flow.longStallPending = 7
	flow.mu.Unlock()

	action := flow.policyActionForPlan(plan, syncRecheckSample(), 3, true)
	require.False(t, action(), "an unhealthy challenger rejects the commit")
	flow.mu.Lock()
	require.Equal(t, uint64(7), flow.longStallPending,
		"an unrelated failed action must not clear the in-flight long-stall claim")
	flow.mu.Unlock()
	require.Equal(t, uint64(1), group.VaneDiagnostics().Rejections["challenger-unhealthy"])
}

// P2-6 (#306): the main flow policy action must recheck backlog at execution
// time, exactly like the sibling close already does. A client that went back to
// buffering between plan creation and execution says nothing about the node, so
// the queued close must not fire.
func TestVaneP2QueuedCloseRechecksBacklog(t *testing.T) {
	group, clock, flow, plan := newSyncRecheckFlow(t)
	flow.mu.Lock()
	flow.lowWindows = 3
	flow.mu.Unlock()
	action := flow.policyActionForPlan(plan, syncRecheckSample(), 3, false)
	// The close waits in pendingAction; meanwhile the client starts buffering.
	flow.mu.Lock()
	flow.backloggedAt = clock.Now()
	flow.mu.Unlock()

	require.False(t, action(), "a client that returned to buffering vetoes the queued close")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Rejections["backlog"])
}

// P2-6 (#306): the streak recheck must also run for a starving plan. The old
// code skipped it whenever skipReconnectCooldown was set, and a starving plan
// carries that flag — so a real recovery observed through observe() could not
// veto the close. Only a valve plan (no samples at all) may skip it.
func TestVaneP2StarvingPlanStillRechecksRecovery(t *testing.T) {
	group, _, flow, plan := newSyncRecheckFlow(t)
	plan.skipReconnectCooldown = true
	action := flow.policyActionForPlan(plan, syncRecheckSample(), 3, false)
	flow.mu.Lock()
	flow.lowWindows = 3
	flow.mu.Unlock()
	flow.observe(vaneThroughputObservation{
		BitsPerSecond: 12_000_000, TotalBytes: 8 << 20, Age: 60 * time.Second,
	})
	flow.mu.Lock()
	lowAfter := flow.lowWindows
	flow.mu.Unlock()
	require.Equal(t, 2, lowAfter, "the fast window decays the streak by one")

	require.False(t, action(), "a starving plan must still honour a real recovery")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Rejections["recovered"])
}

// P2-7 (#306): a segment that blows past max-age must publish the stale
// segment's empty window (its own byte count, its real duration) before it
// resets, so noteEmptyWindow / the §E valve still count the trickle the reset
// dropped.
func TestVaneP2SegmentMaxAgeResetEmitsEmptyWindow(t *testing.T) {
	clock := newVaneConnTestClock()
	controlled := newVaneControlledConn(&vaneConnTestConn{}, clock, nil, nil, nil)
	observed, ok := controlled.(*vaneObservedConn)
	require.True(t, ok)

	type emptyWindow struct {
		bytes int64
		age   time.Duration
	}
	var got []emptyWindow
	observed.setOnEmptyWindow(func(bytes int64, age time.Duration) {
		got = append(got, emptyWindow{bytes: bytes, age: age})
	})

	start := clock.Now()
	observed.observeRead(start, 1024, true)                     // seeds the segment
	observed.observeRead(start.Add(61*time.Second), 1024, true) // >2s gap and >60s age

	require.Len(t, got, 1, "a max-age reset must publish the stale segment's empty window")
	require.EqualValues(t, 1024, got[0].bytes, "the stale window carries the segment's own byte count, not zero")
	require.GreaterOrEqual(t, got[0].age, 60*time.Second,
		"the empty window carries the stale segment's real duration")
}

// P2-7 boundary (#309 review): the stale segment's own bytes still go through
// noteEmptyWindow's RATE gate. A stale window that carried a real trickle
// (16 KiB over 61 s, ~2.1 kbps) clears the streak; zeroing the count made
// every stale window count as empty.
func TestVaneP2SegmentMaxAgeEmptyWindowKeepsRealTrickle(t *testing.T) {
	clock := newVaneConnTestClock()
	controlled := newVaneControlledConn(&vaneConnTestConn{}, clock, nil, nil, nil)
	observed, ok := controlled.(*vaneObservedConn)
	require.True(t, ok)

	var gotBytes int64
	var gotAge time.Duration
	observed.setOnEmptyWindow(func(bytes int64, age time.Duration) {
		gotBytes, gotAge = bytes, age
	})

	start := clock.Now()
	observed.observeRead(start, 16*1024, true)                  // seeds the stale segment
	observed.observeRead(start.Add(61*time.Second), 1024, true) // >2s gap and >60s age
	require.Equal(t, int64(16*1024), gotBytes,
		"the stale window reports the segment's own byte count")

	group, _, _, _, _, flow, _, _, _, _ := newValveRig(t, 2_000_000)

	// From a zero streak the stale trickle must not start one. Under the old
	// zeroed bytes this window counts as empty and lifts the streak to 1.
	flow.noteEmptyWindow(gotBytes, gotAge)
	require.Zero(t, vaneP2ValveStreak(flow),
		"a real trickle in the stale window must not count toward the valve")
	require.Zero(t, valveEventCount(t, group), "the valve must not fire on a real trickle")

	// From a pre-existing streak it must clear it via the RATE branch, not by
	// incrementing to the threshold and firing the valve (which also resets to 0).
	flow.noteEmptyWindow(0, vaneThroughputWindow)
	require.Equal(t, 1, vaneP2ValveStreak(flow))
	flow.noteEmptyWindow(gotBytes, gotAge)
	require.Zero(t, vaneP2ValveStreak(flow),
		"a real trickle in the stale window must clear the streak, not count as empty")
	require.Zero(t, valveEventCount(t, group),
		"the streak must clear via the rate gate, not by triggering the valve")
}

// #307 P2-2: an unmeasured capacity verdict must only clear the pending marker.
// Promoting pendingSignalLows into lowWindows made "the probe never measured"
// equivalent to a limited verdict, switching a flow whose windows were never
// verified.
func TestVaneP2UnmeasuredVerdictDoesNotPromotePending(t *testing.T) {
	_, _, flow := newVaneCapacityEpisodeRig(t, nil,
		vaneProbeResult{valid: false, reason: "probe-invalid"})
	flow.mu.Lock()
	flow.pendingSignalLows = 2
	flow.lowWindows = 0
	flow.verifying = false
	epoch := flow.capacityEpoch
	flow.mu.Unlock()

	require.True(t, flow.applyCapacityVerdict(flow.group.clock.Now(),
		vaneCapacityOutcome{measured: false, reason: "probe-invalid", windowBPS: 100_000}, epoch))

	flow.mu.Lock()
	defer flow.mu.Unlock()
	require.Zero(t, flow.pendingSignalLows, "an unmeasured verdict only clears the pending marker")
	require.Zero(t, flow.lowWindows, "an unmeasured verdict must not promote pending windows into the streak")
	// verifying is cleared by the capacity goroutine's deferred collector, not by
	// applyCapacityVerdict (see #306 P2-9); this test only owns the pending/streak
	// promotion, so it must not assert the cleanup ownership here.
}

// P2-5 (#306): identity/nodeEpoch are construction parameters, so a flow is
// never visible in the watchdog set with a zero identity. The hammer subtest
// makes a publish-then-write ordering race with a concurrent reader; on the old
// code -race reports a data race and this test trips.
func TestVaneP2FlowIdentityPublishedBeforeTrack(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	t.Cleanup(func() { _ = group.Close() })
	metadata := &C.Metadata{Host: "rr-id.googlevideo.com", DstPort: 443, NetWork: C.TCP}

	flow := newVaneFlowWithIdentity(group, "alpha", metadata, "alpha-id", 7)
	require.NotNil(t, flow)
	group.flowsMu.Lock()
	_, tracked := group.flowSet[flow]
	group.flowsMu.Unlock()
	require.True(t, tracked, "the constructor publishes the flow before returning")
	flow.mu.Lock()
	require.Equal(t, "alpha-id", flow.identity)
	require.Equal(t, uint64(7), flow.nodeEpoch)
	flow.mu.Unlock()
	t.Cleanup(flow.releaseActiveFlowCount)

	// Hammer the publish path while a reader scans the watchdog set. The
	// identity is immutable after construction, so these reads are safe; the
	// old post-publish write was not.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			group.flowsMu.Lock()
			for f := range group.flowSet {
				_ = f.identity
				_ = f.nodeEpoch
			}
			group.flowsMu.Unlock()
		}
	}()
	for i := 0; i < 200; i++ {
		f := newVaneFlowWithIdentity(group, "alpha", metadata, "alpha-id", uint64(i+1))
		require.NotNil(t, f)
		group.forgetFlow(f)
		f.releaseActiveFlowCount()
	}
	close(stop)
	wg.Wait()
}

// newVaneLongStallRaceRig builds the idle-socket rig the long-stall race tests
// use: node-level throughput evidence removed so prepare finds no known-good
// plan and escalation goes through the race scheduler, with a caller-supplied
// probe verdict.
func newVaneLongStallRaceRig(t *testing.T, probe vaneProbeResult) *vaneIdleSocketRig {
	t.Helper()
	rig := newVaneIdleSocketRig(t, "beta")
	rig.group.mu.Lock()
	rig.group.learning.mu.Lock()
	if state := rig.group.nodeControls["beta"]; state != nil {
		state.recentTCPThroughput = vaneRecentThroughput{}
	}
	rig.group.learning.mu.Unlock()
	rig.group.mu.Unlock()
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	rig.group.racing.url = endpoint
	rig.group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return true }
	rig.group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		return probe
	}
	return rig
}
