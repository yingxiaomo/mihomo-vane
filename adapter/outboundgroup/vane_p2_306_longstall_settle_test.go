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

// These tests pin the review follow-ups on the #306 P2-2/P2-3/P2-6 fixes:
//
//   - a long-stall one-shot is spent only by a commit that really happened.
//     Every outcome that schedules a race without committing (observe
//     would-commit, recovered, stale generation, rejected commit, dropped
//     plan, no winner) must release the claim so the flow can escalate again
//     once cooldown and budget allow.
//   - a recently-fast graced window must not arm a capacity probe or let a
//     paced verdict overwrite the flow's steady rate.
//   - a backlog stamp in the future beyond clock-skew tolerance is corrupt,
//     not active.
//   - the paced veto covers baseline plans, not only target-commit plans.

// newVaneLongStallSettleRig builds a long-stall race rig whose probe blocks
// until the test releases it, so each non-commit outcome can be staged while
// the race is genuinely in flight. Cached capability and target evidence are
// cleared so the race has to go through the probe (and therefore the block).
func newVaneLongStallSettleRig(t *testing.T, mode vaneSwitchMode) (*vaneIdleSocketRig, chan struct{}, chan struct{}) {
	t.Helper()
	rig := newVaneLongStallRaceRig(t, vaneProbeResult{})
	group := rig.group
	// configureVaneSwitchForTest replaces the racing config, so it runs before
	// the endpoint, budget, liveness and blocking probe are installed.
	configureVaneSwitchForTest(t, group, mode)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return true }
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return vaneProbeResult{valid: false, reason: "cancelled"}
		}
		return vaneProbeResult{
			valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap,
			duration: time.Second, lowerBoundBPS: 100_000_000, capHit: true,
		}
	}
	group.mu.Lock()
	group.targetEvidence = map[vaneTargetEvidenceKey]vaneTargetEvidence{}
	group.mu.Unlock()
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities = map[vaneMemberLease]vaneCapabilityRecord{}
	group.racingRuntime.mu.Unlock()
	return rig, entered, release
}

func vaneLongStallSyntheticSample() vaneThroughputObservation {
	return vaneThroughputObservation{
		BitsPerSecond: 1,
		untrusted:     true,
		synthetic:     true,
		silence:       vaneLongStallSilence,
		Age:           vaneLongStallSilence,
	}
}

func waitVaneLongStallProbe(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the long-stall race never reached the probe")
	}
}

func waitVaneLongStallSettled(t *testing.T, flow *vaneFlow) {
	t.Helper()
	require.Eventually(t, func() bool { return !vaneFlowLongStallPending(flow) },
		2*time.Second, time.Millisecond, "the long-stall claim must be settled")
}

// startVaneLongStallLiveRace drives the production synthetic-stall entry point
// so the flow enters the live race path the same way the watchdog does.
func startVaneLongStallLiveRace(t *testing.T, rig *vaneIdleSocketRig, entered <-chan struct{}) {
	t.Helper()
	rig.clock.Advance(vaneLongStallSilence)
	rig.idle.observeSyntheticStall(rig.clock.Now())
	waitVaneLongStallProbe(t, entered)
	require.True(t, vaneFlowLongStallPending(rig.idle), "the scheduled race holds the long-stall claim")
	require.False(t, vaneFlowLongStallEscalated(rig.idle), "a scheduled race is not a spent shot")
}

func TestVaneP2LongStallShotSettlesOnRealCommit(t *testing.T) {
	t.Run("observe would-commit releases the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchObserve)
		// In observe mode a low streak that reaches the trigger is what a race
		// reports on; the flow is not recovered, so the callback reaches the
		// observe branch rather than returning early as recovered.
		rig.idle.mu.Lock()
		rig.idle.lowWindows = rig.group.flow.lowWindows
		rig.idle.mu.Unlock()
		rig.idle.scheduleRaceWithCooldown(vaneLongStallSyntheticSample(), rig.group.flow.lowWindows, true, false)
		waitVaneLongStallProbe(t, entered)
		require.True(t, vaneFlowLongStallPending(rig.idle))

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"observe mode only reports, so the shot must not be spent")
		require.Equal(t, 1, countVaneEvents(rig.group, "handoff-would-commit", "probe"))
		require.Equal(t, 1, countVaneEvents(rig.group, "long-stall-escalated", ""))
	})

	t.Run("flow recovered releases the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchLive)
		startVaneLongStallLiveRace(t, rig, entered)
		// A healthy window landed while the race was probing: the streak fell
		// below the trigger, so the race result belongs to the previous round.
		rig.idle.mu.Lock()
		rig.idle.lowWindows = 0
		rig.idle.mu.Unlock()

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"a race whose result is discarded as recovered never committed")
		require.GreaterOrEqual(t, countVaneEvents(rig.group, "reconnect-rejected", "flow-recovered"), 1)
	})

	t.Run("stale generation releases the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchLive)
		startVaneLongStallLiveRace(t, rig, entered)
		rig.idle.mu.Lock()
		rig.idle.raceToken = 0
		rig.idle.mu.Unlock()

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"a stale race never committed, so the shot is still available")
		require.GreaterOrEqual(t, countVaneEvents(rig.group, "race-stale", ""), 1)
	})

	t.Run("commit rejected releases the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchLive)
		var commits atomic.Int32
		rig.idle.setPolicySubmitter(func(action vanePolicyAction, _ bool) {
			if action() {
				commits.Add(1)
			}
		})
		startVaneLongStallLiveRace(t, rig, entered)
		// The challenger is cooled while the race is in flight: the plan is
		// built and submitted, but the commit gate refuses it.
		rig.group.mu.Lock()
		rig.group.learning.mu.Lock()
		rig.group.coolNodeLocked("beta", rig.clock.Now().Add(time.Minute), false)
		rig.group.learning.mu.Unlock()
		rig.group.mu.Unlock()

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.Zero(t, commits.Load(), "the cooled challenger must be rejected at commit")
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"a rejected commit never spent the shot")
		require.GreaterOrEqual(t, countVaneEvents(rig.group, "reconnect-rejected", ""), 1)
		require.Equal(t, 1, countVaneEvents(rig.group, "handoff-would-commit", "probe"))
	})

	t.Run("commit success spends the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchLive)
		var commits atomic.Int32
		rig.idle.setPolicySubmitter(func(action vanePolicyAction, _ bool) {
			if action() {
				commits.Add(1)
			}
		})
		startVaneLongStallLiveRace(t, rig, entered)

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.Eventually(t, func() bool { return commits.Load() == 1 },
			2*time.Second, time.Millisecond, "the live plan commits")
		require.True(t, vaneFlowLongStallEscalated(rig.idle),
			"only the commit spends the long-stall one shot")
	})

	t.Run("dropped plan releases the claim", func(t *testing.T) {
		rig, entered, release := newVaneLongStallSettleRig(t, vaneSwitchLive)
		// A submitter that never runs the action (aborted connection, closed
		// lifecycle) must not leave the claim pending forever.
		rig.idle.setPolicySubmitter(func(vanePolicyAction, bool) {})
		startVaneLongStallLiveRace(t, rig, entered)

		close(release)
		waitVaneRaceIdle(t, rig.group)
		waitVaneLongStallSettled(t, rig.idle)
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"a plan that was never executed did not commit")
		require.Equal(t, 1, countVaneEvents(rig.group, "handoff-would-commit", "probe"))
	})
}

// P2-2 (#306): a recently-fast graced window is no evidence about the node.
// It must not arm a capacity probe, and the 20 Mbps steady rate of a healthy
// flow must survive a 100 kbps client-side dip untouched.
func TestVaneP2RecentlyFastWindowKeepsSteadyRate(t *testing.T) {
	group, clock, flow := newVaneCapacityEpisodeRig(t, nil, vaneProbeResult{})
	var capacityCalls atomic.Int32
	group.racing.capacity = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		capacityCalls.Add(1)
		return vanePacedProbeResult(vaneVerifyProbeBytes)
	}

	flow.mu.Lock()
	flow.steadyBPS, flow.steadyWindows = 20_000_000, 2
	// The flow was fast a moment ago; this low window arrives inside the
	// recently-fast grace.
	flow.lastNonLowAt = clock.Now()
	flow.mu.Unlock()

	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 100_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true,
	}))
	// Give any armed probe time to land before asserting it never ran.
	require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) },
		2*time.Second, time.Millisecond, "any armed probe settled")

	require.Zero(t, capacityCalls.Load(), "a recently-fast window must not arm a capacity probe")
	flow.mu.Lock()
	require.Equal(t, 20_000_000.0, flow.steadyBPS, "a graced low window must not overwrite the steady rate")
	require.Equal(t, 2, flow.steadyWindows)
	flow.mu.Unlock()
	require.Equal(t, 1, countVaneEvents(group, "low-window-graced", "recently-fast"))
}

// backlogGraceActive: a backlog stamp further ahead than clock-skew tolerance
// allows is corrupt, not fresh. Accepting it made now.Sub negative, so the
// grace stayed "active" for the whole window after the clock caught up.
func TestVaneP2BacklogFutureStampNotActive(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	require.False(t, backlogGraceActive(now.Add(vaneFutureStampTolerance+time.Second), now),
		"a stamp beyond skew tolerance is corrupt")
	require.True(t, backlogGraceActive(now.Add(vaneFutureStampTolerance), now),
		"a stamp within skew tolerance is still a fresh sighting")
	require.True(t, backlogGraceActive(now.Add(-time.Second), now))
	require.False(t, backlogGraceActive(now.Add(-vaneBacklogGrace), now),
		"the grace window itself expires")
	require.False(t, backlogGraceActive(time.Time{}, now))

	// End to end: a corrupt future stamp must not excuse a low window, so the
	// low counts toward the streak instead of resetting it to zero.
	group, clock, flow := newVaneCapacityEpisodeRig(t, nil, vaneProbeResult{})
	flow.mu.Lock()
	flow.steadyBPS, flow.steadyWindows = 20_000_000, 2
	flow.lowWindows = 1
	flow.backloggedAt = clock.Now().Add(vaneFutureStampTolerance + time.Second)
	flow.mu.Unlock()

	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 100_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true,
	}))
	flow.mu.Lock()
	require.Equal(t, 2, flow.lowWindows, "a future stamp must not act as a fresh backlog sighting")
	flow.mu.Unlock()
	require.Zero(t, countVaneEvents(group, "low-window-graced", "client-backlog"))
}

// P2-6 (#306): the paced veto must cover baseline plans too, not only the
// targetCommit plans that are not valve plans. A paced verdict proves the
// node has headroom, so no queued baseline close may fire on its watch.
func TestVaneP2PacedVetoCoversBaselinePlan(t *testing.T) {
	group, clock, flow, plan := newSyncRecheckFlow(t)
	require.False(t, plan.valvePlan, "this is a baseline plan")
	flow.mu.Lock()
	flow.lowWindows = 3
	flow.pacedAt = clock.Now()
	flow.mu.Unlock()

	action := flow.policyActionForPlan(plan, syncRecheckSample(), 3, false)
	require.False(t, action(), "a paced verdict must veto a baseline plan")
	require.Equal(t, 1, countVaneEvents(group, "reconnect-rejected", "capacity-paced"))
}
