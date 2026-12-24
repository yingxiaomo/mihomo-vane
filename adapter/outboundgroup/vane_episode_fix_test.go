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

// #8 CAPACITY-EPISODE: a verdict belongs to the low episode it arbitrated. A
// check still in flight when that episode ends must not write limitedAt, count
// the next episode's pending windows, or drop a streak the next round built.
// The fixtures below block the capacity check until the test lets it land, so
// the episode transition happens while the verdict is in flight.

func vaneFlowVerifying(flow *vaneFlow) bool {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.verifying
}

func vaneFlowLongStallEscalated(flow *vaneFlow) bool {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.longStallEscalated
}

func vaneFlowLongStallPending(flow *vaneFlow) bool {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.longStallPending != 0
}

// vaneCapacityEpisodeWindow is the steady-slow window: 2 Mbps is below the
// rig's 3 Mbps line but at the flow's own 2 Mbps steady rate, so it is a
// pending low that waits for a capacity verdict.
func vaneCapacityEpisodeWindow() vaneThroughputObservation {
	return vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
}

func vaneCapacityEpisodeNonLow() vaneThroughputObservation {
	return vaneThroughputObservation{BitsPerSecond: 10_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
}

// newVaneCapacityEpisodeRig builds a live rig whose capacity check blocks on
// release (when non-nil) and then returns verdict. The flow is pinned to a
// 2 Mbps steady rate so a 2 Mbps window is a pending low.
func newVaneCapacityEpisodeRig(t *testing.T, release <-chan struct{}, verdict vaneProbeResult) (*Vane, *vaneConnTestClock, *vaneFlow) {
	t.Helper()
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		if release != nil {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return verdict
	}
	flow.mu.Lock()
	flow.steadyBPS, flow.steadyWindows = 2_000_000, 2
	flow.mu.Unlock()
	return group, clock, flow
}

func vaneLimitedProbeResult(limit int64) vaneProbeResult {
	return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 1_000_000}
}

func vanePacedProbeResult(limit int64) vaneProbeResult {
	return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 40_000_000}
}

// vaneAbortFlowAsSiblingClose runs the production sibling-close path so the
// test exercises the real abort transition (aborted + capacity-epoch bump)
// instead of assigning the field. The flow must carry its own recent low
// evidence for the close to fire.
func vaneAbortFlowAsSiblingClose(t *testing.T, flow *vaneFlow, now time.Time) {
	t.Helper()
	flow.mu.Lock()
	flow.lowWindows = flow.group.flow.lowWindows
	flow.hasSample = true
	flow.lastSample = vaneThroughputObservation{BitsPerSecond: 1_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second}
	flow.lastSampleAt = now
	flow.mu.Unlock()
	plan := vaneReconnectPlan{targetKey: flow.targetKey, current: flow.candidate, challenger: "beta"}
	require.True(t, flow.siblingCloseAction(plan, vaneThroughputObservation{BitsPerSecond: 1_000_000})(),
		"the sibling close aborts the flow")
}

func TestVaneCapacityVerdictStaysInItsEpisode(t *testing.T) {
	t.Run("recovery during the probe discards the verdict", func(t *testing.T) {
		release := make(chan struct{})
		_, clock, flow := newVaneCapacityEpisodeRig(t, release, vaneLimitedProbeResult(vaneVerifyProbeBytes))
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		require.True(t, vaneFlowVerifying(flow), "the pending low armed the check")

		// A real healthy window ends the episode while the check is in flight.
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(vaneCapacityEpisodeNonLow()))
		// The next episode's pending window must not be confirmed by the
		// previous episode's verdict.
		flow.mu.Lock()
		flow.steadyBPS, flow.steadyWindows = 2_000_000, 2
		flow.mu.Unlock()
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		flow.mu.Lock()
		require.Equal(t, 1, flow.pendingSignalLows, "the new episode's window is pending")
		require.Zero(t, flow.lowWindows)
		flow.mu.Unlock()

		close(release)
		require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) }, time.Second, time.Millisecond)
		flow.mu.Lock()
		require.True(t, flow.limitedAt.IsZero(), "a verdict from the previous episode must not mark the node limited")
		require.Zero(t, flow.lowWindows, "and must not confirm the new episode's pending window")
		require.Equal(t, 1, flow.pendingSignalLows, "the window still waits for the new episode's own verdict")
		flow.mu.Unlock()
	})

	t.Run("an expired limited verdict re-arms verification", func(t *testing.T) {
		release := make(chan struct{})
		_, clock, flow := newVaneCapacityEpisodeRig(t, release, vaneLimitedProbeResult(vaneVerifyProbeBytes))
		flow.mu.Lock()
		flow.limitedAt = clock.Now().Add(-vaneLimitedVerdictTTL - time.Second)
		flow.mu.Unlock()
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		flow.mu.Lock()
		require.Equal(t, 1, flow.pendingSignalLows, "the expired verdict must not silence the window")
		require.Zero(t, flow.lowWindows, "the window waits for a fresh verdict instead of counting")
		flow.mu.Unlock()

		close(release)
		require.Eventually(t, func() bool { return vaneFlowLowWindows(flow) == 1 }, time.Second, time.Millisecond,
			"the fresh verdict confirms the window that waited for it")
		flow.mu.Lock()
		require.False(t, flow.limitedAt.IsZero(), "a fresh limited verdict is recorded again")
		flow.mu.Unlock()
	})

	t.Run("a closed flow records no limited verdict", func(t *testing.T) {
		release := make(chan struct{})
		_, _, flow := newVaneCapacityEpisodeRig(t, release, vaneLimitedProbeResult(vaneVerifyProbeBytes))
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		flow.markClosed()
		flow.mu.Lock()
		flow.lowWindows = 3
		flow.mu.Unlock()
		close(release)
		require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) }, time.Second, time.Millisecond)
		flow.mu.Lock()
		require.True(t, flow.limitedAt.IsZero(), "a closed flow must not be marked limited")
		require.Equal(t, 3, flow.lowWindows, "and its streak must not be confirmed by a stale verdict")
		flow.mu.Unlock()
	})

	t.Run("a closed flow keeps the streak a paced verdict would drop", func(t *testing.T) {
		release := make(chan struct{})
		_, _, flow := newVaneCapacityEpisodeRig(t, release, vanePacedProbeResult(vaneVerifyProbeBytes))
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		flow.markClosed()
		flow.mu.Lock()
		flow.lowWindows = 3
		flow.mu.Unlock()
		close(release)
		require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) }, time.Second, time.Millisecond)
		flow.mu.Lock()
		require.Equal(t, 3, flow.lowWindows, "a stale paced verdict must not drop the new round's streak")
		require.True(t, flow.pacedAt.IsZero(), "and must not vouch for the node")
		flow.mu.Unlock()
	})

	// ABORTED: a committed switch or a fan-out sibling close ends the low
	// episode too, so an in-flight verdict must not land on the connection
	// that is already leaving.
	t.Run("an aborted flow records no limited verdict", func(t *testing.T) {
		release := make(chan struct{})
		_, clock, flow := newVaneCapacityEpisodeRig(t, release, vaneLimitedProbeResult(vaneVerifyProbeBytes))
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		require.True(t, vaneFlowVerifying(flow), "the pending low armed the check")
		vaneAbortFlowAsSiblingClose(t, flow, clock.Now())
		close(release)
		require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) }, time.Second, time.Millisecond)
		flow.mu.Lock()
		require.True(t, flow.limitedAt.IsZero(), "an aborted flow must not be marked limited")
		require.Equal(t, flow.group.flow.lowWindows, flow.lowWindows,
			"a stale verdict must not confirm the pending window on an aborted flow")
		require.Equal(t, 1, flow.pendingSignalLows,
			"the pending window still belongs to the aborted episode")
		flow.mu.Unlock()
		flow.group.mu.Lock()
		require.Empty(t, flow.group.targetEvidence, "no group evidence may be written for an aborted flow")
		flow.group.mu.Unlock()
		require.Eventually(t, func() bool {
			return flow.group.VaneDiagnostics().Counters.CapacityStale == 1
		}, time.Second, time.Millisecond, "the discarded measured verdict lands in CapacityStale")
	})

	// An unmeasured (probe-invalid) outcome on an aborted flow was never a
	// verdict: it files under CapacityUnmeasured, not CapacityStale. Only a
	// measured verdict discarded by the epoch is stale.
	t.Run("an aborted flow files an invalid probe as unmeasured, not stale", func(t *testing.T) {
		release := make(chan struct{})
		_, clock, flow := newVaneCapacityEpisodeRig(t, release,
			vaneProbeResult{valid: false, reason: "probe-invalid"})
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		require.True(t, vaneFlowVerifying(flow), "the pending low armed the check")
		vaneAbortFlowAsSiblingClose(t, flow, clock.Now())
		close(release)
		require.Eventually(t, func() bool {
			counters := flow.group.VaneDiagnostics().Counters
			return counters.CapacityChecks == 1
		}, time.Second, time.Millisecond)
		counters := flow.group.VaneDiagnostics().Counters
		require.Equal(t, uint64(1), counters.CapacityUnmeasured,
			"an invalid probe never measured the node")
		require.Zero(t, counters.CapacityStale,
			"only a discarded measured verdict is stale")
		require.Zero(t, counters.CapacityLimited)
		require.Zero(t, counters.CapacityPaced)
	})

	t.Run("an aborted flow keeps the streak a paced verdict would drop", func(t *testing.T) {
		release := make(chan struct{})
		_, clock, flow := newVaneCapacityEpisodeRig(t, release, vanePacedProbeResult(vaneVerifyProbeBytes))
		require.Nil(t, flow.observe(vaneCapacityEpisodeWindow()))
		vaneAbortFlowAsSiblingClose(t, flow, clock.Now())
		close(release)
		require.Eventually(t, func() bool { return !vaneFlowVerifying(flow) }, time.Second, time.Millisecond)
		flow.mu.Lock()
		require.Equal(t, flow.group.flow.lowWindows, flow.lowWindows,
			"a stale paced verdict must not drop an aborted flow's streak")
		require.True(t, flow.pacedAt.IsZero(), "and must not vouch for the node")
		flow.mu.Unlock()
	})
}

// #9 LONG-STALL: the one shot is consumed by the long-stall race's commit, not
// by the decision to escalate and not by merely scheduling the race. A tick the
// race engine rejects must leave the flow able to escalate again; a scheduled
// race holds the claim until its plan commits (and only the commit spends it);
// a real healthy window gets it back.
func TestVaneLongStallMarkerFollowsTheScheduledRace(t *testing.T) {
	newRig := func(t *testing.T) *vaneIdleSocketRig {
		t.Helper()
		rig := newVaneIdleSocketRig(t, "beta")
		// Drop the seeded node-level throughput evidence: prepareReconnect then
		// reports no-evidence-candidate (no knownGood baseline plan) and the
		// long-stall escalation has to go through the race scheduler this test
		// is about.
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
			return vaneProbeResult{
				valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap,
				duration: time.Second, lowerBoundBPS: 100_000_000, capHit: true,
			}
		}
		return rig
	}

	t.Run("a rejected schedule keeps the shot", func(t *testing.T) {
		rig := newRig(t)
		// The race engine rejects this round on the no-winner cooldown, so
		// nothing is scheduled and the one shot must not be consumed.
		rig.group.racingRuntime.mu.Lock()
		rig.group.racingRuntime.noWinnerUntil[rig.idle.targetStateKey] = rig.clock.Now().Add(time.Hour)
		rig.group.racingRuntime.mu.Unlock()

		rig.clock.Advance(vaneLongStallSilence)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Zero(t, countVaneEvents(rig.group, "long-stall-escalated", ""),
			"a rejected race scheduled nothing, so the counter must not move")
		require.False(t, vaneFlowLongStallEscalated(rig.idle), "a rejected race must not consume the one shot")
		require.Empty(t, rig.submitted)

		// The next tick still escalates and tries again.
		rig.clock.Advance(vaneWatchdogTick)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Zero(t, countVaneEvents(rig.group, "long-stall-escalated", ""),
			"the retry is still a decision, not a scheduled race")
		require.False(t, vaneFlowLongStallEscalated(rig.idle))
		require.Empty(t, rig.submitted)
	})

	t.Run("a scheduled race spends the shot only when it commits", func(t *testing.T) {
		rig := newRig(t)
		rig.clock.Advance(vaneLongStallSilence)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		waitVaneRaceIdle(t, rig.group)
		require.Eventually(t, func() bool { return !vaneFlowLongStallPending(rig.idle) },
			2*time.Second, time.Millisecond, "the scheduled race settles")
		require.Equal(t, 1, countVaneEvents(rig.group, "long-stall-escalated", ""))
		require.False(t, vaneFlowLongStallEscalated(rig.idle),
			"a scheduled race that has not committed is not a spent shot")
		require.Len(t, rig.actions, 1)
		require.True(t, rig.actions[0](), "the planned handoff commits")
		require.True(t, vaneFlowLongStallEscalated(rig.idle), "the commit consumes the shot")

		// A later tick is blocked by the consumed shot.
		rig.clock.Advance(vaneWatchdogTick)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Equal(t, 1, countVaneEvents(rig.group, "long-stall-escalated", ""),
			"the shot is not spent twice")
	})

	t.Run("a real healthy window resets the one shot", func(t *testing.T) {
		rig := newRig(t)
		rig.idle.mu.Lock()
		rig.idle.longStallEscalated = true
		rig.idle.mu.Unlock()

		// A real healthy window is a new episode: the shot comes back.
		require.Nil(t, rig.idle.observe(vaneThroughputObservation{
			BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true,
		}))
		require.False(t, vaneFlowLongStallEscalated(rig.idle), "recovery resets the one shot")
	})
}

// #10 BACKLOG-FIRST: a client that is not reading is not evidence about the
// node, so the watchdog must excuse the silence before spending the tick's
// liveness allowance — and a graced synthetic window must not earn the probe
// eligibility that the first-window protection depends on.
func TestVaneBackloggedSilenceSpendsNoLivenessAndEarnsNoProbe(t *testing.T) {
	t.Run("no liveness handshake while the client is behind", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		var handshakes atomic.Int32
		rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
			handshakes.Add(1)
			return false
		}
		rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 5*time.Second)
		rig.idle.mu.Lock()
		rig.idle.backloggedAt = rig.clock.Now()
		rig.idle.mu.Unlock()
		rig.idle.observeSyntheticStall(rig.clock.Now())

		require.Zero(t, handshakes.Load(), "a backlogged client is not evidence about the node")
		require.Zero(t, rig.group.VaneDiagnostics().Counters.LivenessDead)
		require.Empty(t, rig.actions)
		require.Zero(t, countVaneEvents(rig.group, "long-stall-escalated", ""))
		require.Zero(t, vaneFlowLowWindows(rig.idle))
	})

	t.Run("a graced synthetic earns no probe eligibility", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return true }
		rig.idle.mu.Lock()
		rig.idle.lowWindows = 3
		rig.idle.mu.Unlock()

		for i := 0; i < 2; i++ {
			rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 5*time.Second)
			rig.idle.mu.Lock()
			rig.idle.backloggedAt = rig.clock.Now()
			rig.idle.mu.Unlock()
			rig.idle.observeSyntheticStall(rig.clock.Now())
		}
		require.Zero(t, vaneFlowLowWindows(rig.idle), "the graced window still clears the streak")
		rig.idle.mu.Lock()
		require.Zero(t, rig.idle.syntheticLowWindows, "graced windows are not evidence of a stall")
		rig.idle.mu.Unlock()
		require.True(t, rig.idle.shouldSkipWeakEvidenceProbe(vaneThroughputObservation{synthetic: true, BitsPerSecond: 1}),
			"the first-window protection must still hold when the grace expires")

		// Without the backlog the same window counts, so the protection is
		// about the grace, not about never counting.
		rig.idle.mu.Lock()
		rig.idle.backloggedAt = time.Time{}
		rig.idle.mu.Unlock()
		rig.idle.observe(vaneThroughputObservation{
			BitsPerSecond: 1, untrusted: true, synthetic: true,
			silence: vaneStallSilence, TotalBytes: 8 << 20, Age: 40 * time.Second,
		})
		rig.idle.mu.Lock()
		require.Equal(t, 1, rig.idle.syntheticLowWindows)
		rig.idle.mu.Unlock()
	})

	// ZERO-SAMPLE: a flow that never produced a sample takes the other branch
	// of the watchdog, which ages from flow start. It must run the same
	// backlog-first excuse before spending the tick's liveness allowance.
	t.Run("the zero-sample branch also excuses backlog before liveness", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		var handshakes atomic.Int32
		rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
			handshakes.Add(1)
			return false
		}
		rig.clock.Advance(vaneZeroSampleSilence + time.Second)
		rig.idle.mu.Lock()
		rig.idle.backloggedAt = rig.clock.Now()
		rig.idle.mu.Unlock()
		rig.idle.observeSyntheticStall(rig.clock.Now())

		require.Zero(t, handshakes.Load(), "a backlogged zero-sample flow must not spend a handshake")
		require.Zero(t, rig.group.VaneDiagnostics().Counters.LivenessDead)
		require.Zero(t, vaneFlowLowWindows(rig.idle))
		require.Zero(t, countVaneEvents(rig.group, "long-stall-escalated", ""))
		rig.idle.mu.Lock()
		require.Zero(t, rig.idle.syntheticLowWindows, "a graced window earns no probe eligibility")
		rig.idle.mu.Unlock()
	})
}
