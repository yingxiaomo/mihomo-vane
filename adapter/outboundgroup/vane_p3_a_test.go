package outboundgroup

// P3 batch A (#229-#231, #234, #236-#238): root-cause fixes for the
// 2026-12-10 full-review findings. Each test names the issue it pins.

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/stretchr/testify/require"
)

// #229: a just-switched, well-buffered flow that delivered a sample since the
// switch must be judged against its buffer-derived tolerance, not the
// handoff deadline. The sample below has a 1s verdict window (under the 3s
// minimum), so it counts as delivered without settling the handoff away.
func TestVaneP3A_HandoffDeadlineDoesNotCutBufferedFlow(t *testing.T) {
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	token := decision.handoff
	require.NotNil(t, token, "the pick must claim the committed handoff")
	flow := newVaneFlow(group, beta.Name(), metadata, token)
	require.NotNil(t, flow)
	flow.identity, flow.nodeEpoch = decision.identity, decision.nodeEpoch
	flow.setPolicySubmitter(func(vanePolicyAction, bool) {})
	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 40_000_000, TotalBytes: 32 << 20,
		Duration: time.Second, Age: time.Second, Delivered: true,
	}))
	require.Equal(t, vaneStallToleranceMax, stallToleranceForTest(t, flow),
		"32 MB banked is a full 180 s of buffer at the 1 bps test demand")

	var checks atomic.Int32
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
		checks.Add(1)
		return true
	}
	// 115 s of silence: past the 110 s handoff-deadline threshold, inside
	// the 180 s buffer tolerance. The deadline must not judge it stalled.
	clock.Advance(115 * time.Second)
	flow.observeSyntheticStall(clock.Now())
	require.Zero(t, checks.Load(),
		"a measured, well-buffered flow must not be judged stalled at the handoff deadline")
	// 190 s of silence: past the buffer tolerance, so the silence is judged.
	clock.Advance(75 * time.Second)
	flow.observeSyntheticStall(clock.Now())
	require.Equal(t, int32(1), checks.Load(),
		"past the buffer tolerance the silence is judged like any other stall")
}

// #230: two slow liveness handshakes must not serialize the watchdog tick.
// With a 400 ms handshake each, a serial tick takes 800 ms+; the pool
// finishes in about one handshake.
func TestVaneP3A_WatchdogTickJudgesFlowsConcurrently(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	var handshakes atomic.Int32
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool {
		time.Sleep(400 * time.Millisecond)
		handshakes.Add(1)
		return true
	}
	flows := []*vaneFlow{
		newVaneFlow(group, alpha.Name(), metadata),
		newVaneFlow(group, beta.Name(), metadata),
	}
	for _, flow := range flows {
		require.NotNil(t, flow)
		require.Nil(t, flow.observe(vaneThroughputObservation{
			BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true,
		}))
		group.trackFlow(flow)
	}
	clock.Advance(stallToleranceForTest(t, flows[0]) + time.Second)
	started := time.Now()
	group.runFlowWatchdogTick(clock.Now())
	elapsed := time.Since(started)
	require.Equal(t, int32(2), handshakes.Load(), "both flows' liveness checks must run")
	require.Equal(t, uint64(2), group.VaneDiagnostics().Counters.LivenessAlive)
	require.Less(t, elapsed, 700*time.Millisecond,
		"two 400 ms handshakes must overlap, not serialize into 800 ms+ (took %s)", elapsed)
}

// #234: a weak handoff discarded through the a.mu-only path owes the old
// node its full rest. A UDP pick never reaches the target-memory branch that
// used to be the only pick-time materialization, so the debt must be applied
// at the top of the pick instead.
func TestVaneP3A_WeakHandoffDebtAppliesOnUDPPick(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	plan.weakTrigger = true
	require.Empty(t, group.commitTargetHandoff(plan))
	// Fetch the pending weak token without claiming it: a claim would charge
	// the full rest at once and leave no debt to materialize. Snapshot
	// under the lock; never assert while holding it, or a failed assertion
	// exits with the lock held and Close deadlocks in cleanup.
	group.mu.Lock()
	var token *vaneHandoffToken
	for _, pending := range group.pendingHandoffs {
		token = pending.token
	}
	weak := token != nil && group.pendingHandoffs[token.id].weak
	group.mu.Unlock()
	require.NotNil(t, token)
	require.True(t, weak)

	// The a.mu-only discard records the debt but cannot materialize it: the
	// weak commit only rested alpha briefly, with no switch debt.
	group.discardTargetHandoff(token)
	now := clock.Now()
	group.mu.Lock()
	_, debtRecorded := group.weakHandoffDebts[vaneWeakHandoffDebtKey{name: alpha.Name(), identity: alpha.identity}]
	weakRest := group.nodes[alpha.Name()].cooldown.Sub(now)
	weakDebt := group.nodes[alpha.Name()].switchAway
	group.mu.Unlock()
	require.True(t, debtRecorded)
	require.Equal(t, vaneWeakSwitchAwayCooldown, weakRest,
		"the weak commit itself rests alpha only briefly")
	require.Zero(t, weakDebt)

	// A committing UDP pick must materialize the debt before ranking.
	picked := group.pickDecision(t.Context(), metadata, vaneTransportUDP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, beta.Name(), picked.proxy.Name(),
		"the unrested old node must not win the pick after its debt lands")
	group.mu.Lock()
	fullRest := group.nodes[alpha.Name()].cooldown.Sub(now)
	fullDebt := group.nodes[alpha.Name()].switchAway
	group.mu.Unlock()
	require.Equal(t, vaneSwitchAwayCooldown, fullRest,
		"the pick must charge the full switch-away rest")
	require.Equal(t, 1, fullDebt)
}

// #236: a valid probe that lands after the race decided is still a paid,
// banked measurement: it counts as a success with its bytes.
func TestVaneP3A_SurplusProbeCountsAsSuccess(t *testing.T) {
	clock := newVaneConnTestClock()
	diagnostics := newVaneDiagnostics("p3a-test", clock)
	diagnostics.record(vaneDiagnosticRecord{
		kind: "race-probe-surplus", reason: "cap-hit", totalBytes: 4 << 20,
	})
	counters := diagnostics.snapshot().Counters
	require.Equal(t, uint64(1), counters.ProbeCount)
	require.Equal(t, uint64(1), counters.ProbeSuccess)
	require.Equal(t, uint64(4<<20), counters.ProbeBytes)
	require.Zero(t, counters.ProbeInvalid)
	require.Zero(t, counters.ProbeCanceled)
}

// #237: the token-less long-stall escalation is its own counter, distinct
// from the unmeasured-landing valve path.
func TestVaneP3A_LongStallEscalatedCounts(t *testing.T) {
	clock := newVaneConnTestClock()
	diagnostics := newVaneDiagnostics("p3a-test", clock)
	diagnostics.record(vaneDiagnosticRecord{
		kind: "long-stall-escalated", reason: "live-silence-no-token",
	})
	counters := diagnostics.snapshot().Counters
	require.Equal(t, uint64(1), counters.LongStallEscalated)
	require.Zero(t, counters.StallAliveEscalated)
}

// collectVaneLogsForTarget drains the log subscription for events about one
// target. Unlike collectVaneLogs it keeps free-form lines too: the #238
// assertion is exactly that no free-form line exists, so filtering on
// "[vane]" would make it vacuous.
func collectVaneLogsForTarget(t *testing.T, sub <-chan log.Event, target string, wait time.Duration) []log.Event {
	t.Helper()
	var events []log.Event
	deadline := time.After(wait)
	for {
		select {
		case event := <-sub:
			if strings.Contains(event.Payload, "target="+target) {
				events = append(events, event)
			}
		case <-deadline:
			return events
		}
	}
}

// #238: the [vane] emitter is the single carrier for a switch. A
// buffer-credit deferral and a successful reconnect must each log once, in
// the [vane] format — no free-form duplicate.
func TestVaneP3A_SingleReconnectLogLine(t *testing.T) {
	t.Run("defer", func(t *testing.T) {
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		// The rig installs an event sink, which suppresses real log lines;
		// this test needs the real emitter, so drop the sink.
		group.diagnostics.sink = nil
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		target := "rr-observe.googlevideo.com"
		// Three low windows at 1 Mbps / 2.5 MB / 20 s: credit ~1 Mb against
		// a 5 Mb guard, so the third window defers on buffer credit.
		for i := 0; i < 3; i++ {
			require.Nil(t, flow.observe(vaneThroughputObservation{
				BitsPerSecond: 1_000_000, TotalBytes: (5 << 20) / 2, Age: 20 * time.Second,
			}))
			clock.Advance(time.Second)
		}
		require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.BufferCreditDeferrals)
		events := collectVaneLogsForTarget(t, sub, target, 300*time.Millisecond)
		require.NotEmpty(t, events, "the deferral must still log its [vane] line")
		for _, event := range events {
			require.NotContains(t, event.Payload, "Vane: defer reconnect",
				"the free-form duplicate must be gone")
		}
		require.True(t, func() bool {
			for _, event := range events {
				if strings.Contains(event.Payload, "[vane]") &&
					strings.Contains(event.Payload, "kind=buffer-credit-deferred") {
					return true
				}
			}
			return false
		}(), "one [vane] deferral line must carry the deferral, got %v", events)
	})

	t.Run("reconnect", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		// The rig installs an event sink, which suppresses real log lines;
		// this test needs the real emitter, so drop the sink.
		rig.group.diagnostics.sink = nil
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		rig.deliver(rig.idle, 40_000_000)
		rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return false }
		rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Len(t, rig.actions, 1)
		require.True(t, rig.actions[0]())
		counters := rig.group.VaneDiagnostics().Counters
		require.Equal(t, uint64(1), counters.HandoffCommitted+counters.ReconnectCommitted,
			"the commit must be counted once")
		events := collectVaneLogsForTarget(t, sub, "rr-idle.googlevideo.com", 300*time.Millisecond)
		require.NotEmpty(t, events, "the commit must still log its [vane] line")
		for _, event := range events {
			require.NotContains(t, event.Payload, "Vane: reconnect target=",
				"the free-form duplicate must be gone")
		}
		require.True(t, func() bool {
			for _, event := range events {
				if strings.Contains(event.Payload, "[vane]") &&
					(strings.Contains(event.Payload, "kind=handoff-committed") ||
						strings.Contains(event.Payload, "kind=reconnect-committed")) {
					return true
				}
			}
			return false
		}(), "one [vane] commit line must carry the switch, got %v", events)
	})
}
