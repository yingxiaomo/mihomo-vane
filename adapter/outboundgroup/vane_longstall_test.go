package outboundgroup

import (
	"context"
	"net/url"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// LONG-STALL gate: the escalation must fire ONLY for a target-scoped flow that
// delivered too little to be a finished transfer AND has been silent past the
// long line with no client backlog. Each guard below is load-bearing: dropping
// any one of them reintroduced a specific, already-tested failure (a keep-alive
// judged stalled, a delivered-then-idle flow torn down, or a paused player
// switched off a healthy node).
func TestVaneLongStallEscalationGate(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	now := rig.clock.Now()

	// Low volume + long silence + no backlog, target-scoped -> escalate once.
	require.True(t, rig.idle.escalateLongStall(true, now, vaneLongStallSilence),
		"a low-volume target flow silent past the long line must escalate")
	// Deciding to escalate does not consume the one shot: a tick the race
	// engine rejects must be retried, so the marker is only set once a race is
	// actually scheduled (TestVaneLongStallMarkerFollowsTheScheduledRace).
	require.True(t, rig.idle.escalateLongStall(true, now, vaneLongStallSilence),
		"the escalation decision alone never burns the one race")
	require.False(t, vaneFlowLongStallEscalated(rig.idle),
		"nothing was scheduled, so the marker must still be clear")

	// Below the long line a slow first byte is not a stall.
	rigShort := newVaneIdleSocketRig(t, "beta")
	require.False(t, rigShort.idle.escalateLongStall(true, rigShort.clock.Now(), vaneLongStallSilence-time.Second),
		"below vaneLongStallSilence the silence is patience, not a stall")

	// A flow that delivered a real amount then went quiet is a plausible idle
	// client (finished/buffered transfer), never a long-stall escalation.
	rigHeavy := newVaneIdleSocketRig(t, "beta")
	require.False(t, rigHeavy.idle.escalateLongStall(false, rigHeavy.clock.Now(), vaneLongStallSilence),
		"a high-volume flow silent past the line is treated as an idle client")

	// Unwritten bytes prove the client is behind; a paused player is not a
	// stalled node.
	rigBacklog := newVaneIdleSocketRig(t, "beta")
	rigBacklog.idle.mu.Lock()
	rigBacklog.idle.backloggedAt = rigBacklog.clock.Now()
	rigBacklog.idle.mu.Unlock()
	require.False(t, rigBacklog.idle.escalateLongStall(true, rigBacklog.clock.Now(), vaneLongStallSilence),
		"a backlogged client must not be escalated")

	// A flow outside the configured families is a keep-alive going idle, not a
	// rescue candidate.
	plain := newVaneFlow(rig.group, "alpha", &C.Metadata{Host: "plain.example.com", DstPort: 443, NetWork: C.TCP})
	t.Cleanup(plain.releaseActiveFlowCount)
	require.False(t, plain.escalateLongStall(true, rig.clock.Now(), vaneLongStallSilence),
		"a non-target flow is never escalated by the long-stall rule")
}

// VIRGIN-STALL end to end: a first connection that never produced a sample and
// has no handoff token has no valve to rescue it. Past the long line the
// watchdog must rescue it instead of hanging until the client times out. The
// seeded beta evidence makes the plan knownGood, so the rescue commits straight
// from that evidence; the budgeted race is the no-known-good fallback.
func TestVaneVirginLongStallFundsRace(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	rig.group.racing.url = endpoint
	rig.group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	// A live path (the handshake to the target still succeeds) must not stop
	// the rescue: the body is what stalled, not the path.
	rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return true }
	rig.group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		return vaneProbeResult{
			valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap,
			duration: time.Second, lowerBoundBPS: 100_000_000, capHit: true,
		}
	}

	// No delivery: this is the zero-sample branch a virgin first connection
	// takes. Silence measured from flow start.
	rig.clock.Advance(vaneLongStallSilence)
	rig.idle.observeSyntheticStall(rig.clock.Now())
	waitVaneRaceIdle(t, rig.group)

	require.NotEmpty(t, rig.submitted, "long silence on a virgin target flow must rescue the flow and switch")
	require.True(t, rig.submitted[0], "a knownGood plan commits immediately, without waiting for a race")
	// long-stall-escalated counts races actually scheduled, not decision ticks
	// the budget or cooldown rejected. This commit schedules no race, so the
	// flow's one shot stays unspent and nothing is counted here.
	require.Zero(t, countVaneEvents(rig.group, "long-stall-escalated", ""),
		"an immediate knownGood commit schedules no race, so it is not counted")
}
