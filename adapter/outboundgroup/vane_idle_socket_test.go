package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type vaneIdleSocketRig struct {
	group     *Vane
	clock     *vaneConnTestClock
	metadata  *C.Metadata
	idle      *vaneFlow
	sibling   *vaneFlow
	submitted []bool
	actions   []vanePolicyAction
}

// newVaneIdleSocketRig builds a family bucket with one idle flow on alpha and
// a sibling on siblingNode, plus a ranked rescuer (beta) for the bucket. The
// idle flow is bound the way DialContext binds it: identity and epoch come
// from a committed pick, or the commit would read it as a stale node.
func newVaneIdleSocketRig(t *testing.T, siblingNode string) *vaneIdleSocketRig {
	t.Helper()
	clock := newVaneConnTestClock()
	alpha, beta := newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	t.Cleanup(func() { _ = group.Close() })
	seedChain01Traffic(t, group, "beta", clock.Now(), 40_000_000)

	rig := &vaneIdleSocketRig{group: group, clock: clock, metadata: &C.Metadata{Host: "rr-idle.googlevideo.com", DstPort: 443, NetWork: C.TCP}}
	decision := group.pickDecision(t.Context(), rig.metadata, vaneTransportTCP, false, true)
	require.Equal(t, "alpha", decision.proxy.Name())
	rig.idle = newVaneFlow(group, decision.proxy.Name(), rig.metadata)
	rig.idle.identity, rig.idle.nodeEpoch = decision.identity, decision.nodeEpoch
	rig.idle.setPolicySubmitter(func(action vanePolicyAction, immediate bool) {
		rig.submitted = append(rig.submitted, immediate)
		rig.actions = append(rig.actions, action)
	})
	rig.sibling = newVaneFlow(group, siblingNode, &C.Metadata{Host: "rr-idle.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	rig.sibling.identity, rig.sibling.nodeEpoch = decision.identity, decision.nodeEpoch
	t.Cleanup(rig.idle.releaseActiveFlowCount)
	t.Cleanup(rig.sibling.releaseActiveFlowCount)
	return rig
}

func (r *vaneIdleSocketRig) deliver(flow *vaneFlow, bps float64) {
	flow.observe(vaneThroughputObservation{BitsPerSecond: bps, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true})
}

func (r *vaneIdleSocketRig) alphaRest() (time.Duration, int) {
	r.group.mu.Lock()
	defer r.group.mu.Unlock()
	state := r.group.nodes["alpha"]
	if state == nil {
		return 0, 0
	}
	return state.cooldown.Sub(r.clock.Now()), state.switchAway
}

// IDLE-SOCKET-01: a silent flow next to a sibling the same node still serves
// is a finished transfer in keep-alive, not a stalled node. The watchdog
// leaves it alone until the sibling goes quiet too; a sibling on another
// node (the bucket is split right after a switch) excuses nothing.
func TestVaneSilentFlowExcusedByDeliveringSibling(t *testing.T) {
	t.Run("same node delivering", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "alpha")
		rig.deliver(rig.idle, 40_000_000)
		tolerance := stallToleranceForTest(t, rig.idle)
		for i := 1; i <= int(tolerance/(vaneSiblingLiveness/2)); i++ {
			rig.clock.Advance(vaneSiblingLiveness / 2)
			rig.deliver(rig.sibling, 40_000_000)
			rig.idle.observeSyntheticStall(rig.clock.Now())
			require.Empty(t, rig.submitted, "a sibling still delivered within the liveness window")
		}
		// The sibling stops: once its last healthy window ages out, the same
		// silence is judged again.
		rig.clock.Advance(vaneSiblingLiveness + time.Second)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Len(t, rig.submitted, 1)
		require.True(t, rig.submitted[0], "a synthetic window's action is immediate")
	})

	t.Run("other node delivering", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		for i := 0; i < 20 && len(rig.submitted) == 0; i++ {
			rig.clock.Advance(25 * time.Second)
			rig.deliver(rig.sibling, 40_000_000)
			rig.idle.observeSyntheticStall(rig.clock.Now())
		}
		require.Len(t, rig.submitted, 1, "a flow stalled on its own node is still rescued")
	})

	t.Run("same node other host excuses nothing", func(t *testing.T) {
		// P2-4 (#306): liveness is per host:port target, not per family bucket.
		// A sibling on the same node but a different host in the bucket must not
		// excuse the stall — the old bucket-level match did.
		rig := newVaneIdleSocketRig(t, "alpha")
		rig.sibling.mu.Lock()
		rig.sibling.target = "rr-other.googlevideo.com"
		rig.sibling.mu.Unlock()
		rig.deliver(rig.idle, 40_000_000)
		for i := 0; i < 20 && len(rig.submitted) == 0; i++ {
			rig.clock.Advance(vaneSiblingLiveness / 2)
			rig.deliver(rig.sibling, 40_000_000)
			rig.idle.observeSyntheticStall(rig.clock.Now())
		}
		require.Len(t, rig.submitted, 1, "a different host in the bucket does not excuse the stall")
	})
}

// IDLE-SOCKET-02: a switch only silence asked for rests the node briefly and
// takes no switch debt; the first reconnect that claims the handoff upgrades
// it to the full rest. A switch backed by a trusted low window is charged in
// full at commit and the claim adds nothing.
func TestVaneWeakTriggerRestsNodeBrieflyUntilClaimed(t *testing.T) {
	switchAndRun := func(t *testing.T, rig *vaneIdleSocketRig) {
		t.Helper()
		rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Len(t, rig.actions, 1)
		require.True(t, rig.actions[0]())
	}

	t.Run("silence only", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		switchAndRun(t, rig)

		rest, debt := rig.alphaRest()
		require.Equal(t, vaneWeakSwitchAwayCooldown, rest)
		require.Zero(t, debt)
		require.Equal(t, 1, countVaneEvents(rig.group, "handoff-committed", "unconfirmed"))

		decision := rig.group.pickDecision(t.Context(), rig.metadata, vaneTransportTCP, false, true)
		require.Equal(t, "beta", decision.proxy.Name())
		require.NotNil(t, decision.handoff, "the reconnect claims the handoff")
		rest, debt = rig.alphaRest()
		require.Equal(t, vaneSwitchAwayCooldown, rest)
		require.Equal(t, 1, debt)
	})

	t.Run("backed by a low window", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 1_000_000)
		switchAndRun(t, rig)

		rest, debt := rig.alphaRest()
		require.Equal(t, vaneSwitchAwayCooldown, rest)
		require.Equal(t, 1, debt)
		require.Zero(t, countVaneEvents(rig.group, "handoff-committed", "unconfirmed"))

		rig.group.pickDecision(t.Context(), rig.metadata, vaneTransportTCP, false, true)
		_, debt = rig.alphaRest()
		require.Equal(t, 1, debt, "a fully charged switch is not charged twice")
	})
}

// IDLE-SOCKET-03: a weak handoff that never gets its confirming claim must still
// bench the old node. The short commit rest (vaneWeakSwitchAwayCooldown) expires
// well before the handoff TTL, so without a termination charge the node drops
// straight back into the pool and re-opens A->B->A. On termination the full
// switch-away rest and exactly one switch debt are charged, once.
func TestVaneWeakHandoffTerminationChargesFullRest(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	rig.deliver(rig.idle, 40_000_000)
	rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
	rig.idle.observeSyntheticStall(rig.clock.Now())
	require.Len(t, rig.actions, 1)
	require.True(t, rig.actions[0]())

	rest, debt := rig.alphaRest()
	require.Equal(t, vaneWeakSwitchAwayCooldown, rest, "the commit holds back the full rest")
	require.Zero(t, debt, "no switch debt until the handoff is confirmed or terminated")
	require.Equal(t, 1, countVaneEvents(rig.group, "handoff-committed", "unconfirmed"))

	// The handoff is never claimed; let it expire on the watchdog sweep.
	rig.clock.Advance(vaneHandoffTTL + time.Second)
	rig.group.expireHandoffs(rig.clock.Now())

	rest, debt = rig.alphaRest()
	require.Equal(t, vaneSwitchAwayCooldown, rest, "an unclaimed weak handoff still benches the old node")
	require.Equal(t, 1, debt, "and charges exactly one switch debt")

	// A second sweep has nothing left to terminate and must not charge again.
	rig.group.expireHandoffs(rig.clock.Now())
	_, debt = rig.alphaRest()
	require.Equal(t, 1, debt, "repeated termination must not add a second debt")
}
