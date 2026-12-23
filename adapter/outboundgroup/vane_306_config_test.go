package outboundgroup

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// P2-14: a reload supersedes the old group's learning generation while the
// old group is still reachable (not yet Close'd). Pick on it returns an empty
// decision whose proxy is the compatible direct fallback; a dial must refuse
// with errVaneStaleGroup instead of leaking a live connection straight out
// through the fallback.
func TestVaneStaleGenerationDialRefusesDirectFallback(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.dialConn = &vaneConnTestConn{readFunc: func(p []byte) (int, error) { return len(p), nil }}

	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	oldGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	oldGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = oldGroup.Close()
		dropVaneRecordedEvents(oldGroup)
	})

	// A successor group attaches the same shared owner and advances its
	// generation, leaving oldGroup superseded but not closed.
	newGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	newGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = newGroup.Close()
		dropVaneRecordedEvents(newGroup)
	})
	newGroup.pick(nil, vaneTransportTCP, false, true)

	require.False(t, oldGroup.isClosed(), "old group is superseded, not closed")
	require.Equal(t, vanePickStaleFence, oldGroup.pickFence(), "old group generation must be behind the shared owner")

	// Hook every holder of a connection so a direct fallback dial is observable.
	fallback := oldGroup.EmptyFallback().(*vaneTestProxy)
	fallback.alive = true
	fallback.dialConn = &vaneConnTestConn{readFunc: func(p []byte) (int, error) { return len(p), nil }}
	var fallbackDialed, memberDialed atomic.Int32
	fallback.dialHook = func() { fallbackDialed.Add(1) }
	alpha.dialHook = func() { memberDialed.Add(1) }

	metadata := &C.Metadata{Host: "stale.example", DstPort: 443, NetWork: C.TCP}

	// The UI (read-only) pick keeps its empty fallback — the gate only changes
	// the dial outcome, not the interface.
	require.Equal(t, fallback.Name(), oldGroup.pick(metadata, vaneTransportTCP, false, true).Name())

	// The committing pick decision is flagged stale, so a dial can tell
	// "generation superseded" apart from "no usable member".
	decision := oldGroup.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, vanePickStaleFence, decision.fence, "a superseded generation must mark its decision stale")

	_, err := oldGroup.DialContext(context.Background(), metadata)
	require.ErrorIs(t, err, errVaneStaleGroup, "a stale group must refuse the dial")
	require.Zero(t, fallbackDialed.Load(), "no direct fallback connection may escape a stale group")
	require.Zero(t, memberDialed.Load(), "no member connection may be dialed by a stale group")

	// A live generation still dials normally (control).
	conn, err := newGroup.DialContext(context.Background(), metadata)
	require.NoError(t, err)
	require.Equal(t, int32(1), memberDialed.Load())
	if conn != nil {
		_ = conn.Close()
	}
}

// P2-15: family rules must reject scope-less types at parse time (like
// hash-rules), so `NETWORK,tcp` fails fast instead of silently shadowing every
// later family rule.
func TestVaneFamilyRulesRejectScopeLess(t *testing.T) {
	for _, raw := range []string{"NETWORK,tcp", "DST-PORT,443", "PROCESS,curl", "PROCESS-PATH,/usr/bin/curl", "DSCP,10", "IN-NAME,foo", "IN-USER,root"} {
		_, err := parseVaneFamilyRules([]string{raw})
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "carries no scope", raw)
		require.Contains(t, err.Error(), "vane family rule 0", raw)
	}

	// Fail-fast names the offending rule index: a valid rule followed by a
	// scope-less one must report index 1, not load silently.
	_, err := parseVaneFamilyRules([]string{"DOMAIN-SUFFIX,googlevideo.com", "NETWORK,tcp"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "vane family rule 1")
	require.Contains(t, err.Error(), "NETWORK")

	// The real constructor surfaces the parse error: NETWORK,tcp fails fast.
	_, err = NewVane(
		GroupCommonOption{Name: "vane"},
		VaneOption{Families: []string{"DOMAIN-SUFFIX,googlevideo.com", "NETWORK,tcp"}},
		newVaneTestProxy("fallback", true, false),
		nil,
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "carries no scope")

	// Scoped family rules still parse (regression guard).
	rules, err := parseVaneFamilyRules([]string{"DOMAIN-SUFFIX,googlevideo.com", "GEOIP,telegram", "RULE-SET,streaming"})
	require.NoError(t, err)
	require.Len(t, rules, 3)
}

// Shadow exploration: with vane:false (observe / "只判断不切换"), exploration
// must never override the pick's returned proxy — it stays the anchor even as
// the cadence advances. Only a live generation may switch.
func TestVaneShadowExplorationNeverSwitches(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, gamma, beta, alpha)
	configureVaneSwitchForTest(t, group, vaneSwitchObserve)
	enableVaneExplorationForTest(group, 2)
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	metadata := vaneExplorationMetadata("example.com", C.TCP)

	for i := 0; i < 64; i++ {
		require.Equal(t, "alpha", group.pick(metadata, vaneTransportTCP, false, true).Name(),
			"observe mode must never let exploration switch the pick (iteration %d)", i)
	}
	require.Equal(t, "alpha", group.anchors[vaneAnchorKey{transport: vaneTransportTCP}].name)

	// Control: a live group with the same topology and cadence does switch.
	liveClock := newVaneConnTestClock()
	liveAlpha := newVaneTestProxy("alpha", true, true)
	liveBeta := newVaneTestProxy("beta", true, true)
	liveGamma := newVaneTestProxy("gamma", true, true)
	live, _ := newVaneGroupForTest(liveClock, 16, time.Hour, liveGamma, liveBeta, liveAlpha)
	enableVaneExplorationForTest(live, 2)
	t.Cleanup(func() {
		_ = live.Close()
		dropVaneRecordedEvents(live)
	})
	liveMetadata := vaneExplorationMetadata("example.com", C.TCP)
	switched := false
	for i := 0; i < 16; i++ {
		if live.pick(liveMetadata, vaneTransportTCP, false, true).Name() != "alpha" {
			switched = true
		}
	}
	require.True(t, switched, "live exploration must be able to switch the pick")
}

// P2-14 (UDP): ListenPacketContext must apply the same stale-generation fence
// as DialContext. A group superseded by a reload (not yet closed) must return
// errVaneStaleGroup and must not open a packet conn through the direct
// fallback (COMPATIBLE) or any member.
func TestVaneStaleGenerationListenPacketRefusesDirectFallback(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.packetConn = &vanePacketConnTestFake{}

	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	oldGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	oldGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = oldGroup.Close()
		dropVaneRecordedEvents(oldGroup)
	})

	// A successor attaches the shared owner and advances the generation,
	// leaving oldGroup superseded but still open.
	newGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	newGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = newGroup.Close()
		dropVaneRecordedEvents(newGroup)
	})
	newGroup.pick(nil, vaneTransportTCP, false, true)

	require.False(t, oldGroup.isClosed(), "old group is superseded, not closed")
	require.Equal(t, vanePickStaleFence, oldGroup.pickFence(), "old group generation must be behind the shared owner")

	fallback := oldGroup.EmptyFallback().(*vaneTestProxy)
	fallback.alive = true
	fallback.packetConn = &vanePacketConnTestFake{}
	var fallbackDialed, memberDialed atomic.Int32
	fallback.packetHook = func() { fallbackDialed.Add(1) }
	alpha.packetHook = func() { memberDialed.Add(1) }

	metadata := &C.Metadata{Host: "stale-udp.example", DstPort: 443, NetWork: C.UDP}

	// The committing UDP pick decision is flagged stale and points at the
	// fallback — which is exactly why the listen path must refuse it.
	decision := oldGroup.pickDecision(context.Background(), metadata, vaneTransportUDP, false, false)
	require.Equal(t, vanePickStaleFence, decision.fence, "a superseded generation must mark its decision stale")
	require.Equal(t, fallback.Name(), decision.proxy.Name())

	_, err := oldGroup.ListenPacketContext(context.Background(), metadata)
	require.ErrorIs(t, err, errVaneStaleGroup, "a stale group must refuse the packet conn")
	require.Zero(t, fallbackDialed.Load(), "no direct fallback packet conn may escape a stale group")
	require.Zero(t, memberDialed.Load(), "no member packet conn may be opened by a stale group")

	// A live generation still opens a packet conn normally (control).
	packetConn, err := newGroup.ListenPacketContext(context.Background(), metadata)
	require.NoError(t, err)
	require.Equal(t, int32(1), memberDialed.Load())
	if packetConn != nil {
		_ = packetConn.Close()
	}
}

// NIT: the fence must tell a closed group apart from a superseded one, and the
// early EmptyFallback returns (disableUDP / empty member list) must carry the
// same fence — a generation flip before the pick lock must not be handed to a
// dial as a plain, dialable empty decision.
func TestVanePickFenceDistinguishesClosedAndStale(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)

	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	oldGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	oldGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = oldGroup.Close()
		dropVaneRecordedEvents(oldGroup)
	})

	newGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	newGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = newGroup.Close()
		dropVaneRecordedEvents(newGroup)
	})
	newGroup.pick(nil, vaneTransportTCP, false, true)

	require.Equal(t, vanePickNoFence, newGroup.pickFence(), "the live successor has no fence")
	require.Equal(t, vanePickStaleFence, oldGroup.pickFence(), "a superseded group must report the stale fence")

	metaTCP := &C.Metadata{Host: "fence.example", DstPort: 443, NetWork: C.TCP}
	// The normal lock-time fence reports stale on the committing TCP pick.
	require.Equal(t, vanePickStaleFence,
		oldGroup.pickDecision(context.Background(), metaTCP, vaneTransportTCP, false, false).fence)

	// The disableUDP early return runs before the pick lock; it must still
	// report stale rather than a plain (dialable) empty decision.
	oldGroup.disableUDP = true
	metaUDP := &C.Metadata{Host: "fence.example", DstPort: 443, NetWork: C.UDP}
	decision := oldGroup.pickDecision(context.Background(), metaUDP, vaneTransportUDP, false, false)
	require.Equal(t, vanePickStaleFence, decision.fence,
		"an early empty return on a stale group must keep the stale fence")
	require.Equal(t, oldGroup.EmptyFallback().Name(), decision.proxy.Name())
	oldGroup.disableUDP = false

	// A closed group must report closed — not stale — and its dial must return
	// errVaneClosed, never errVaneStaleGroup.
	closedGroup, _ := newVaneGroupForTest(newVaneConnTestClock(), 16, time.Hour, alpha)
	t.Cleanup(func() { dropVaneRecordedEvents(closedGroup) })
	require.Equal(t, vanePickNoFence, closedGroup.pickFence())
	_ = closedGroup.Close()
	require.Equal(t, vanePickClosedFence, closedGroup.pickFence(), "a closed group must report the closed fence")
	_, err := closedGroup.DialContext(context.Background(), metaTCP)
	require.ErrorIs(t, err, errVaneClosed, "a closed group must fail with errVaneClosed")
	require.NotErrorIs(t, err, errVaneStaleGroup, "closed must not be reported as a stale generation")
}

// NIT: in observe (shadow) mode maybeSelectExplorationLocked must record only
// eligibility/cadence — it must not claim an exploration, write lastExplored,
// advance the ordinal or hand back a selection. Otherwise the diagnostics
// report switches that never happened.
func TestVaneShadowExplorationRecordsCadenceWithoutSwitch(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, gamma, beta, alpha)
	configureVaneSwitchForTest(t, group, vaneSwitchObserve)
	enableVaneExplorationForTest(group, 2)
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	metadata := vaneExplorationMetadata("example.com", C.TCP)

	for i := 0; i < 10; i++ {
		require.Equal(t, "alpha", group.pick(metadata, vaneTransportTCP, false, true).Name(),
			"observe must never switch the pick (iteration %d)", i)
	}
	scopeIndex := vaneExplorationScopeIndex(vaneTransportTCP)
	scope := group.explorationScopes[scopeIndex]
	require.Greater(t, scope.eligibleSelections, uint64(0), "observe still records eligibility")
	require.Zero(t, scope.explorationSelections, "observe must not claim an exploration")
	require.Zero(t, group.explorationOrdinal, "observe must not advance the exploration ordinal")
	for name, control := range group.nodeControls {
		require.Zero(t, control.lastExplored[scopeIndex], "observe must not write lastExplored (%s)", name)
	}
	require.Equal(t, "alpha", group.anchors[vaneAnchorKey{transport: vaneTransportTCP}].name,
		"observe keeps the anchor")

	// Control: the same cadence on a live group does record explorations.
	liveClock := newVaneConnTestClock()
	liveAlpha := newVaneTestProxy("alpha", true, true)
	liveBeta := newVaneTestProxy("beta", true, true)
	liveGamma := newVaneTestProxy("gamma", true, true)
	live, _ := newVaneGroupForTest(liveClock, 16, time.Hour, liveGamma, liveBeta, liveAlpha)
	enableVaneExplorationForTest(live, 2)
	t.Cleanup(func() {
		_ = live.Close()
		dropVaneRecordedEvents(live)
	})
	liveMetadata := vaneExplorationMetadata("example.com", C.TCP)
	for i := 0; i < 16; i++ {
		live.pick(liveMetadata, vaneTransportTCP, false, true)
	}
	require.Greater(t, live.explorationScopes[vaneExplorationScopeIndex(vaneTransportTCP)].explorationSelections,
		uint64(0), "live exploration must record selections")
}
