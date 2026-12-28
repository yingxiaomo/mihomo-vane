package outboundgroup

import (
	"errors"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// Only rr1 has a dial cooldown, but the failed handoff blocks beta for
// every host in the same target family.
func TestVanePickCooldownFamilyFailure(t *testing.T) {
	group, clock, nodes := newVaneHashPinGroup(t, "alpha", "beta", "gamma")
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	md := vaneHashMetadata("rr1.googlevideo.com")
	beta, gamma := nodes["beta"], nodes["gamma"]
	plan := prepareTargetHandoffForTest(t, group, md, beta)
	require.Equal(t, "alpha", plan.current)
	require.Empty(t, group.commitTargetHandoff(plan))
	for i := 0; i < 10; i++ {
		group.observeThroughputIdentity(beta.Name(), beta.identity, vaneTransportTCP, clock.Now(), 80_000_000)
		group.observeThroughputIdentity(gamma.Name(), gamma.identity, vaneTransportTCP, clock.Now(), 1_000_000)
		clock.Advance(time.Second)
	}
	beta.dialErr = errors.New("failed beta dial")
	_, err := group.DialContext(t.Context(), md)
	require.ErrorIs(t, err, beta.dialErr)
	require.Equal(t, "gamma", group.pick(md, vaneTransportTCP, false, true).Name())
	sibling := vaneHashMetadata("rr2.googlevideo.com")
	require.Equal(t, "gamma", group.pick(sibling, vaneTransportTCP, false, true).Name())
	require.Equal(t, "beta", group.pick(vaneHashMetadata("other.example"), vaneTransportTCP, false, true).Name())
}

func TestVanePickCooldownTargetBackoff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport vaneTransport
		hint, pin bool
	}{
		{name: "sticky", transport: vaneTransportTCP},
		{name: "UDP", transport: vaneTransportUDP},
		{name: "hint", transport: vaneTransportTCP, hint: true},
		{name: "pin", transport: vaneTransportTCP, pin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, clock, nodes := newVaneHashPinGroup(t, "alpha", "beta")
			configureVaneSwitchForTest(t, group, vaneSwitchLive)
			md := vaneHashMetadata("video.example")
			if tc.transport == vaneTransportUDP {
				md.NetWork = C.UDP
			}
			if tc.pin {
				group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: md.Host}}
			}
			pick := func() string { return group.pick(md, tc.transport, false, true).Name() }
			first := pick()
			key := group.flowStateKeyForTarget(md.Host, md.DstPort)
			group.mu.Lock()
			member := group.memberLeaseLocked(first, nodes[first].identity)
			failure := group.recordTargetFailureLocked(key, member, clock.Now())
			if tc.hint {
				group.hints[group.flowKeyForTarget(md.Host, md.DstPort)] = vaneHint{candidate: first, identity: member.identity, expiresAt: failure.blockUntil.Add(time.Minute)}
			}
			group.mu.Unlock()
			if tc.pin {
				proxies := group.GetProxies(false)
				group.mu.Lock()
				group.learning.mu.Lock()
				pinned := group.hashPinnedCurrentLocked(md.Host, md.DstPort, first, proxies, md, clock.Now())
				group.learning.mu.Unlock()
				group.mu.Unlock()
				require.False(t, pinned, "rescue must agree with pick on the current pin")
			}
			require.NotEqual(t, first, pick())
			if !tc.pin && !tc.hint {
				require.Equal(t, first, group.anchors[vaneAnchorKey{transport: tc.transport}].name,
					"a temporary target bypass must preserve the transport anchor")
			}
			clock.Advance(failure.blockUntil.Sub(clock.Now()))
			if tc.pin || tc.hint {
				require.Equal(t, first, pick(), "restore the original choice at expiry")
			}
		})
	}
}

func TestVanePickCooldownStickyExpiry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport vaneTransport
	}{
		{"TCP", vaneTransportTCP},
		{"UDP", vaneTransportUDP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, clock, nodes := newVaneHashPinGroup(t, "alpha", "beta")
			configureVaneSwitchForTest(t, group, vaneSwitchLive)
			md := vaneHashMetadata("video.example")
			if tc.transport == vaneTransportUDP {
				md.NetWork = C.UDP
			}
			pick := func(commit bool) string { return group.pick(md, tc.transport, false, commit).Name() }
			// Make beta sticky even though alpha wins the score tie.
			require.Equal(t, "alpha", pick(false))
			nodes["alpha"].alive = false
			require.Equal(t, "beta", pick(true))
			nodes["alpha"].alive = true
			require.Equal(t, "beta", pick(false))
			key := group.flowStateKeyForTarget(md.Host, md.DstPort)
			group.mu.Lock()
			member := group.memberLeaseLocked("beta", nodes["beta"].identity)
			failure := group.recordTargetFailureLocked(key, member, clock.Now())
			group.mu.Unlock()
			// A committed bypass would legitimately replace the sticky choice.
			clock.Advance(failure.blockUntil.Sub(clock.Now()) - time.Nanosecond)
			require.Equal(t, "alpha", pick(false))
			clock.Advance(time.Nanosecond)
			require.Equal(t, "beta", pick(true))
		})
	}
}

func TestVanePickCooldownGroupIsolation(t *testing.T) {
	a, clock, nodes := newVaneHashPinGroup(t, "alpha", "beta")
	b, _ := newVaneGroupForTest(clock, 10, time.Hour, nodes["alpha"], nodes["beta"])
	t.Cleanup(func() { dropVaneRecordedEvents(b) })
	t.Cleanup(func() { _ = b.Close() })
	md := vaneHashMetadata("rr1.googlevideo.com")
	for _, group := range []*Vane{a, b} {
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		require.Equal(t, "alpha", group.pick(md, vaneTransportTCP, false, true).Name())
	}
	key := a.flowStateKeyForTarget(md.Host, md.DstPort)
	a.mu.Lock()
	a.recordTargetFailureLocked(key, a.memberLeaseLocked("alpha", nodes["alpha"].identity), clock.Now())
	a.mu.Unlock()
	require.Equal(t, "beta", a.pick(md, vaneTransportTCP, false, true).Name())
	require.Equal(t, "alpha", b.pick(md, vaneTransportTCP, false, true).Name(), "groups sharing proxies must not share target backoff")
}

func TestVanePickCooldownAllBlocked(t *testing.T) {
	group, clock, nodes := newVaneHashPinGroup(t, "alpha", "beta")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	md := vaneHashMetadata("video.example")
	require.Equal(t, "alpha", group.pick(md, vaneTransportTCP, false, true).Name())
	key := group.flowStateKeyForTarget(md.Host, md.DstPort)
	group.mu.Lock()
	for _, name := range []string{"alpha", "alpha", "beta"} {
		group.recordTargetFailureLocked(key, group.memberLeaseLocked(name, nodes[name].identity), clock.Now())
	}
	group.mu.Unlock()
	require.Equal(t, "beta", group.pick(md, vaneTransportTCP, false, true).Name(), "beta's first backoff ends before alpha's second")
}

func TestVanePickCooldownExpiredHandoff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport vaneTransport
		sweep     bool
	}{
		{"watchdog first", vaneTransportTCP, true},
		{"TCP first", vaneTransportTCP, false},
		{"UDP first", vaneTransportUDP, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newVaneIdleSocketRig(t, "beta")
			rig.deliver(rig.idle, 40_000_000)
			rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
			rig.idle.observeSyntheticStall(rig.clock.Now())
			require.Len(t, rig.actions, 1)
			require.True(t, rig.actions[0]())
			rig.clock.Advance(vaneHandoffTTL + time.Millisecond)
			if tc.sweep {
				rig.group.expireHandoffs(rig.clock.Now())
			}
			md := *rig.metadata
			if tc.transport == vaneTransportUDP {
				md.NetWork = C.UDP
			}
			decision := rig.group.pickDecision(t.Context(), &md, tc.transport, false, true)
			require.Equal(t, "beta", decision.proxy.Name())
			require.Nil(t, decision.handoff)
			rest, debt := rig.alphaRest()
			require.Equal(t, vaneSwitchAwayCooldown, rest)
			require.Equal(t, 1, debt)
			rig.group.expireHandoffs(rig.clock.Now())
			_, debt = rig.alphaRest()
			require.Equal(t, 1, debt)
		})
	}
}
