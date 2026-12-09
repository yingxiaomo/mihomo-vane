package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func newSelectionGuardGroup(t *testing.T) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *C.Metadata) {
	t.Helper()
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	// Register the provider identities through the same picker path used by dials.
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.proxy)
	return group, clock, alpha, beta, metadata
}

func seedSelectionGuardRTT(t *testing.T, group *Vane, clock *vaneConnTestClock, alpha, beta *vaneTestProxy, betaRTT float64) {
	t.Helper()
	seedLatencyCapNodes(t, group, clock, alpha, beta, 100, betaRTT, clock.Now())
}

func TestVaneSelectionGuardRejectsCappedTargetMemoryAndRecovers(t *testing.T) {
	for _, kind := range []string{"handoff", "preference", "hint"} {
		t.Run(kind, func(t *testing.T) {
			group, clock, alpha, beta, metadata := newSelectionGuardGroup(t)
			key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
			require.True(t, ok)
			seedSelectionGuardRTT(t, group, clock, alpha, beta, 600)
			now := clock.Now()
			var token *vaneHandoffToken

			group.mu.Lock()
			betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
			alphaLease := group.memberLeaseLocked(alpha.Name(), alpha.identity)
			switch kind {
			case "handoff":
				token = &vaneHandoffToken{id: 77, target: metadata.Host, bucket: key.targetScope, port: key.port, from: alpha.Name(), to: beta.Name(), targetKey: key, fromLease: alphaLease, toLease: betaLease}
				group.targetHandoffs[key] = vaneHandoffLease{id: token.id, key: key, from: alphaLease, to: betaLease, expiresAt: now.Add(time.Minute), token: token}
			case "preference":
				group.targetPreferences[key] = vaneTargetPreference{to: betaLease, expiresAt: now.Add(time.Minute), updatedAt: now}
			case "hint":
				flowKey := group.targetScopeKey(metadata.Host, metadata.DstPort)
				token = &vaneHandoffToken{id: 78, target: metadata.Host, bucket: flowKey.target, port: metadata.DstPort, from: alpha.Name(), to: beta.Name(), targetKey: key, fromLease: alphaLease, toLease: betaLease, baseline: true}
				group.hints[flowKey] = vaneHint{candidate: beta.Name(), identity: beta.identity, expiresAt: now.Add(time.Minute), handoff: token}
			}
			if token != nil {
				group.registerHandoffLocked(token, now.Add(time.Minute), false)
			}
			group.mu.Unlock()

			decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, alpha.Name(), decision.proxy.Name(), "a healthy under-cap candidate must beat capped target memory")
			require.Nil(t, decision.handoff, "a rejected special candidate must not claim its handoff token")

			group.mu.Lock()
			lease, leaseExists := group.targetHandoffs[key]
			preference, preferenceExists := group.targetPreferences[key]
			hint, hintExists := group.hints[group.targetScopeKey(metadata.Host, metadata.DstPort)]
			group.mu.Unlock()
			switch kind {
			case "handoff":
				require.True(t, leaseExists, "RTT rejection is temporary; retain the lease")
				require.False(t, lease.claimed)
				require.Same(t, token, lease.token)
			case "preference":
				require.True(t, preferenceExists, "RTT rejection must retain the preference")
				require.Equal(t, beta.Name(), preference.to.name)
			case "hint":
				require.True(t, hintExists, "RTT rejection must retain the hint")
				require.Same(t, token, hint.handoff)
			}

			seedSelectionGuardRTT(t, group, clock, alpha, beta, 100)
			recovered := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, beta.Name(), recovered.proxy.Name(), "the remembered candidate becomes eligible after RTT recovers")
			if kind == "handoff" || kind == "hint" {
				require.Same(t, token, recovered.handoff)
			}
			if kind == "handoff" {
				group.mu.Lock()
				lease := group.targetHandoffs[key]
				group.mu.Unlock()
				require.True(t, lease.claimed)
			}
		})
	}
}

func TestVaneSelectionGuardPreferenceFailsOpenWhenEveryHealthyCandidateIsCapped(t *testing.T) {
	group, clock, alpha, beta, metadata := newSelectionGuardGroup(t)
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	now := clock.Now()
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.targetPreferences[key] = vaneTargetPreference{to: betaLease, expiresAt: now.Add(time.Minute), updatedAt: now}
	group.mu.Unlock()

	seedLatencyCapNodes(t, group, clock, alpha, beta, 600, 700, now)
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, beta.Name(), decision.proxy.Name(), "the RTT cap must fail open when all healthy candidates are capped")
}

func TestVaneSelectionGuardPreferenceSkipsUnhealthyMember(t *testing.T) {
	group, clock, alpha, beta, metadata := newSelectionGuardGroup(t)
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	now := clock.Now()
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.targetPreferences[key] = vaneTargetPreference{to: betaLease, expiresAt: now.Add(time.Minute), updatedAt: now}
	group.mu.Unlock()
	beta.alive = false

	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, alpha.Name(), decision.proxy.Name(), "an unhealthy remembered member must lose to an alive candidate")
	group.mu.Lock()
	preference, exists := group.targetPreferences[key]
	group.mu.Unlock()
	require.True(t, exists, "temporary unhealthiness must not erase the preference")
	require.Equal(t, betaLease, preference.to)
}

func TestVaneSelectionGuardDialCooldownIsHostScopedWithinFamily(t *testing.T) {
	group, clock, _, beta, metadata := newSelectionGuardGroup(t)
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	now := clock.Now()
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.targetPreferences[key] = vaneTargetPreference{to: betaLease, expiresAt: now.Add(time.Minute), updatedAt: now}
	group.cooldowns[vaneCooldownKey{
		transport: vaneTransportTCP,
		target:    metadata.Host,
		port:      metadata.DstPort,
		candidate: beta.Name(),
		identity:  beta.identity,
	}] = now.Add(time.Minute)
	group.mu.Unlock()

	blocked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotEqual(t, beta.Name(), blocked.proxy.Name(), "the real host's dial cooldown must reject its target preference")

	otherHost := *metadata
	otherHost.Host = "rr2.googlevideo.com"
	require.Equal(t, key, func() vaneTargetKey {
		otherKey, ok := group.targetScopeForKey(otherHost.Host, otherHost.DstPort)
		require.True(t, ok)
		return otherKey
	}(), "both hosts share the configured family preference")
	allowed := group.pickDecision(t.Context(), &otherHost, vaneTransportTCP, false, true)
	require.Equal(t, beta.Name(), allowed.proxy.Name(), "a host-scoped cooldown must not contaminate another host in the family")
}

func TestVaneSelectionGuardUDPFailOpenUsesCompatibleHealth(t *testing.T) {
	for _, healthyUDP := range []bool{false, true} {
		t.Run(map[bool]string{false: "all-udp-dead", true: "healthy-udp-exists"}[healthyUDP], func(t *testing.T) {
			clock := newVaneConnTestClock()
			tcpOnly := newVaneTestProxy("tcp-only", true, false)
			deadUDP := newVaneTestProxy("a-dead-udp", false, true)
			liveUDP := newVaneTestProxy("b-live-udp", healthyUDP, true)
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, tcpOnly, deadUDP, liveUDP)
			t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
			metadata := &C.Metadata{Host: "udp.example", DstPort: 443, NetWork: C.UDP}
			selected := group.pick(metadata, vaneTransportUDP, false, true)
			if healthyUDP {
				require.Same(t, liveUDP, selected)
			} else {
				require.Same(t, deadUDP, selected, "TCP-only health must not suppress UDP all-dead fail-open")
			}
		})
	}
}

func TestVaneSelectionGuardStickyRetainsSameNameEndpoint(t *testing.T) {
	clock := newVaneConnTestClock()
	first := newVaneTestProxy("shared", false, true)
	first.identity = "provider-a:endpoint-a"
	second := newVaneTestProxy("shared", true, true)
	second.identity = "provider-b:endpoint-b"
	providerA, providerB := newVaneTestProvider(first), newVaneTestProvider(second)
	providerA.name, providerB.name = "provider-a", "provider-b"
	group := newVaneWithClock(GroupCommonOption{Name: "sticky-same-name", URL: C.DefaultTestURL},
		newVaneTestProxy("fallback", true, false), []P.ProxyProvider{providerA, providerB}, nil,
		vaneDefaultSwitchMargin, vaneDefaultCooldown, time.Hour, 10, clock)
	t.Cleanup(func() { _ = group.Close() })
	metadata := vaneHashMetadata("sticky.example")
	require.Same(t, second, group.pick(metadata, vaneTransportTCP, false, true))
	first.alive = true
	for _, commit := range []bool{false, true} {
		require.Same(t, second, group.pick(metadata, vaneTransportTCP, false, commit), "the recovered peer has the same name but a different endpoint")
	}
	group.providers = []P.ProxyProvider{providerB, providerA}
	group.providerVersions = nil
	require.Same(t, second, group.pick(metadata, vaneTransportTCP, false, true), "provider order must not invalidate a still-present sticky identity")
}

func TestVaneSelectionGuardKeepsSameNameProviderHealthSeparate(t *testing.T) {
	for _, path := range []string{"ranking", "hash"} {
		t.Run(path, func(t *testing.T) {
			clock := newVaneConnTestClock()
			first := newVaneTestProxy("shared", true, true)
			first.identity = "provider-a:shared"
			second := newVaneTestProxy("shared", true, true)
			second.identity = "provider-b:shared"
			providerA := newVaneTestProvider(first)
			providerA.name = "provider-a"
			providerB := newVaneTestProvider(second)
			providerB.name = "provider-b"
			group := newVaneWithClock(
				GroupCommonOption{Name: "same-name-health-" + path, URL: C.DefaultTestURL},
				newVaneTestProxy("fallback", true, false),
				[]P.ProxyProvider{providerA, providerB}, nil,
				vaneDefaultSwitchMargin, vaneDefaultCooldown, time.Hour, 10, clock,
			)
			t.Cleanup(func() { _ = group.Close() })
			metadata := vaneHashMetadata("same-name.example")
			if path == "hash" {
				group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: metadata.Host}}
			}

			// Make the initially preferred endpoint unhealthy. Names are identical,
			// so assertions must check the actual endpoint, not its display name.
			preferred := group.pick(metadata, vaneTransportTCP, false, false)
			require.True(t, preferred == first || preferred == second)
			healthy := second
			if preferred == second {
				healthy = first
			}
			preferred.(*vaneTestProxy).alive = false
			for _, order := range []struct {
				name      string
				providers []P.ProxyProvider
			}{
				{"a-before-b", []P.ProxyProvider{providerA, providerB}},
				{"b-before-a", []P.ProxyProvider{providerB, providerA}},
			} {
				t.Run(order.name, func(t *testing.T) {
					group.providers = order.providers
					group.providerVersions = nil
					for _, transport := range []vaneTransport{vaneTransportTCP, vaneTransportUDP} {
						for _, commit := range []bool{false, true} {
							selected := group.pick(metadata, transport, false, commit)
							require.Same(t, healthy, selected, "only the healthy endpoint may be selected, regardless of provider order, transport or commit")
						}
					}
				})
			}
		})
	}
}
