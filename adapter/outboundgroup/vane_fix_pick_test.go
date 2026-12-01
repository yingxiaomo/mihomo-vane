package outboundgroup

import (
	"math"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// vaneNodeEpochForTest returns the live epoch of a node, creating its state.
func vaneNodeEpochForTest(group *Vane, proxy C.Proxy) uint64 {
	group.mu.Lock()
	defer group.mu.Unlock()
	group.learning.mu.Lock()
	defer group.learning.mu.Unlock()
	return group.ensureProxyNodeLocked(proxy, group.clock.Now()).epoch
}

// vaneStickyForTest reads the sticky slot a pick for (target, port) would use.
func vaneStickyForTest(group *Vane, target string, port uint16) string {
	group.mu.Lock()
	defer group.mu.Unlock()
	name, _, ok := group.stickyChoiceLocked(target, port, group.clock.Now())
	if !ok {
		return ""
	}
	return name
}

// vaneMakeAlphaBestForTest gives alpha a far better learned score than beta
// on both transports, so plain ranking always prefers alpha.
func vaneMakeAlphaBestForTest(group *Vane, alpha, beta *vaneTestProxy) {
	now := group.clock.Now()
	for _, transport := range []vaneTransport{vaneTransportTCP, vaneTransportUDP} {
		for i := 0; i < 3; i++ {
			group.observeThroughputIdentity(alpha.Name(), alpha.identity, transport, now, 50_000_000)
			group.observeThroughputIdentity(beta.Name(), beta.identity, transport, now, 1_000_000)
		}
	}
}

// TEST-PICK-APP-LIMITED-01 (P1): an application-limited TCP window (a rate
// limited video, a light API connection) reads far below what a probe just
// proved. The demotion it triggers is admission evidence only: the pick must
// keep scoring the node from its learned metrics instead of capping it at the
// app-limited rate with full confidence, and the demotion must not renew the
// probe record's lifetime.
func TestVaneAppLimitedWindowDoesNotCapPick(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	t.Cleanup(func() {
		group.Close()
		dropVaneRecordedEvents(group)
	})
	probedAt := clock.Now()
	epoch := vaneNodeEpochForTest(group, alpha)
	lease := vaneMemberLease{name: alpha.Name(), identity: alpha.identity, epoch: epoch}
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, epoch, vaneTransportTCP, probedAt, 30_000_000)
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, epoch, vaneTransportTCP, probedAt, 30_000_000)
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
		lowerBoundBPS: 40_000_000, bytes: 4 << 20, capHit: true, observedAt: probedAt,
	}
	group.racingRuntime.mu.Unlock()

	// Two app-limited windows, each well under half the probe claim.
	clock.Advance(time.Minute)
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, epoch, vaneTransportTCP, clock.Now(), 1_000_000)
	clock.Advance(time.Minute)
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, epoch, vaneTransportTCP, clock.Now(), 400_000)
	now := clock.Now()

	group.mu.Lock()
	group.learning.mu.Lock()
	learned := group.nodes[alpha.Name()].snapshot(vaneTransportTCP, now)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.True(t, learned.throughput.valid)
	require.Greater(t, learned.throughput.value, math.Log(400_000), "the learned estimate stays above the app-limited window")

	var scored []vaneDiagnosticRecord
	group.diagnostics.sink = func(record vaneDiagnosticRecord) {
		if record.kind == "pick-scored" {
			scored = append(scored, record)
		}
	}
	metadata := &C.Metadata{Host: "limited.example", DstPort: 443, NetWork: C.TCP}
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, alpha.Name(), decision.proxy.Name())
	require.Len(t, scored, 1)
	parts := scoreVaneMetricsPartsWith(vaneScoringFlat(), learned)
	require.Equal(t, parts.total, scored[0].scoreMicros, "a demoted probe record must not cap the pick at the app-limited rate")
	require.Equal(t, parts.explain(), scored[0].scoreParts)

	group.racingRuntime.mu.Lock()
	record := group.racingRuntime.capabilities[lease]
	group.racingRuntime.mu.Unlock()
	require.Equal(t, float64(400_000), record.lowerBoundBPS, "admission must still see the demoted rate")
	require.True(t, record.observedAt.Equal(probedAt), "a demotion must not renew the probe record")
	_, fresh := group.snapshotFreshCapabilities(probedAt.Add(vaneRacingCapabilityTTL + time.Second))[lease]
	require.False(t, fresh, "the demoted record expires with the original probe TTL")
}

// TEST-STICKY-ANCHOR-COOLING-01 (P2): the global transport anchor sitting on
// its switch-away cooldown must not stop sticky writes. Sticky is per target,
// and the switch that cooled the anchor is exactly when family members need
// one shared exit.
func TestVaneStickyWrittenWhileAnchorCools(t *testing.T) {
	group, clock, alpha, beta, _ := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	vaneMakeAlphaBestForTest(group, alpha, beta)
	group.mu.Lock()
	group.anchors[vaneAnchorKey{transport: vaneTransportTCP}] = vaneAnchor{name: alpha.Name()}
	group.mu.Unlock()
	vaneCoolNodeForTest(group, alpha.Name(), clock.Now().Add(10*time.Minute))

	metadata := &C.Metadata{Host: "rr5.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, beta.Name(), decision.proxy.Name(), "the cooling anchor is skipped")
	require.Equal(t, beta.Name(), vaneStickyForTest(group, metadata.Host, metadata.DstPort),
		"the family keeps one exit even while the global anchor cools")
	// A sibling host of the same family follows the sticky exit.
	sibling := &C.Metadata{Host: "rr9.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	require.Equal(t, beta.Name(), vaneStickyForTest(group, sibling.Host, sibling.DstPort))

	group.mu.Lock()
	anchor := group.anchors[vaneAnchorKey{transport: vaneTransportTCP}]
	group.mu.Unlock()
	require.Equal(t, alpha.Name(), anchor.name, "anchor retention is unchanged: a cooled anchor keeps its slot")
}

// TEST-UDP-NODE-COOLDOWN-01 (P3): the node is the failing unit, so its
// cooldown keeps it out of UDP picks too, and TCP/UDP picks for one family no
// longer fight over the shared sticky slot.
func TestVaneUDPRespectsNodeCooldownAndSharesSticky(t *testing.T) {
	group, clock, alpha, beta, _ := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	vaneMakeAlphaBestForTest(group, alpha, beta)

	udp := &C.Metadata{Host: "rr1.googlevideo.com", DstPort: 443, NetWork: C.UDP}
	require.Equal(t, alpha.Name(), group.pickDecision(t.Context(), udp, vaneTransportUDP, false, true).proxy.Name(),
		"precondition: alpha is the best UDP node")
	clock.Advance(vaneStickyTTL + time.Second)

	vaneCoolNodeForTest(group, alpha.Name(), clock.Now().Add(10*time.Minute))
	tcp := &C.Metadata{Host: "rr2.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	for round := 0; round < 3; round++ {
		tcpPick := group.pickDecision(t.Context(), tcp, vaneTransportTCP, false, true)
		require.Equal(t, beta.Name(), tcpPick.proxy.Name(), "round %d tcp", round)
		require.Equal(t, beta.Name(), vaneStickyForTest(group, tcp.Host, tcp.DstPort), "round %d tcp sticky", round)
		udpPick := group.pickDecision(t.Context(), udp, vaneTransportUDP, false, true)
		require.Equal(t, beta.Name(), udpPick.proxy.Name(), "round %d udp must skip the cooling node", round)
		require.Equal(t, beta.Name(), vaneStickyForTest(group, udp.Host, udp.DstPort), "round %d udp sticky", round)
	}

	clock.Advance(10*time.Minute + vaneStickyTTL + time.Second)
	require.Equal(t, alpha.Name(), group.pickDecision(t.Context(), udp, vaneTransportUDP, false, true).proxy.Name(),
		"the node returns to UDP picks once its cooldown ends")
}

// TEST-UDP-TARGET-PREFERENCE-01 (P3): a new UDP session of a family follows
// the exit TCP just switched that family to, read-only: it never claims the
// handoff token, never consumes the hint, and leaves the lease for TCP.
func TestVaneUDPFollowsTargetHandoffReadOnly(t *testing.T) {
	group, _, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	vaneMakeAlphaBestForTest(group, alpha, beta)
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Equal(t, alpha.Name(), plan.current)
	require.Empty(t, group.commitTargetHandoff(plan))
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)

	// Isolate the preference read from the node cooldown: with alpha's
	// switch-away cooldown cleared, plain ranking would pick alpha again.
	group.mu.Lock()
	group.nodes[alpha.Name()].cooldown = time.Time{}
	group.nodes[alpha.Name()].switchAway = 0
	hintsBefore := len(group.hints)
	ledgerBefore := len(group.ledger)
	group.mu.Unlock()

	udp := &C.Metadata{Host: "rr7.googlevideo.com", DstPort: 443, NetWork: C.UDP}
	udpPick := group.pickDecision(t.Context(), udp, vaneTransportUDP, false, true)
	require.Equal(t, beta.Name(), udpPick.proxy.Name(), "a new UDP session follows the family's TCP handoff")
	require.Nil(t, udpPick.handoff, "UDP never carries a TCP handoff token")

	group.mu.Lock()
	lease, leased := group.targetHandoffs[key]
	require.True(t, leased)
	require.False(t, lease.claimed, "UDP must not claim the TCP handoff lease")
	require.Equal(t, hintsBefore, len(group.hints))
	require.Equal(t, ledgerBefore, len(group.ledger))
	group.mu.Unlock()

	tcpPick := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, beta.Name(), tcpPick.proxy.Name())
	require.NotNil(t, tcpPick.handoff, "the TCP reconnect still claims its token")
}

// TEST-UDP-TARGET-PREFERENCE-02 (P3): a settled target preference is read by
// UDP picks as well; a preferred node without UDP support falls back to the
// ordinary ranking instead of failing, and the preference survives for TCP.
func TestVaneUDPTargetPreferenceRequiresUDPSupport(t *testing.T) {
	tests := []struct {
		name    string
		betaUDP bool
		wantUDP string
	}{
		{name: "udp capable preference is followed", betaUDP: true, wantUDP: "beta"},
		{name: "tcp only preference falls back to ranking", betaUDP: false, wantUDP: "alpha"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			beta := newVaneTestProxy("beta", true, test.betaUDP)
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
			t.Cleanup(func() { _ = group.Close() })
			configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
			configureVaneSwitchForTest(t, group, vaneSwitchLive)
			vaneMakeAlphaBestForTest(group, alpha, beta)

			tcp := &C.Metadata{Host: "rr1.googlevideo.com", DstPort: 443, NetWork: C.TCP}
			key, ok := group.targetScopeForKey(tcp.Host, tcp.DstPort)
			require.True(t, ok)
			now := clock.Now()
			group.mu.Lock()
			group.targetPreferences[key] = vaneTargetPreference{
				to: group.memberLeaseLocked(beta.Name(), beta.identity), expiresAt: now.Add(10 * time.Minute), updatedAt: now,
			}
			group.mu.Unlock()

			udp := &C.Metadata{Host: "rr3.googlevideo.com", DstPort: 443, NetWork: C.UDP}
			udpPick := group.pickDecision(t.Context(), udp, vaneTransportUDP, false, true)
			require.Equal(t, test.wantUDP, udpPick.proxy.Name())
			require.True(t, udpPick.proxy.SupportUDP(), "a UDP pick never lands on a node without UDP")

			group.mu.Lock()
			_, kept := group.targetPreferences[key]
			group.mu.Unlock()
			require.True(t, kept, "the UDP read must not delete the TCP preference")
			clock.Advance(vaneStickyTTL + time.Second)
			require.Equal(t, beta.Name(), group.pickDecision(t.Context(), tcp, vaneTransportTCP, false, true).proxy.Name())
		})
	}
}
