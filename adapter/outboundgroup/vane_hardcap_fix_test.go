package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// seedVaneHardCapLatency writes a node's RTT EMA evidence directly.
func seedVaneHardCapLatency(t *testing.T, group *Vane, proxy *vaneTestProxy, latencyMs float64, samples uint64) {
	t.Helper()
	now := group.clock.Now()
	group.mu.Lock()
	group.learning.mu.Lock()
	state := group.ensureProxyNodeLocked(proxy, now)
	state.latencyMs = latencyMs
	state.latencySamples = samples
	state.latencyAt = now
	group.learning.mu.Unlock()
	group.mu.Unlock()
}

// seedVaneHardCapThroughput writes the fresh real-traffic sample a candidate
// needs to pass prepare's admission bar.
func seedVaneHardCapThroughput(group *Vane, name string, bps float64) {
	group.mu.Lock()
	group.ensureNodeControlLocked(name, group.clock.Now()).recentTCPThroughput = vaneRecentThroughput{
		bitsPerSecond: bps,
		observedAt:    group.clock.Now(),
	}
	group.mu.Unlock()
}

func newVaneHardCapGroup(t *testing.T) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *vaneTestProxy, *C.Metadata) {
	t.Helper()
	clock := newVaneConnTestClock()
	cur := newVaneTestProxy("cur", true, true)
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, cur, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	metadata := &C.Metadata{Host: "rr-hardcap.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	return group, clock, cur, alpha, beta, metadata
}

// seedVaneHardCapScores seeds the throughput dimension of both challengers so
// the latency cap, not an accidental throughput tie, decides the ranking.
func seedVaneHardCapScores(group *Vane, clock *vaneConnTestClock, alpha, beta *vaneTestProxy, alphaBPS, betaBPS float64) {
	now := clock.Now()
	for i := 0; i < 3; i++ {
		group.observeThroughput(alpha.Name(), vaneTransportTCP, now, alphaBPS)
		group.observeThroughput(beta.Name(), vaneTransportTCP, now, betaBPS)
	}
	seedVaneHardCapThroughput(group, alpha.Name(), alphaBPS)
	seedVaneHardCapThroughput(group, beta.Name(), betaBPS)
}

// HARD-CAP-PREPARE-01: with a 600ms high-throughput challenger and a 120ms
// low-throughput one, prepare must skip the capped one instead of letting the
// throughput score pick it.
func TestVanePrepareReconnectSkipsLatencyCappedChallenger(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 120, 10)
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.Equal(t, beta.Name(), plan.challenger)
	require.False(t, plan.capFallback)
}

// HARD-CAP-PREPARE-02: when every healthy candidate — the current node
// included — is capped, prepare fails open and still returns a challenger (and
// marks the plan capFallback so commit does not re-reject it). The current node
// must be capped too: with an uncapped current in the pool pick's capFallback is
// false, and prepare must agree rather than commit a hint pick would refuse
// (#306 P2-1); that mixed case is pinned by
// TestVanePrepareCapFallbackMatchesPickPool.
func TestVanePrepareReconnectLatencyCapFailOpen(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, cur, 600, 10)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 700, 10)
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.True(t, plan.capFallback)
	require.NotEmpty(t, plan.challenger)
}

// HARD-CAP-PREPARE-03: a plan prepared before the cap is not a licence to
// commit a now-capped challenger. Commit must refuse before cooling the
// current node, spending budget or writing a hint.
func TestVaneCommitReconnectRejectsLatencyCappedChallenger(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 120, 10)
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.Equal(t, beta.Name(), plan.challenger)

	// The challenger's RTT EMA climbs above the cap between prepare and commit.
	seedVaneHardCapLatency(t, group, beta, 600, 10)
	require.Equal(t, "challenger-latency-capped", group.commitReconnectDetailed(plan))

	group.mu.Lock()
	_, hinted := group.hints[key]
	cooling := group.nodeCoolingLocked(cur.Name(), clock.Now())
	budget := group.budget[budgetKeyForTarget(metadata.Host, metadata.DstPort)]
	group.mu.Unlock()
	require.False(t, hinted, "a capped challenger must not arm a hint")
	require.False(t, cooling, "a capped challenger must not cool the current node")
	require.Zero(t, budget.count, "a capped challenger must not spend the switch budget")
}

// HARD-CAP-CONFIDENCE-01: one 600ms sample must not cap a node; five must; and
// stale latency evidence must stop capping it (a bounded chance to recover).
func TestVaneLatencyHardCapConfidenceAndStaleness(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	t.Cleanup(func() { _ = group.Close() })
	now := clock.Now()

	group.mu.Lock()
	group.learning.mu.Lock()
	state := group.ensureProxyNodeLocked(alpha, now)
	group.learning.mu.Unlock()
	group.mu.Unlock()

	state.latencyMs = 600
	state.latencySamples = 1
	state.latencyAt = now
	require.False(t, vaneLatencyHardCapped(state.snapshot(vaneTransportTCP, now)),
		"one 600ms sample (confidence 0.1) must not hard-cap the node")

	state.latencySamples = 5
	require.True(t, vaneLatencyHardCapped(state.snapshot(vaneTransportTCP, now)),
		"five 600ms samples (confidence 0.5) must hard-cap the node")

	state.latencySamples = 10
	state.latencyAt = now.Add(-vaneEvidenceMaxAge - time.Second)
	require.False(t, vaneLatencyHardCapped(state.snapshot(vaneTransportTCP, now)),
		"stale latency evidence must stop capping so the node can earn fresh samples")
}

// HARD-CAP-IDENTITY-01: after a same-name provider rebind the new identity must
// not inherit the old identity's learned good state in prepare.
func TestVanePrepareReconnectDoesNotReuseReboundIdentityState(t *testing.T) {
	clock := newVaneConnTestClock()
	cur := newVaneTestProxy("cur", true, true)
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.identity = "alpha-old"
	alpha.delay = 20
	beta := newVaneTestProxy("beta", true, true)
	beta.identity = "beta"
	beta.delay = 10
	group, provider := newVaneGroupForTest(clock, 10, time.Hour, cur, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	metadata := &C.Metadata{Host: "rr-rebind.googlevideo.com", DstPort: 443, NetWork: C.TCP}

	// alpha (old identity) is the clear winner on both latency and throughput.
	seedVaneHardCapLatency(t, group, alpha, 80, 10)
	seedVaneHardCapLatency(t, group, beta, 120, 10)
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 30_000_000)

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.Equal(t, alpha.Name(), plan.challenger, "the old identity's state is a valid candidate before the rebind")

	newAlpha := newVaneTestProxy("alpha", true, true)
	newAlpha.identity = "alpha-new"
	newAlpha.delay = 20
	provider.setProxies(cur, newAlpha, beta)

	group.mu.Lock()
	group.learning.mu.Lock()
	snap := group.vaneSnapshotForLocked(alpha.Name(), newAlpha.identity, clock.Now())
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.False(t, snap.latency.valid, "the new identity must not see the old identity's latency state")

	plan, reason = group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.NotEqual(t, alpha.Name(), plan.challenger, "prepare must not reuse the old identity's knownGood")
	require.Equal(t, beta.Name(), plan.challenger)
}

// HARD-CAP-IDENTITY-02: proxyForNode is identity-checked; a same-name proxy
// with another identity reads as absent.
func TestVaneProxyForNodeRequiresIdentity(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	t.Cleanup(func() { _ = group.Close() })

	require.Same(t, C.Proxy(alpha), group.proxyForNode("alpha", alpha.identity))
	require.Nil(t, group.proxyForNode("alpha", "alpha-other"))
	require.Same(t, C.Proxy(alpha), group.proxyForNode("alpha", ""))
}

// HARD-CAP-IDENTITY-03: siblingFlows only matches flows of the exact same
// identity; two same-name, same-candidate flows from different incarnations
// must not close each other.
func TestVaneSiblingFlowsRequireSameIdentity(t *testing.T) {
	group, _, alpha, _, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() {
		group.Close()
		dropVaneRecordedEvents(group)
	})
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	key := group.targetScopeKey(metadata.Host, metadata.DstPort)

	f1 := newVaneFlow(group, alpha.Name(), metadata, nil)
	f2 := newVaneFlow(group, alpha.Name(), metadata, nil)
	f3 := newVaneFlow(group, alpha.Name(), metadata, nil)
	require.NotNil(t, f1)
	require.NotNil(t, f2)
	require.NotNil(t, f3)
	t.Cleanup(func() {
		f1.releaseActiveFlowCount()
		f2.releaseActiveFlowCount()
		f3.releaseActiveFlowCount()
	})
	f1.identity = "identity-one"
	f2.identity = "identity-two"
	f3.identity = "identity-one"

	siblings := group.siblingFlows(key, alpha.Name(), f1.identity, f1)
	require.Len(t, siblings, 1)
	require.Same(t, f3, siblings[0])
}

// HARD-CAP-HASHPIN-01: the hash pin honours the same cap fail-open as pick: an
// unhealthy uncapped node must not suppress the fail-open while every healthy
// candidate is capped.
func TestVaneHashPinCappedParityWithUnhealthyUncapped(t *testing.T) {
	group, clock, byName := newVaneHashPinGroup(t, "a", "b", "c", "d")
	group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: "youtube.com"}}
	metadata := vaneHashMetadata("youtube.com")
	now := clock.Now()

	byName["d"].alive = false
	for _, name := range []string{"a", "b", "c"} {
		group.mu.Lock()
		group.learning.mu.Lock()
		state := group.ensureProxyNodeLocked(byName[name], now)
		state.latencyMs, state.latencySamples, state.latencyAt = 600, 10, now
		group.learning.mu.Unlock()
		group.mu.Unlock()
	}

	picked := group.pick(metadata, vaneTransportTCP, true, false)
	require.NotNil(t, picked)
	require.NotEqual(t, "d", picked.Name())

	proxies := group.GetProxies(false)
	// Exactly one healthy candidate is the pin: with the fail-open broken
	// every capped candidate reads unusable and none is pinned; with the
	// unhealthy node counted as uncapped the same happens. The old form
	// only checked the pick, which could pass without pinning anyone.
	pinned := 0
	for _, name := range []string{"a", "b", "c", "d"} {
		group.mu.Lock()
		group.learning.mu.Lock()
		got := group.hashPinnedCurrentLocked(metadata.Host, metadata.DstPort, name, proxies, metadata, now)
		group.learning.mu.Unlock()
		group.mu.Unlock()
		if name == "d" {
			require.False(t, got, "the unhealthy node is never the pin")
		} else if got {
			pinned++
		}
	}
	require.Equal(t, 1, pinned,
		"all healthy candidates capped + one unhealthy uncapped must fail open like pick")
}

// HARD-CAP-HASHPIN-02: hashPinnedCurrentLocked reads the unified snapshot, so
// a learning-only node's capped state is visible (a.nodes has no entry).
func TestVaneHashPinSeesLearningOnlyNode(t *testing.T) {
	group, clock, byName := newVaneHashPinGroup(t, "a", "b", "c", "d")
	group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: "youtube.com"}}
	metadata := vaneHashMetadata("youtube.com")
	now := clock.Now()

	pinned := group.pick(metadata, vaneTransportTCP, true, false)
	require.NotNil(t, pinned)
	name := pinned.Name()
	identity := byName[name].identity

	group.mu.Lock()
	group.learning.mu.Lock()
	state := &vaneNodeState{
		name: name, identity: identity, epoch: 1, lastObservedAt: now,
		latencyMs: 600, latencySamples: 10, latencyAt: now,
	}
	group.learning.nodes[vaneLearningNodeKey(name, identity)] = state
	delete(group.nodes, name)
	snap := group.vaneSnapshotForLocked(name, identity, now)
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.True(t, vaneLatencyHardCapped(snap), "the learning-only node's capped state must be visible")

	group.mu.Lock()
	group.learning.mu.Lock()
	still := group.hashPinnedCurrentLocked(metadata.Host, metadata.DstPort, name, group.GetProxies(false), metadata, now)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.False(t, still, "a learning-only capped pin must fail over like any other capped member")
}
