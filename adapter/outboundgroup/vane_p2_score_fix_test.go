package outboundgroup

import (
	"context"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// scoreCapPoolForTest censuses pick's pool the same way pick does, so a test can
// express which pool shape it built without hand-rolling a predicate. It is a
// shape/diagnostic cross-check only: the load-bearing assertions in the
// P2-1 tests are the real outputs — plan.capFallback and the returned reason
// for prepare, the returned reason/candidates and pick's actual winner for the
// race — not this helper agreeing with itself.
func scoreCapPoolForTest(group *Vane, transport vaneTransport) vaneCapPool {
	proxies := group.GetProxies(false)
	now := group.clock.Now()
	group.mu.Lock()
	group.learning.mu.Lock()
	pool := group.vaneCapPoolForLocked(proxies, transport, now)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	return pool
}

// SCORE-P2-1-A (#306 P2-1): the divergence case. Every ADMITTED challenger is
// capped, but the current node is uncapped (no latency evidence), so pick's
// pool is NOT all-capped. prepare must report the same capFallback pick would
// (false) and must not commit a challenger pick would refuse. The old subset
// read called this pool "all capped" and returned a challenger.
func TestVanePrepareCapFallbackMatchesPickPool(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 700, 10)
	// cur carries no latency evidence, so it is a healthy uncapped candidate.
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	pool := scoreCapPoolForTest(group, vaneTransportTCP)
	require.False(t, pool.fallback(), "an uncapped current must keep pick's pool off the all-capped fallback")

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Equal(t, pool.fallback(), plan.capFallback,
		"prepare's capFallback must equal pick's verdict over pick's pool")
	require.NotEmpty(t, reason, "every admitted challenger is capped and the pool is not all-capped: prepare must decline")
	require.Empty(t, plan.challenger)
}

// SCORE-P2-1-B (#306 P2-1): the positive case. Every healthy candidate,
// current included, is capped, so pick WOULD fail open. prepare must agree
// (capFallback true), commit must succeed, and pick must then honour the exact
// hint prepare committed — not reject it.
func TestVanePrepareCapFallbackAllCappedCommitAndPickAgree(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, cur, 600, 10)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 700, 10)
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	pool := scoreCapPoolForTest(group, vaneTransportTCP)
	require.True(t, pool.fallback(), "every candidate capped is pick's fail-open pool")

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.True(t, plan.capFallback)
	require.NotEmpty(t, plan.challenger)
	require.Empty(t, group.commitReconnectDetailed(plan))

	decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, plan.challenger, decision.proxy.Name(),
		"pick must honour the cap-fallback hint prepare committed")
}

// SCORE-P2-6 (#307 P2-6): a fresh targetCap recorded from real traffic
// (300 kbps at T0) must keep pricing the node even when a probe measured one
// minute LATER claims 50 Mbps. Under the old capAt-vs-observedAt rule the newer
// probe suppressed the cap and the throttled node won on its inflated score.
func TestVaneTargetCapOutranksNewerProbe(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	now := clock.Now()
	// alpha would win on learned throughput and an even faster fresh probe,
	// so only the real-traffic cap can keep it out of the top slot.
	seedVaneHardCapScores(group, clock, alpha, beta, 20_000_000, 5_000_000)
	seedVaneCapability(group, clock, alpha, 50_000_000) // probe at T0+1min

	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	group.mu.Lock()
	lease := group.memberLeaseLocked(alpha.Name(), alpha.identity)
	zero := vaneMemberLease{name: lease.name, identity: lease.identity, epoch: 0}
	rec := group.targetFailures[vaneTargetFailureKey{target: key, member: lease}]
	rec.capBPS = 300_000
	rec.capSamples = 1
	rec.capAt = now.Add(-1 * time.Minute) // recorded at T0, probe is newer
	group.targetFailures[vaneTargetFailureKey{target: key, member: lease}] = rec
	// Also under the zero-epoch lease pick falls back to when an incarnation
	// mismatch occurs, so the test does not depend on the node's adoption state.
	group.targetFailures[vaneTargetFailureKey{target: key, member: zero}] = rec
	group.mu.Unlock()

	decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, beta.Name(), decision.proxy.Name(),
		"a fresh targetCap must outrank a newer probe; the throttled node must not win")

	// And the read side sees it as fresh despite the newer probe.
	group.mu.Lock()
	_, fresh := group.targetCapabilityLocked(key, lease, now)
	group.mu.Unlock()
	require.True(t, fresh)
}

// SCORE-P2-7-A (#307 P2-7): a capAt in the future beyond the clock-skew
// tolerance is not fresh — it must not live forever.
func TestVaneTargetCapabilityRejectsFutureStamp(t *testing.T) {
	group, clock, alpha, _, metadata := newLatencyCapGroup(t)
	now := clock.Now()
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	group.mu.Lock()
	lease := group.memberLeaseLocked(alpha.Name(), alpha.identity)
	group.mu.Unlock()

	setCap := func(capAt time.Time) {
		group.mu.Lock()
		capKey := vaneTargetFailureKey{target: key, member: lease}
		rec := group.targetFailures[capKey]
		rec.capBPS, rec.capSamples, rec.capAt = 300_000, 1, capAt
		group.targetFailures[capKey] = rec
		group.mu.Unlock()
	}
	freshAt := func(at time.Time) bool {
		group.mu.Lock()
		defer group.mu.Unlock()
		_, fresh := group.targetCapabilityLocked(key, lease, now)
		return fresh
	}

	setCap(now.Add(10 * time.Minute))
	require.False(t, freshAt(now), "a capAt ten minutes in the future is forged/rolled-back, not fresh")
	setCap(now.Add(time.Minute))
	require.True(t, freshAt(now), "a stamp within the skew tolerance is still fresh")
	setCap(now.Add(-time.Minute))
	require.True(t, freshAt(now), "a recent past capAt is fresh")
	setCap(now.Add(-vaneTargetEvidenceTTL - time.Minute))
	require.False(t, freshAt(now), "an expired capAt stays expired")
}

// SCORE-P2-7-B (#307 P2-7): the latency staleness predicate must not treat a
// future latencyAt as forever fresh.
func TestVaneLatencyFutureStampIsStale(t *testing.T) {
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

	state.latencyMs, state.latencySamples = 600, 10
	state.latencyAt = now.Add(10 * time.Minute)
	require.True(t, state.snapshot(vaneTransportTCP, now).latencyStale,
		"a latencyAt ten minutes in the future is stale, not eternally fresh")

	state.latencyAt = now.Add(time.Minute)
	require.False(t, state.snapshot(vaneTransportTCP, now).latencyStale,
		"a stamp within the skew tolerance is not stale")

	state.latencyAt = now.Add(-vaneEvidenceMaxAge - time.Minute)
	require.True(t, state.snapshot(vaneTransportTCP, now).latencyStale,
		"an old stamp is stale")
}

// SCORE-P2-7-C: the shared helper itself — the unit contract the two callers
// rely on.
func TestVaneEvidenceFreshHelper(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	require.False(t, vaneEvidenceFresh(time.Time{}, now, time.Hour))
	require.False(t, vaneEvidenceFresh(now.Add(10*time.Minute), now, time.Hour), "far future")
	require.True(t, vaneEvidenceFresh(now.Add(time.Minute), now, time.Hour), "slight skew is fine")
	require.True(t, vaneEvidenceFresh(now.Add(-time.Minute), now, time.Hour))
	require.True(t, vaneEvidenceFresh(now.Add(-vaneEvidenceMaxAge), now, vaneEvidenceMaxAge), "exactly at TTL is fresh")
	require.False(t, vaneEvidenceFresh(now.Add(-2*time.Hour), now, time.Hour), "older than TTL")
}

// SCORE-P2-6-E2E (#307 P2-6): the same guarantee as
// TestVaneTargetCapOutranksNewerProbe, but the targetCap record is written by
// the REAL settle path — settleTargetHandoff calls recordTargetEvidenceLocked
// and then writes the targetFailures cap fields — instead of hand-building
// targetFailures. It pins the field contract the hand-built test could only
// imitate: capAt and lastObservedAt must be the same settlement instant,
// capSamples must advance, and the parallel targetEvidence observedAt must
// agree. A probe one minute later is strictly newer, yet the still-fresh cap
// must keep pricing beta down so alpha wins the pick.
func TestVaneTargetCapFromRealSettleOutranksNewerProbe(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)

	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	require.Equal(t, beta.Name(), decision.handoff.to)
	token := decision.handoff

	t0 := clock.Now()
	require.True(t, group.settleTargetHandoff(token, token.toLease, vaneThroughputObservation{
		BitsPerSecond: 300_000,
		TotalBytes:    4 * 1024 * 1024,
		Age:           20 * time.Second,
	}))

	// Field contract of the real write path.
	group.mu.Lock()
	capRec := group.targetFailures[vaneTargetFailureKey{target: token.targetKey, member: token.toLease}]
	ev := group.targetEvidence[vaneTargetEvidenceKey{target: token.targetKey, member: token.toLease}]
	group.mu.Unlock()
	require.Equal(t, int64(1), capRec.capSamples)
	require.Equal(t, 300_000.0, capRec.capBPS)
	require.Equal(t, t0, capRec.capAt, "settle records capAt at the settlement instant")
	require.Equal(t, capRec.capAt, capRec.lastObservedAt,
		"real path keeps capAt and lastObservedAt on the same settlement instant")
	require.Equal(t, t0, ev.observedAt, "recordTargetEvidenceLocked wrote the same instant")
	require.Equal(t, 300_000.0, ev.bitsPerSecond)

	// One minute later a racing probe re-measures beta at 50 Mbps.
	clock.Advance(time.Minute)
	probeAt := clock.Now()
	require.True(t, probeAt.After(capRec.capAt), "probe is strictly newer than the cap record")
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, betaLease, 50_000_000, probeAt)

	// Read side: the cap is still fresh and authoritative at probe time.
	group.mu.Lock()
	capBPS, fresh := group.targetCapabilityLocked(token.targetKey, token.toLease, probeAt)
	group.mu.Unlock()
	require.True(t, fresh, "a one-minute-old real-traffic cap is still fresh")
	require.Equal(t, 300_000.0, capBPS)

	// Step past the no-gain cooldown (slowCooldown=5m in tests) while the cap
	// is still inside its 10m TTL and the probe is still fresh (10m TTL).
	clock.Advance(4*time.Minute + time.Second)
	probeObserved := probeAt
	require.True(t, clock.Now().Sub(probeObserved) <= vaneRacingCapabilityTTL,
		"the newer probe is still live at pick time")
	picked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, alpha.Name(), picked.proxy.Name(),
		"a real-settle targetCap must outrank a newer probe; the throttled node must not be restored")
}

// SCORE-P2-1-C (#306 P2-1, race side): the race's exact divergence shape — every
// CHALLENGER is capped but the current node carries no latency evidence, so
// pick's full pool is not all-capped. The race must refuse to offer the capped
// challengers ("challengers-capped") instead of handing commit a hint pick
// would reject. The load-bearing checks are the returned reason/candidates
// (the race's real output) and pick's actual winner; scoreCapPoolForTest only
// documents which pool we built.
func TestVaneRaceChallengersCappedRefused(t *testing.T) {
	group, clock, cur, alpha, beta, metadata := newVaneHardCapGroup(t)
	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 700, 10)
	// cur carries no latency evidence, so it is a healthy uncapped candidate.
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	require.False(t, scoreCapPoolForTest(group, vaneTransportTCP).fallback(),
		"an uncapped current keeps pick's pool off the all-capped fallback")

	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	request := vaneRaceRequest{
		targetKey:   key,
		target:      metadata.Host,
		port:        metadata.DstPort,
		current:     vaneMemberLease{name: cur.Name(), identity: cur.identity},
		currentBPS:  1_000_000,
		requiredBPS: 2_000_000,
		totalBytes:  4 * 1024 * 1024,
		age:         20 * time.Second,
		lowWindows:  3,
		generation:  group.learningGeneration,
		requestedAt: clock.Now(),
	}

	candidates, reason := group.snapshotRaceCandidates(request)
	require.Empty(t, candidates, "capped challengers must not be offered around an uncapped current")
	require.Equal(t, "challengers-capped", reason)

	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, cur.Name(), decision.proxy.Name(),
		"pick refuses capped nodes when the pool is not all-capped; the race must agree")
}

// SCORE-P2-1-D (#306 P2-1, race side): the pool-shape partner. Same capped
// challengers, but a third node with NO latency evidence is also uncapped, so
// the race must NOT refuse — it drops only the capped challengers and offers
// the uncapped one. Pinning both shapes stops a future "fix" that merely always
// refuses whenever a challenger is capped.
func TestVaneRaceUncappedThirdChallengerKeepsRaceAlive(t *testing.T) {
	clock := newVaneConnTestClock()
	cur := newVaneTestProxy("cur", true, true)
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, cur, alpha, beta, gamma)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	metadata := &C.Metadata{Host: "rr-third.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	t.Cleanup(func() { dropVaneRecordedEvents(group) })

	seedVaneHardCapLatency(t, group, alpha, 600, 10)
	seedVaneHardCapLatency(t, group, beta, 700, 10)
	// cur and gamma carry no latency evidence: both are uncapped. gamma is a
	// challenger, so its uncapped state is what keeps the race alive.
	seedVaneHardCapScores(group, clock, alpha, beta, 50_000_000, 5_000_000)

	require.False(t, scoreCapPoolForTest(group, vaneTransportTCP).fallback(),
		"the no-evidence nodes keep pick's pool off the all-capped fallback")

	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	request := vaneRaceRequest{
		targetKey:   key,
		target:      metadata.Host,
		port:        metadata.DstPort,
		current:     vaneMemberLease{name: cur.Name(), identity: cur.identity},
		currentBPS:  1_000_000,
		requiredBPS: 2_000_000,
		totalBytes:  4 * 1024 * 1024,
		age:         20 * time.Second,
		lowWindows:  3,
		generation:  group.learningGeneration,
		requestedAt: clock.Now(),
	}

	candidates, reason := group.snapshotRaceCandidates(request)
	require.Empty(t, reason, "an uncapped challenger keeps the race alive")
	require.Len(t, candidates, 1, "only the uncapped challenger may be offered")
	require.Equal(t, gamma.Name(), candidates[0].member.name)
	require.False(t, candidates[0].hardCapped)
}
