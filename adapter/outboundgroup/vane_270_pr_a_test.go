package outboundgroup

import (
	"math"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// #270 PR-A item 9: the early-return pick-scored diagnostic must report the
// ranking score (probeHint folded in), not a fresh node snapshot scored on
// the same scale without the hint.
func TestVane270EarlyReturnDiagnosticUsesRankingScore(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	metadata := &C.Metadata{Host: "rr1.googlevideo.com", DstPort: 443, NetWork: C.TCP}

	var records []vaneDiagnosticRecord
	group.diagnostics.sink = func(record vaneDiagnosticRecord) {
		records = append(records, record)
	}

	// A fresh slow probe for beta: ranking folds it in as probeHint and
	// prices beta far below its unmeasured prior.
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities[vaneMemberLease{name: "beta", identity: beta.identity}] = vaneCapabilityRecord{
		lowerBoundBPS: 300_000,
		observedAt:    clock.Now(),
	}
	group.racingRuntime.mu.Unlock()

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	group.hints[key] = vaneHint{candidate: "beta", identity: beta.identity, expiresAt: clock.Now().Add(time.Minute)}
	require.Equal(t, "beta", group.pick(metadata, vaneTransportTCP, false, true).Name())

	var scored *vaneDiagnosticRecord
	for i := range records {
		if records[i].kind == "pick-scored" && records[i].reason == "hint" {
			scored = &records[i]
		}
	}
	require.NotNil(t, scored, "the hint early return logs a pick-scored record")
	require.Equal(t, "beta", scored.to)

	scoring := vaneScoringForLow(group.flow.lowThroughputBPS)
	withHint := scoreVaneMetricsPartsWith(scoring, vaneMetricsSnapshot{
		probeHint: vaneMetricEstimate{
			value:      vaneLogClamp(300_000, 8_192, 1_000_000_000),
			evidence:   1,
			confidence: 1,
			valid:      true,
		},
	}).total
	withoutHint := scoreVaneMetricsPartsWith(scoring, vaneMetricsSnapshot{}).total
	require.NotEqual(t, withoutHint, withHint, "the slow probe must move the score for this test to mean anything")
	require.Equal(t, withHint, scored.scoreMicros,
		"diagnostic score is the ranking score, probeHint included")
}

// #270 PR-A items 10/48: coverage counts the profile dimensions and the
// probeHint, and full coverage stops exploration instead of rotating.
func TestVane270ExplorationCoverageCountsProfileAndHint(t *testing.T) {
	full := vaneMetricEstimate{valid: true, confidence: 1}
	profileOnly := vaneMetricsSnapshot{
		loss: full, latency: full, success: full,
		maxRate: full, duration: full, downloadTotal: full,
	}
	// Profile weights: .12+.17+.03+.10+.02+.02 = .46 of the TCP total.
	require.Equal(t, int64(460_000), vaneEvidenceCoverageMicros(profileOnly, vaneTransportTCP))
	// On UDP the denominator drops response+throughput (.64), profile stays.
	require.Equal(t, int64(718_750), vaneEvidenceCoverageMicros(profileOnly, vaneTransportUDP))

	hintOnly := vaneMetricsSnapshot{probeHint: full}
	require.Equal(t, int64(300_000), vaneEvidenceCoverageMicros(hintOnly, vaneTransportTCP),
		"a fresh probeHint is full throughput evidence")
	require.Zero(t, vaneEvidenceCoverageMicros(hintOnly, vaneTransportUDP),
		"throughput evidence does not count where UDP cannot observe it")

	half := vaneMetricEstimate{valid: true, confidence: 0.5}
	union := vaneMetricsSnapshot{throughput: half, probeHint: half}
	require.Equal(t, int64(225_000), vaneEvidenceCoverageMicros(union, vaneTransportTCP),
		"learned and hint confidence union: 1-(1-.5)(1-.5) = .75 of the .30 weight")
}

func TestVane270ExplorationStopsAtFullCoverage(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	enableVaneExplorationForTest(group, 2)
	metadata := vaneExplorationMetadata("example.com", C.TCP)
	now := clock.Now()
	anchor := vaneAnchor{name: "alpha", identity: alpha.identity}
	ranked := []vaneRankedProxy{
		{proxy: alpha, vaneCandidateScore: vaneCandidateScore{name: "alpha"}, identity: alpha.identity, evidenceCoverageMicros: 1_000_000},
		{proxy: beta, vaneCandidateScore: vaneCandidateScore{name: "beta"}, identity: beta.identity, evidenceCoverageMicros: 1_000_000},
	}

	group.mu.Lock()
	group.learning.mu.Lock()
	for i := 0; i < 4; i++ {
		require.Nil(t, group.maybeSelectExplorationLocked(
			metadata, vaneTransportTCP, now, "example.com", 443, ranked, ranked[0], anchor, false, true,
		), "full coverage has nothing to explore")
	}
	scope := group.explorationScopes[vaneExplorationScopeIndex(vaneTransportTCP)]
	require.Zero(t, scope.eligibleSelections, "full-coverage picks do not advance the cadence")
	require.Zero(t, scope.explorationSelections)

	// Evidence decays below full: exploration resumes on the normal cadence.
	ranked[1].evidenceCoverageMicros = 500_000
	require.Nil(t, group.maybeSelectExplorationLocked(
		metadata, vaneTransportTCP, now, "example.com", 443, ranked, ranked[0], anchor, false, true,
	))
	selection := group.maybeSelectExplorationLocked(
		metadata, vaneTransportTCP, now, "example.com", 443, ranked, ranked[0], anchor, false, true,
	)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.NotNil(t, selection)
	require.Equal(t, "beta", selection.toCandidate)
}

// #270 PR-A item 11: an expired sticky entry whose node wins again starts a
// fresh window immediately, without waiting for the sweep.
func TestVane270StickyExpiredSameNodeRenews(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	now := clock.Now()
	k := vaneStickyKeyFor("sticky-expired.example.com", 443)

	group.mu.Lock()
	group.nodes["alpha"] = &vaneNodeState{name: "alpha", identity: alpha.identity}
	// The sweep just ran, so the expired entry will not be swept for
	// another vaneStickySweepInterval — the vacuum this item is about.
	group.stickySweptAt = now
	group.stickiness[k] = vaneStickyChoice{name: "alpha", identity: alpha.identity, expiresAt: now.Add(-time.Second)}
	group.rememberStickyLocked("sticky-expired.example.com", 443, "alpha", now)
	renewed := group.stickiness[k].expiresAt
	_, _, live := group.stickyChoiceLocked("sticky-expired.example.com", 443, now)
	group.mu.Unlock()

	require.Equal(t, now.Add(vaneStickyTTL), renewed,
		"same node winning after expiry starts a fresh sticky window")
	require.True(t, live)
}

// #270 PR-A item 12: vaneClamp must not pass NaN through.
func TestVane270ClampNaN(t *testing.T) {
	require.Equal(t, 0.0, vaneClamp(math.NaN(), 0, 1))
	require.Equal(t, 0.0, vaneClamp(math.NaN(), 0, 10))
	require.Equal(t, math.Log(8_192), vaneLogClamp(math.NaN(), 8_192, 1_000_000_000))
	require.Equal(t, 1.0, vaneClamp(math.Inf(1), 0, 1))
	require.Equal(t, 0.0, vaneClamp(math.Inf(-1), 0, 1))
	require.Equal(t, 0.5, vaneClamp(0.5, 0, 1))
}

// #270 PR-A item 13: a fractional bit/s count is a config error, not a
// silent truncation to zero.
func TestVane270BandwidthRejectsFractionalBits(t *testing.T) {
	for _, text := range []string{"0.5", "1.5", "0.0005", "1.2345K", "0.0000001M"} {
		_, err := parseVaneBandwidth(text)
		require.Error(t, err, text)
		var value vaneBandwidth
		require.Error(t, value.UnmarshalText([]byte(text)), text)
	}
	for text, want := range map[string]float64{
		"0":            0,
		"500":          500,
		"10000000":     10_000_000,
		"0.5K":         500,
		"1.5M":         1_500_000,
		"1.1M":         1_100_000,
		"1.500000E+09": 1_500_000_000,
	} {
		got, err := parseVaneBandwidth(text)
		require.NoError(t, err, text)
		require.Equal(t, want, got, text)
	}
}

// #270 PR-A item 46: a weak-handoff debt is owed by the incarnation the
// weak commit left; a rebind must not charge the new endpoint.
func TestVane270WeakDebtDoesNotCoolReboundIncarnation(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	now := clock.Now()

	group.mu.Lock()
	group.learning.mu.Lock()
	group.recordWeakHandoffDebtLocked("alpha", "test:alpha-old")
	// The name was rebound to a new endpoint before the debt materialized.
	group.nodeIdentities["alpha"] = alpha.identity
	group.nodes["alpha"] = &vaneNodeState{name: "alpha", identity: alpha.identity, lastObservedAt: now}
	group.applyWeakHandoffDebtsLocked()
	reboundCooldown := group.nodes["alpha"].cooldown
	reboundDebt := group.nodes["alpha"].switchAway

	// The same incarnation still pays its own debt in full.
	group.recordWeakHandoffDebtLocked("alpha", alpha.identity)
	group.applyWeakHandoffDebtsLocked()
	ownCooldown := group.nodes["alpha"].cooldown
	ownDebt := group.nodes["alpha"].switchAway
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.True(t, reboundCooldown.IsZero(), "the new incarnation is not cooled for the old one's debt")
	require.Zero(t, reboundDebt)
	require.Equal(t, now.Add(vaneSwitchAwayCooldown), ownCooldown)
	require.Equal(t, 1, ownDebt)
}

// #270 PR-A item 47: the anchor records its incarnation; a same-name
// rebind does not inherit it.
func TestVane270AnchorDoesNotSurviveRebind(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	metadata := &C.Metadata{Host: "example.com", DstPort: 443, NetWork: C.TCP}
	anchorKey := vaneAnchorKey{transport: vaneTransportTCP}
	now := clock.Now()

	// Anchor was earned by alpha's previous incarnation. The current alpha
	// is a different endpoint and is cooling; beta wins this pick.
	group.anchors[anchorKey] = vaneAnchor{name: "alpha", identity: "test:alpha-old"}
	group.nodes["alpha"] = &vaneNodeState{
		name: "alpha", identity: alpha.identity, lastObservedAt: now,
		cooldown: now.Add(5 * time.Minute),
	}
	require.Equal(t, "beta", group.pick(metadata, vaneTransportTCP, false, true).Name())
	require.Equal(t, vaneAnchor{name: "beta", identity: beta.identity}, group.anchors[anchorKey],
		"the rebound alpha's cooldown must not freeze the old anchor in place")
}

// #270 PR-A item 49: an identity-less cooldown row reads the same on the
// pick side and the commit side.
func TestVane270EmptyIdentityCooldownConsistent(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	now := clock.Now()

	group.mu.Lock()
	group.nodes["alpha"] = &vaneNodeState{name: "alpha", cooldown: now.Add(time.Minute)}
	commitSide := group.nodeCoolingForIdentityLocked("alpha", alpha.identity, now)
	pickSide := group.candidateCoolingLockedWithCleanup("alpha", alpha.identity, now, false)
	pickUntil := group.cooldownUntilLockedWithCleanup("example.com", 443, "alpha", alpha.identity, now, false)

	group.nodes["alpha"] = &vaneNodeState{name: "alpha", identity: "test:alpha-old", cooldown: now.Add(time.Minute)}
	reboundCommit := group.nodeCoolingForIdentityLocked("alpha", alpha.identity, now)
	reboundPick := group.candidateCoolingLockedWithCleanup("alpha", alpha.identity, now, false)
	group.mu.Unlock()

	require.True(t, commitSide, "identity-less rest cools by name on the commit side too")
	require.True(t, pickSide)
	require.Equal(t, now.Add(time.Minute), pickUntil)
	require.False(t, reboundCommit, "a different incarnation's rest still does not park the new one")
	require.False(t, reboundPick)
}

// #270 PR-A item 50: a read-only pick's switchAway tie-break sees
// learning-only nodes.
func TestVane270ReadOnlyPickSeesLearningOnlySwitchAway(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	metadata := &C.Metadata{Host: "example.com", DstPort: 443, NetWork: C.TCP}
	now := clock.Now()

	// Alpha's debt lives only in the learning store (restored, not yet
	// bound into a.nodes). Scores are equal, so the tie-break decides.
	group.learning.mu.Lock()
	group.learning.nodes[vaneLearningNodeKey("alpha", alpha.identity)] = &vaneNodeState{
		name: "alpha", identity: alpha.identity, switchAway: 5, lastObservedAt: now,
	}
	group.learning.mu.Unlock()

	require.Equal(t, "beta", group.pick(metadata, vaneTransportTCP, false, false).Name(),
		"the learning-only debt loses the read-only tie-break")
	group.mu.Lock()
	_, bound := group.nodes["alpha"]
	group.mu.Unlock()
	require.False(t, bound, "a read-only pick still must not bind learning state")
}
