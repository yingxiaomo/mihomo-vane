package outboundgroup

import (
	"context"
	"math"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func vaneThroughputSnapshot(bps float64) vaneMetricsSnapshot {
	return vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(bps), confidence: 1, valid: true},
		maxRate:    vaneMetricEstimate{value: math.Log(bps), confidence: 1, valid: true},
	}
}

// TestVaneScoringForLowDefaultUnchanged pins the regression anchor for #270
// item 3: the default slow line (and the trigger-off 0) must score the same
// total micros as before the low anchor became configurable. Only the total
// is bit-equal: #299 derives the two rate priors through exp/log, so their
// float costs differ from the old 0.80/0.78 literals by ~4e-15.
func TestVaneScoringForLowDefaultUnchanged(t *testing.T) {
	flat := vaneScoringFlat()
	for _, low := range []float64{float64(vaneDefaultLowThroughputBPS), 0, -1, math.NaN()} {
		require.Equal(t, flat, vaneScoringForLow(low), "low=%v must return the flat config", low)
	}
	snapshots := []vaneMetricsSnapshot{
		{},
		vaneThroughputSnapshot(1_000_000),
		vaneThroughputSnapshot(5_000_000),
		vaneThroughputSnapshot(8_000_000),
		vaneThroughputSnapshot(20_000_000),
		vaneThroughputSnapshot(100_000_000),
		{
			throughput: vaneMetricEstimate{value: math.Log(8_000_000), confidence: 0.8, valid: true},
			latency:    vaneMetricEstimate{value: math.Log(120), confidence: 1, valid: true},
			loss:       vaneMetricEstimate{value: 0.02, confidence: 1, valid: true},
		},
	}
	scoring := vaneScoringForLow(float64(vaneDefaultLowThroughputBPS))
	for i, snapshot := range snapshots {
		require.Equal(t, scoreVaneMetricsFlat(snapshot),
			scoreVaneMetricsPartsWith(scoring, snapshot).total,
			"snapshot %d must score identically under the default low line", i)
	}
	// Anchor values on the default curve: 5M is the zero point, 100M full.
	require.InDelta(t, 0, scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(5_000_000)).throughput, 1e-9)
	require.InDelta(t, 10, scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(100_000_000)).throughput, 1e-9)
}

// TestVaneScoringForLowMovesAnchor: with low-throughput-bps: 20M the slow
// line becomes the curve's zero point, so a node the trigger calls slow no
// longer collects most of the throughput dimension.
func TestVaneScoringForLowMovesAnchor(t *testing.T) {
	scoring := vaneScoringForLow(20_000_000)
	require.Equal(t, 20_000_000.0, scoring.throughputLowBPS)
	require.Equal(t, vaneScoringFlat().throughputHighBPS, scoring.throughputHighBPS)

	atLine := scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(20_000_000))
	require.InDelta(t, 0, atLine.throughput, 1e-9, "node at the slow line scores 0 on throughput")
	// maxRate shares the anchors: a peak at the slow line is also 0.
	require.InDelta(t, 0, atLine.maxRate, 1e-9)
	require.InDelta(t, 10, scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(100_000_000)).throughput, 1e-9)

	// Ranking stays monotone in throughput across the moved curve.
	previous := int64(-1)
	for _, bps := range []float64{1_000_000, 8_000_000, 20_000_000, 45_000_000, 100_000_000, 200_000_000} {
		total := scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(bps)).total
		require.GreaterOrEqual(t, total, previous, "score must not decrease at %v bps", bps)
		previous = total
	}

	// An 8M node — slow under a 20M line — scores below its default-curve
	// score, the same direction the trigger judges it.
	slow := vaneThroughputSnapshot(8_000_000)
	require.Less(t,
		scoreVaneMetricsPartsWith(scoring, slow).total,
		scoreVaneMetricsFlat(slow))
}

// TestVaneScoringForLowClampsExtremes: config validation allows low up to
// 1G; the anchor must never reach the high anchor (division by zero /
// inverted curve) and tiny positive lines must stay finite.
func TestVaneScoringForLowClampsExtremes(t *testing.T) {
	high := vaneScoringFlat().throughputHighBPS
	for _, low := range []float64{high, 1_000_000_000, math.Inf(1)} {
		scoring := vaneScoringForLow(low)
		require.Equal(t, high/2, scoring.throughputLowBPS, "low=%v must clamp to half the high anchor", low)
		require.InDelta(t, 0, scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(high/2)).throughput, 1e-9)
		require.InDelta(t, 10, scoreVaneMetricsPartsWith(scoring, vaneThroughputSnapshot(high)).throughput, 1e-9)
	}
	tiny := vaneScoringForLow(1)
	require.Equal(t, 1.0, tiny.throughputLowBPS)
	total := scoreVaneMetricsPartsWith(tiny, vaneThroughputSnapshot(5_000_000)).total
	require.Greater(t, total, scoreVaneMetricsFlat(vaneThroughputSnapshot(5_000_000)),
		"a near-zero slow line rates an ordinary node above the default curve")
}

// TestVaneScoringForLowProductionWiring pins the four production scoring
// entrances to the configured low line. Beta is the low-latency 21 Mbps node
// and gamma the higher-latency 40 Mbps node: beta wins on the default 5M
// curve, while moving the anchor to the configured 20M slow line makes
// gamma win. Reverting any one entrance to vaneScoringFlat therefore flips
// only that entrance's low=20M subtest back to beta (or, for diagnostics,
// back to the flat score).
func TestVaneScoringForLowProductionWiring(t *testing.T) {
	type wiringCase struct {
		name       string
		low        float64
		wantWinner string
		betaScore  float64
		gammaScore float64
	}
	cases := []wiringCase{
		// low=20M scores were re-pinned after #299: the missing priors are now
		// derived from a fixed equivalent rate (previously 4.011431 / 4.454364).
		{name: "low=5M", low: 5_000_000, wantWinner: "beta", betaScore: 5.805891, gammaScore: 5.507931},
		{name: "low=20M", low: 20_000_000, wantWinner: "gamma", betaScore: 4.011230, gammaScore: 4.454163},
	}

	type wiringGroup struct {
		group    *Vane
		clock    *vaneConnTestClock
		decision vanePickDecision
		metadata *C.Metadata
		beta     vaneMetricsSnapshot
		gamma    vaneMetricsSnapshot
	}
	newWiringGroup := func(t *testing.T, low float64) wiringGroup {
		t.Helper()
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		alpha.delay = 20
		beta := newVaneTestProxy("beta", true, true)
		beta.delay = 50
		gamma := newVaneTestProxy("gamma", true, true)
		gamma.delay = 240
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
		t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.flow.lowThroughputBPS = low

		metadata := &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP}
		decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
		require.Equal(t, "alpha", decision.proxy.Name(), "the initial connection must land on alpha")

		for i := 0; i < 32; i++ {
			group.observeThroughput("beta", vaneTransportTCP, clock.Now(), 21_000_000)
			group.recordLatencyIdentity("beta", beta.identity, 0, 50*time.Millisecond)
			group.observeThroughput("gamma", vaneTransportTCP, clock.Now(), 40_000_000)
			group.recordLatencyIdentity("gamma", gamma.identity, 0, 240*time.Millisecond)
		}

		group.mu.Lock()
		betaSnapshot := group.nodes["beta"].snapshot(vaneTransportTCP, clock.Now())
		gammaSnapshot := group.nodes["gamma"].snapshot(vaneTransportTCP, clock.Now())
		group.mu.Unlock()
		return wiringGroup{
			group: group, clock: clock, decision: decision, metadata: metadata,
			beta: betaSnapshot, gamma: gammaSnapshot,
		}
	}
	expectedParts := func(tc wiringCase, snapshot vaneMetricsSnapshot) vaneScoreParts {
		return scoreVaneMetricsPartsWith(vaneScoringForLow(tc.low), snapshot)
	}
	requireSeedScores := func(t *testing.T, tc wiringCase, seeded wiringGroup) {
		t.Helper()
		require.InDelta(t, tc.betaScore, float64(expectedParts(tc, seeded.beta).total)/1_000_000, 0.00001,
			"beta seed must reproduce the reviewed score")
		require.InDelta(t, tc.gammaScore, float64(expectedParts(tc, seeded.gamma).total)/1_000_000, 0.00001,
			"gamma seed must reproduce the reviewed score")
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("pick", func(t *testing.T) {
				seeded := newWiringGroup(t, tc.low)
				requireSeedScores(t, tc, seeded)
				var records []vaneDiagnosticRecord
				seeded.group.diagnostics.sink = func(record vaneDiagnosticRecord) {
					records = append(records, record)
				}

				// A new target has no sticky slot from the initial alpha pick.
				metadata := &C.Metadata{Host: "fresh.example.com", DstPort: 443, NetWork: C.TCP}
				decision := seeded.group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
				require.Equal(t, tc.wantWinner, decision.proxy.Name())

				var scored *vaneDiagnosticRecord
				for i := range records {
					if records[i].kind == "pick-scored" && records[i].target == metadata.Host {
						scored = &records[i]
					}
				}
				require.NotNil(t, scored, "the winning pick must explain its score")
				winnerSnapshot := seeded.beta
				if tc.wantWinner == "gamma" {
					winnerSnapshot = seeded.gamma
				}
				require.Equal(t, expectedParts(tc, winnerSnapshot).total, scored.scoreMicros)
				require.Equal(t, expectedParts(tc, winnerSnapshot).explain(), scored.scoreParts)
			})

			t.Run("diagnostic snapshot", func(t *testing.T) {
				seeded := newWiringGroup(t, tc.low)
				requireSeedScores(t, tc, seeded)
				var records []vaneDiagnosticRecord
				seeded.group.diagnostics.sink = func(record vaneDiagnosticRecord) {
					records = append(records, record)
				}

				for _, candidate := range []struct {
					name     string
					snapshot vaneMetricsSnapshot
				}{{"beta", seeded.beta}, {"gamma", seeded.gamma}} {
					records = records[:0]
					// The early-return diagnostic reports the ranking parts
					// (#270 item 9), which pick scored on the configured low
					// curve; build the candidate the way ranking would.
					proxy := newVaneTestProxy(candidate.name, true, true)
					parts := expectedParts(tc, candidate.snapshot)
					seeded.group.recordPickScoredCandidate(
						"wiring", vaneTransportTCP, seeded.metadata.Host, seeded.metadata.DstPort,
						[]vaneRankedProxy{{
							proxy:              proxy,
							vaneCandidateScore: vaneCandidateScore{name: candidate.name, scoreMicros: parts.total},
							identity:           proxy.identity,
							parts:              parts,
						}}, proxy,
					)
					require.Len(t, records, 1)
					record := records[0]
					require.Equal(t, "pick-scored", record.kind)
					require.Equal(t, candidate.name, record.to)
					want := expectedParts(tc, candidate.snapshot)
					require.Equal(t, want.total, record.scoreMicros)
					require.Equal(t, want.explain(), record.scoreParts)
					if tc.low == 20_000_000 {
						require.NotEqual(t, scoreVaneMetricsFlat(candidate.snapshot), record.scoreMicros,
							"the diagnostic score must not use the flat curve under a 20M slow line")
					}
				}
			})

			t.Run("challenger", func(t *testing.T) {
				seeded := newWiringGroup(t, tc.low)
				requireSeedScores(t, tc, seeded)
				key := seeded.group.targetScopeKey(seeded.metadata.Host, seeded.metadata.DstPort)
				plan, reason := seeded.group.prepareReconnectForNodeDetailed(
					key, seeded.metadata.Host, seeded.metadata.DstPort, "alpha",
					seeded.decision.identity, seeded.decision.nodeEpoch, 1_000_000,
				)
				require.Empty(t, reason)
				require.True(t, plan.knownGood, "both seeded challengers clear the 20M known-good bar")
				require.Equal(t, tc.wantWinner, plan.challenger)
			})

			t.Run("race candidate", func(t *testing.T) {
				seeded := newWiringGroup(t, tc.low)
				requireSeedScores(t, tc, seeded)
				targetKey, ok := seeded.group.targetScopeForKey(seeded.metadata.Host, seeded.metadata.DstPort)
				require.True(t, ok)
				request := vaneRaceRequest{
					targetKey: targetKey,
					target:    seeded.metadata.Host,
					port:      seeded.metadata.DstPort,
					current: vaneMemberLease{
						name:     seeded.decision.proxy.Name(),
						identity: seeded.decision.identity,
						epoch:    seeded.decision.nodeEpoch,
					},
					currentBPS:  1_000_000,
					requiredBPS: 2_000_000,
					totalBytes:  4 * 1024 * 1024,
					age:         20 * time.Second,
					lowWindows:  3,
					generation:  seeded.group.learningGeneration,
					requestedAt: seeded.clock.Now(),
				}
				candidates, reason := seeded.group.snapshotRaceCandidates(request)
				require.Empty(t, reason)
				require.Len(t, candidates, 2)
				require.Equal(t, tc.wantWinner, candidates[0].member.name)
				winnerSnapshot := seeded.beta
				if tc.wantWinner == "gamma" {
					winnerSnapshot = seeded.gamma
				}
				require.Equal(t, expectedParts(tc, winnerSnapshot).total, candidates[0].scoreMicros)
				loserSnapshot := seeded.gamma
				if tc.wantWinner == "gamma" {
					loserSnapshot = seeded.beta
				}
				require.Equal(t, expectedParts(tc, loserSnapshot).total, candidates[1].scoreMicros)
			})
		})
	}
}
