package outboundgroup

// #299 follow-ups: the "never measured" rate priors must be a fixed
// equivalent RATE instead of a fixed COST on a moving anchor, and a cap-hit
// lower bound must only be written when it lowers the node's throughput cost.

import (
	"context"
	"math"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// TestVaneUnmeasuredPriorFixedRateAcrossAnchors: the two rate dimensions'
// missing priors price the SAME assumed equivalent rate at every low anchor
// (5M / 20M / 50M) instead of a fixed cost that drifts with the anchor.
// The fixed rates are the default 5M..100M priors inverted once (0.80 ->
// ~9.10 Mbps, 0.78 -> ~9.66 Mbps); once the anchor climbs past that rate the
// prior clamps to the anchor's own cost (1.0, zero throughput score), never
// becoming the cheaper ~27.6 Mbps prior the fixed-cost bug produced.
func TestVaneUnmeasuredPriorFixedRateAcrossAnchors(t *testing.T) {
	high := vaneScoringFlat().throughputHighBPS
	require.InDelta(t, 9_102_821.015130421, vaneUnmeasuredThroughputBPS, 1e-6)
	require.InDelta(t, 9_664_883.053779224, vaneUnmeasuredMaxRateBPS, 1e-6)

	cases := []struct {
		name           string
		low            float64
		wantThroughput float64
		wantMaxRate    float64
	}{
		{name: "low=5M", low: 5_000_000, wantThroughput: 0.80, wantMaxRate: 0.78},
		{name: "low=20M", low: 20_000_000, wantThroughput: 1, wantMaxRate: 1},
		{name: "low=50M", low: 50_000_000, wantThroughput: 1, wantMaxRate: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scoring := vaneScoringForLow(tc.low)
			require.InDelta(t, tc.wantThroughput, scoring.throughputMissingCost, 1e-12)
			require.InDelta(t, tc.wantMaxRate, scoring.maxRateMissingCost, 1e-12)

			// The same fixed equivalent rate is what this anchor prices.
			require.Equal(t, vaneUnmeasuredCost(vaneUnmeasuredThroughputBPS, tc.low, high), scoring.throughputMissingCost)
			require.Equal(t, vaneUnmeasuredCost(vaneUnmeasuredMaxRateBPS, tc.low, high), scoring.maxRateMissingCost)

			// Inverting the prior never yields a rate better than the fixed
			// constant: an unmeasured node is never assumed faster than
			// ~9.10 Mbps at any anchor. (A clamped cost 1.0 inverts to the
			// anchor itself, which is the worst score the curve can give.)
			implied := math.Exp(math.Log(high) - scoring.throughputMissingCost*math.Log(high/tc.low))
			require.LessOrEqual(t, implied, math.Max(vaneUnmeasuredThroughputBPS, tc.low)+1e-6)

			// A node with a proven 21 Mbps peak must not score worse than an
			// unmeasured node on the maxRate dimension.
			unmeasured := scoreVaneMetricsPartsWith(scoring, vaneMetricsSnapshot{})
			measured := scoreVaneMetricsPartsWith(scoring, vaneMetricsSnapshot{
				throughput: vaneMetricEstimate{value: math.Log(21_000_000), confidence: 1, valid: true},
				maxRate:    vaneMetricEstimate{value: math.Log(21_000_000), confidence: 1, valid: true},
			})
			require.GreaterOrEqual(t, measured.maxRate, unmeasured.maxRate,
				"a proven 21M peak must not lose to an unmeasured node on maxRate")
			require.GreaterOrEqual(t, measured.throughput, unmeasured.throughput,
				"a proven 21M throughput must not lose to an unmeasured node")
		})
	}
}

// TestVaneUnmeasuredPriorDefaultScoresUnchanged pins the totals captured from
// the pre-#299 code at the default low=5M anchor: re-deriving the priors from
// a fixed equivalent rate must leave every default score's TOTAL MICROS
// bit-for-bit equal. The per-dimension float costs are not bit-identical: the
// exp/log round trip moves the two rate priors by ~4e-15, which the total's
// rounding absorbs (explain's %.1f is unaffected; ranking only compares total).
func TestVaneUnmeasuredPriorDefaultScoresUnchanged(t *testing.T) {
	cases := []struct {
		name     string
		snapshot vaneMetricsSnapshot
		want     int64
	}{
		{"empty", vaneMetricsSnapshot{}, 3_860_000},
		{"tp1M", vaneThroughputSnapshot(1_000_000), 3_040_000},
		{"tp5M", vaneThroughputSnapshot(5_000_000), 3_040_000},
		{"tp8M", vaneThroughputSnapshot(8_000_000), 3_667_564},
		{"tp20M", vaneThroughputSnapshot(20_000_000), 4_891_026},
		{"tp100M", vaneThroughputSnapshot(100_000_000), 7_040_000},
	}
	scoring := vaneScoringForLow(float64(vaneDefaultLowThroughputBPS))
	for _, tc := range cases {
		require.Equal(t, tc.want, scoreVaneMetricsPartsWith(scoring, tc.snapshot).total, tc.name)
		require.Equal(t, scoreVaneMetricsFlat(tc.snapshot), scoreVaneMetricsPartsWith(scoring, tc.snapshot).total, tc.name)
	}
}

// TestVaneCapHitFloorDoesNotLowerScore: a cap-hit record is a LOWER BOUND
// (the line was at least bps). Writing it as a confidence-1 probe hint
// overwrites the learned estimate, so the pick must only write the hint when
// its throughput cost is below the learned cost — the floor may raise the
// score, never lower it. The 5M/6M/6.7M case is the discriminating one: the
// old guard wrote the hint (logBPS > learned value) even though hintCost
// (0.902) is above the blended learned cost (0.831), and the score dropped.
func TestVaneCapHitFloorDoesNotLowerScore(t *testing.T) {
	cases := []struct {
		name       string
		low        float64
		learnedBPS float64
		capBPS     float64
		wantRaised bool
	}{
		{"low=20M learned 10M capHit 12M keeps the baseline", 20_000_000, 10_000_000, 12_000_000, false},
		{"low=20M learned 10M capHit 60M raises the score", 20_000_000, 10_000_000, 60_000_000, true},
		{"low=5M learned 6M capHit 6.7M is above the learned cost", 5_000_000, 6_000_000, 6_700_000, false},
	}

	build := func(t *testing.T, low, learnedBPS float64) (*Vane, *vaneConnTestClock, *vaneTestProxy) {
		t.Helper()
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		alpha.delay = 20
		beta := newVaneTestProxy("beta", true, true)
		beta.delay = 50
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
		t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.flow.lowThroughputBPS = low

		// The first pick establishes alpha as the transport anchor.
		initial := group.pickDecision(context.Background(),
			&C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP}, vaneTransportTCP, false, true)
		require.Equal(t, "alpha", initial.proxy.Name())

		// A single observation is a low-confidence learned estimate
		// (1-exp(-1/4) ~ 0.22): the confidence-1 hint can out-vote it.
		group.observeThroughput("beta", vaneTransportTCP, clock.Now(), learnedBPS)
		for i := 0; i < 32; i++ {
			group.recordLatencyIdentity("beta", beta.identity, 0, 50*time.Millisecond)
		}
		return group, clock, beta
	}

	pickScore := func(t *testing.T, group *Vane, host string) int64 {
		t.Helper()
		var records []vaneDiagnosticRecord
		group.diagnostics.sink = func(record vaneDiagnosticRecord) { records = append(records, record) }
		decision := group.pickDecision(context.Background(),
			&C.Metadata{Host: host, DstPort: 443, NetWork: C.TCP}, vaneTransportTCP, false, true)
		require.Equal(t, "beta", decision.proxy.Name(), "the seeded node must win the fresh target")
		for i := range records {
			if records[i].kind == "pick-scored" && records[i].target == host {
				return records[i].scoreMicros
			}
		}
		t.Fatalf("no pick-scored record for %s", host)
		return 0
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseGroup, _, _ := build(t, tc.low, tc.learnedBPS)
			baseline := pickScore(t, baseGroup, "fresh-base.example.com")

			cappedGroup, clock, beta := build(t, tc.low, tc.learnedBPS)
			cappedGroup.mu.Lock()
			lease := cappedGroup.memberLeaseLocked(beta.Name(), beta.identity)
			cappedGroup.mu.Unlock()
			seedChain01Capability(t, cappedGroup, lease, tc.capBPS, clock.Now())
			got := pickScore(t, cappedGroup, "fresh-cap.example.com")

			if tc.wantRaised {
				require.Greater(t, got, baseline)
			} else {
				require.Equal(t, baseline, got, "a cap-hit floor must never lower the pick score")
			}
		})
	}
}
