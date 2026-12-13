package outboundgroup

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func vaneThroughputSnapshot(bps float64) vaneMetricsSnapshot {
	return vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(bps), confidence: 1, valid: true},
		maxRate:    vaneMetricEstimate{value: math.Log(bps), confidence: 1, valid: true},
	}
}

// TestVaneScoringForLowDefaultUnchanged pins the regression anchor for #270
// item 3: the default slow line (and the trigger-off 0) must score bit for
// bit as before the low anchor became configurable.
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
