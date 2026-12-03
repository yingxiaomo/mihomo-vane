package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// P10-SCORE-01: the passive 10th percentile floors the throughput dimension, so
// a node that spikes high but sustains low does not rank like a fast line.
func TestVaneThroughputP10Floor(t *testing.T) {
	spiky := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(90_000_000), confidence: 1, valid: true},
		p10BPS:     2_000_000,
		p10Samples: vaneProfileP10MinSamples,
	}
	withoutP10 := spiky
	withoutP10.p10BPS, withoutP10.p10Samples = 0, 0
	require.Less(t, scoreVaneMetricsFlat(spiky), scoreVaneMetricsFlat(withoutP10),
		"the sustained floor must cost the spiky node")

	sustained := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(90_000_000), confidence: 1, valid: true},
		p10BPS:     90_000_000,
		p10Samples: vaneProfileP10MinSamples,
	}
	require.Greater(t, scoreVaneMetricsFlat(sustained), scoreVaneMetricsFlat(spiky),
		"a node that sustains its peak keeps the high score")
}

// P10-SCORE-02: fewer than the sample floor is not evidence; the EMA stands alone.
func TestVaneThroughputP10IgnoresSparseSamples(t *testing.T) {
	sparse := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(90_000_000), confidence: 1, valid: true},
		p10BPS:     1_000_000,
		p10Samples: vaneProfileP10MinSamples - 1,
	}
	without := sparse
	without.p10BPS, without.p10Samples = 0, 0
	require.Equal(t, scoreVaneMetricsFlat(without), scoreVaneMetricsFlat(sparse))
}

// P10-SCORE-04: the floor scales in with sample count — a handful of passive
// reads must not pin the throughput dimension at the window minimum.
func TestVaneThroughputP10FloorBlendsWithSamples(t *testing.T) {
	spiky := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(90_000_000), confidence: 1, valid: true},
		p10BPS:     2_000_000,
	}
	minimal := spiky
	minimal.p10Samples = vaneProfileP10MinSamples
	full := spiky
	full.p10Samples = vaneProfileP10FullSamples
	withoutP10 := spiky
	withoutP10.p10BPS, withoutP10.p10Samples = 0, 0

	require.Less(t, scoreVaneMetricsFlat(minimal), scoreVaneMetricsFlat(withoutP10),
		"even a few samples must cost the spiky node something")
	require.Greater(t, scoreVaneMetricsFlat(minimal), scoreVaneMetricsFlat(full),
		"fewer samples must apply a weaker floor, not the full minimum")
}

// P10-SCORE-05: the floor weight ramps CONTINUOUSLY. The old gate switched the
// floor on in one step at the sample minimum (a single extra passive read
// moved the throughput cost by 0.8), so the ramp must be checked numerically.
func TestVaneP10FloorConfidenceRampsContinuously(t *testing.T) {
	require.Equal(t, 0.0, vaneP10FloorConfidence(vaneProfileP10MinSamples-1),
		"below the minimum the floor carries no weight")
	require.Equal(t, vaneProfileP10MinWeight, vaneP10FloorConfidence(vaneProfileP10MinSamples),
		"at the minimum the floor already bites")
	require.Equal(t, 1.0, vaneP10FloorConfidence(vaneProfileP10FullSamples),
		"at the full sample count the floor is applied at full weight")
	require.Equal(t, 1.0, vaneP10FloorConfidence(vaneProfileP10FullSamples+50),
		"beyond the full sample count the floor stays at full weight")
	mid := vaneP10FloorConfidence(vaneProfileP10MinSamples + 1)
	require.Greater(t, mid, vaneProfileP10MinWeight, "the ramp must start moving above the minimum")
	require.Less(t, mid, 1.0, "the ramp must not jump to full weight")
	// One sample must not be able to move the weight by a step.
	span := float64(vaneProfileP10FullSamples - vaneProfileP10MinSamples)
	expected := vaneProfileP10MinWeight + (1-vaneProfileP10MinWeight)/span
	require.InDelta(t, expected, mid, 1e-9,
		"the ramp is linear: one sample above the minimum adds one step of the remaining weight")
}

// P10-SCORE-06: the blended floor must not vanish when the learned estimate is
// already worse than the floor. The old multiplicative blend scaled the floor
// towards ZERO (i.e. towards "best"), so a slow node with a slow floor lost
// the penalty entirely.
func TestVaneP10FloorSurvivesASlowLearnedEstimate(t *testing.T) {
	// The learned estimate is already at the worst end of the curve while the
	// percentile says the node is even worse.
	slow := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(20_000_000), confidence: 1, valid: true},
		p10BPS:     1_000_000,
		p10Samples: vaneProfileP10FullSamples,
	}
	withoutP10 := slow
	withoutP10.p10BPS, withoutP10.p10Samples = 0, 0
	require.NotEqual(t, scoreVaneMetricsFlat(withoutP10), scoreVaneMetricsFlat(slow),
		"the floor must still change the dimension when the learned estimate is worse")
	// And the interpolation must never make the score BETTER than the
	// unfloored estimate: a floor can only cost points.
	require.Less(t, scoreVaneMetricsFlat(slow), scoreVaneMetricsFlat(withoutP10),
		"a floor may only lower the score")
}

// P10-SAMPLE-01: the percentile the scorer consumes must come from the real
// profile ring, not from a hand-written snapshot field. Feeding ten samples
// where one is a very small outlier must NOT produce the window minimum.
func TestVaneThroughputProfilePercentileInterpolates(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var p vaneThroughputProfile
	for i := 0; i < 9; i++ {
		p.observe(now.Add(time.Duration(i)*time.Second), 100_000_000)
	}
	p.observe(now.Add(9*time.Second), 2_000_000)

	value, samples, ok := p.percentile10Samples(now)
	require.True(t, ok)
	require.Equal(t, 10, samples)
	// Interpolated rank at n=10 is 0.1*(10-1) = 0.9: 9 samples sit at
	// 100Mbps and the outlier is the minimum, so the interpolated p10 is
	// just below the 100Mbps cluster, NOT the 2Mbps outlier.
	require.Greater(t, value, 90_000_000.0,
		"the interpolated p10 must not collapse to the single small outlier")
	require.Less(t, value, 100_000_000.0,
		"the interpolated p10 must stay below the sample cluster")
}

// P10-SCORE-03: a snapshot of a node whose profile has enough samples carries
// the percentile and its count, so the selector can floor on it.
func TestVaneNodeSnapshotCarriesP10(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	state := vaneNodeState{}
	for i := 0; i < vaneProfileP10MinSamples; i++ {
		state.tcp.profile.observe(now.Add(time.Duration(i)*time.Minute), 10_000_000)
	}
	snapshot := state.snapshot(vaneTransportTCP, now)
	require.Equal(t, vaneProfileP10MinSamples, snapshot.p10Samples)
	require.Equal(t, 10_000_000.0, snapshot.p10BPS)
}
