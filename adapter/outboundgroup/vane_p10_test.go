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
