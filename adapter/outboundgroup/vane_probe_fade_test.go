package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROBE-FADE-01: a fading probe must decay back to the LEARNED estimate, not
// to the neutral missing cost.
//
// The regression: the probe reading overwrote the learned throughput estimate
// and vaneMetricCost mixes a fading confidence towards the missing cost — for
// throughput that missing cost is 0.60, i.e. a middling 4.0/10. A slow probe
// that had aged past the fresh TTL therefore washed a proven-fast node's
// score down to the middle of the scale, and the margin comparison then
// re-ranked the node against cheap alternatives.
func TestVaneProbeFadeDecaysToTheLearnedEstimate(t *testing.T) {
	// The node learned 90Mbps; a probe later measured 1Mbps.
	learned := vaneMetricEstimate{value: math.Log(90_000_000), evidence: 1, confidence: 1, valid: true}
	probe := vaneMetricEstimate{value: math.Log(1_000_000), evidence: 1, confidence: 1, valid: true}

	withoutProbe := vaneMetricsSnapshot{throughput: learned}
	fresh := vaneMetricsSnapshot{throughput: learned, probeHint: probe}

	// A fresh slow probe must cost the node: it is the freshest measurement.
	require.Less(t, scoreVaneMetricsFlat(fresh), scoreVaneMetricsFlat(withoutProbe),
		"a fresh slow probe must lower the throughput score")

	// The same probe with NO evidential value must not touch the estimate at
	// all: the score must be identical to the estimate without a probe.
	spent := probe
	spent.confidence = 0
	faded := vaneMetricsSnapshot{throughput: learned, probeHint: spent}
	require.Equal(t, scoreVaneMetricsFlat(withoutProbe), scoreVaneMetricsFlat(faded),
		"a probe with zero confidence must not move the score at all")

	// And the decay must be monotone: less confidence means less penalty,
	// approaching the learned estimate from below.
	half := probe
	half.confidence = 0.5
	halfway := vaneMetricsSnapshot{throughput: learned, probeHint: half}
	require.Greater(t, scoreVaneMetricsFlat(halfway), scoreVaneMetricsFlat(fresh),
		"a half-faded probe must cost less than a fresh one")
	require.Less(t, scoreVaneMetricsFlat(halfway), scoreVaneMetricsFlat(withoutProbe),
		"a half-faded probe must still cost something")
}

// PROBE-FADE-02: the zero-confidence record must not reach the scorer at all.
// The scoring snapshot excluded records older than two TTLs with a strict
// comparison, so a record exactly at the boundary was still returned while
// its freshness had already decayed to zero — and the pick path applied it
// without a confidence gate.
func TestVaneProbeEvidenceFreshnessReachesZeroAtTheBoundary(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	exactly := now.Add(-2 * vaneRacingCapabilityTTL)
	require.Equal(t, 0.0, vaneProbeEvidenceFreshness(now, exactly),
		"the fade window ends exactly at two TTLs")
	past := now.Add(-2*vaneRacingCapabilityTTL - time.Millisecond)
	require.Equal(t, 0.0, vaneProbeEvidenceFreshness(now, past),
		"past the fade window the evidence is worthless")
	inside := now.Add(-vaneRacingCapabilityTTL)
	require.Equal(t, 1.0, vaneProbeEvidenceFreshness(now, inside),
		"inside the fresh window the evidence is full strength")
	mid := now.Add(-vaneRacingCapabilityTTL - vaneRacingCapabilityTTL/2)
	require.InDelta(t, 0.5, vaneProbeEvidenceFreshness(now, mid), 1e-9,
		"halfway through the fade window half the evidence is left")
}

// PROBE-FADE-03: the probe's penalty must track the probe reading itself,
// not the neutral missing cost. A 1Mbps probe IS evidence of a slow line, so
// it may legitimately score below a node that was never measured. What it
// must not do is score below the reading it actually measured.
func TestVaneProbeFadeFollowsTheProbeReading(t *testing.T) {
	learned := vaneMetricEstimate{value: math.Log(90_000_000), evidence: 1, confidence: 1, valid: true}
	probe := vaneMetricEstimate{value: math.Log(1_000_000), evidence: 1, confidence: 1, valid: true}

	withoutProbe := vaneMetricsSnapshot{throughput: learned}
	fresh := vaneMetricsSnapshot{throughput: learned, probeHint: probe}

	// The penalty is bounded by the probe reading: with the probe at full
	// strength the score equals the score of a node whose learned estimate
	// IS the probe reading.
	asEstimate := vaneMetricsSnapshot{throughput: probe}
	require.Equal(t, scoreVaneMetricsFlat(asEstimate), scoreVaneMetricsFlat(fresh),
		"a full-strength probe must score exactly like the same reading as an estimate")
	require.Less(t, scoreVaneMetricsFlat(fresh), scoreVaneMetricsFlat(withoutProbe),
		"the probe must still cost the node something")
}
