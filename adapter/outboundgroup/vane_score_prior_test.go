package outboundgroup

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestVaneUnmeasuredPriorIsConservative pins #253. An unmeasured node used to
// sit at ~4.74/10 because every dimension fell back to a mid-scale neutral, so a
// probe that showed a node to be merely ordinary could only lower its score.
// After trimming the throughput / maxRate priors, an unmeasured node must sit
// lower, and a node a probe measured at an ordinary ~20 Mbps must never rank
// below an unmeasured one -- exploring a node must not punish it.
func TestVaneUnmeasuredPriorIsConservative(t *testing.T) {
	scoring := vaneScoringFlat()

	unmeasured := float64(scoreVaneMetricsPartsWith(scoring, vaneMetricsSnapshot{}).total) / 1e6
	require.Lessf(t, unmeasured, 4.3,
		"unmeasured prior must be trimmed below the old ~4.74 neutral, got %.3f", unmeasured)

	measuredOrdinary := vaneMetricsSnapshot{
		throughput: vaneMetricEstimate{value: math.Log(20_000_000), confidence: 1, valid: true},
		maxRate:    vaneMetricEstimate{value: math.Log(20_000_000), confidence: 1, valid: true},
	}
	measured := float64(scoreVaneMetricsPartsWith(scoring, measuredOrdinary).total) / 1e6
	t.Logf("unmeasured=%.3f  measuredOrdinary@20Mbps=%.3f", unmeasured, measured)
	require.GreaterOrEqualf(t, measured, unmeasured,
		"a node measured at 20 Mbps (ordinary) must not rank below an unmeasured one (%.3f vs %.3f)",
		measured, unmeasured)
}
