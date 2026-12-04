package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// P10-SAMPLE-01: the percentile the diagnostics report must come from the real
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

// CAPACITY-FROM-PROBES-01: quiet passive windows used to floor the throughput
// dimension. A window measures what the client asked for, not what the node can
// deliver, so the profile must stay a diagnostic and cost the node nothing.
func TestVanePassivePercentileDoesNotFloorScore(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var state vaneNodeState
	state.tcp.observeThroughput(now, 40_000_000)
	before := scoreVaneMetricsFlat(state.snapshot(vaneTransportTCP, now))

	for i := 0; i < vaneThroughputProfileRingSize; i++ {
		state.tcp.profile.observe(now.Add(-time.Duration(i+1)*time.Second), 1_000_000)
	}
	p10, ok := state.tcp.profile.percentile10(now)
	require.True(t, ok)
	require.Less(t, p10, 2_000_000.0, "the profile still reports the quiet percentile")
	require.Equal(t, before, scoreVaneMetricsFlat(state.snapshot(vaneTransportTCP, now)),
		"selection must not read the passive percentile")
}
