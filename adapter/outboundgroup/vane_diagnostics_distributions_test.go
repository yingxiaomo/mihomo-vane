package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// DISTRIBUTIONS-001: p10/p50/p90 by linear interpolation (type-7 quantiles).
func TestVaneDistributionQuantiles(t *testing.T) {
	cases := []struct {
		name          string
		values        []float64
		p10, p50, p90 float64
	}{
		{"empty", nil, 0, 0, 0},
		{"single", []float64{42}, 42, 42, 42},
		{"two", []float64{3, 7}, 3.4, 5, 6.6},
		{"ten evenly spaced", []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}, 19, 55, 91},
		// Unsorted input must not matter: sorted [10, 50, 100] gives
		// p10 = 10*0.8+50*0.2 = 18, p50 = 50, p90 = 50*0.2+100*0.8 = 90.
		{"unsorted input", []float64{100, 10, 50}, 18, 50, 90},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p10, p50, p90 := vaneDistributionQuantiles(tc.values)
			require.InDelta(t, tc.p10, p10, 1e-9)
			require.InDelta(t, tc.p50, p50, 1e-9)
			require.InDelta(t, tc.p90, p90, 1e-9)
		})
	}
}

// DISTRIBUTIONS-002: distributions from snapshots — known values produce
// correct p10/p50/p90 in human units, unmeasured nodes are excluded, a
// dimension with no measured node is absent, NaN/Inf never fabricates a
// sample, and a single node returns its value for all three percentiles.
func TestVaneDistributionsFromSnapshots(t *testing.T) {
	estimate := func(value float64) vaneMetricEstimate {
		return vaneMetricEstimate{value: value, evidence: 1, confidence: 1, valid: true}
	}
	invalid := vaneMetricEstimate{}

	t.Run("known values across dimensions", func(t *testing.T) {
		snapshots := []vaneMetricsSnapshot{
			{failure: estimate(0), throughput: estimate(math.Log(10e6)), downloadTotal: estimate(6)},
			{failure: estimate(0.1), throughput: estimate(math.Log(20e6)), downloadTotal: estimate(7)},
			{failure: estimate(0.2), throughput: estimate(math.Log(30e6)), downloadTotal: estimate(8)},
			{failure: estimate(0.3), throughput: estimate(math.Log(40e6)), downloadTotal: estimate(9)},
			{failure: estimate(0.4), throughput: estimate(math.Log(50e6)), downloadTotal: estimate(10)},
		}
		distributions := vaneDistributionsFromSnapshots(snapshots)

		failure := distributions["failure"]
		require.Equal(t, 5, failure.Nodes)
		require.InDelta(t, 0.04, failure.P10, 1e-9)
		require.InDelta(t, 0.2, failure.P50, 1e-9)
		require.InDelta(t, 0.36, failure.P90, 1e-9)

		throughput := distributions["throughput"]
		require.Equal(t, 5, throughput.Nodes)
		require.InDelta(t, 30e6, throughput.P50, 1)
		// p10/p90 are geometric interpolations in log space: exp of the
		// interpolated log, so they sit between the neighboring raw values.
		require.Greater(t, throughput.P10, 10e6)
		require.Less(t, throughput.P10, 20e6)
		require.Greater(t, throughput.P90, 40e6)
		require.Less(t, throughput.P90, 50e6)

		// downloadTotal is log10 in the estimate, bytes in the distribution.
		// Values are 1e6..1e10 bytes; linear interpolation on bytes gives
		// p10 = 1e6*0.6+1e7*0.4 = 4.6e6, p50 = 1e8,
		// p90 = 1e9*0.4+1e10*0.6 = 6.4e9.
		volume := distributions["downloadTotal"]
		require.Equal(t, 5, volume.Nodes)
		require.InDelta(t, 4.6e6, volume.P10, 1)
		require.InDelta(t, 1e8, volume.P50, 1)
		require.InDelta(t, 6.4e9, volume.P90, 1)

		// Dimensions nobody measured stay absent, never zero-filled.
		require.NotContains(t, distributions, "connect")
		require.NotContains(t, distributions, "latency")
	})

	t.Run("unmeasured nodes excluded per dimension", func(t *testing.T) {
		snapshots := []vaneMetricsSnapshot{
			{failure: estimate(0.2), connect: estimate(math.Log(100))},
			{failure: invalid, connect: estimate(math.Log(200))},
			{failure: estimate(0.4), connect: invalid},
		}
		distributions := vaneDistributionsFromSnapshots(snapshots)
		require.Equal(t, 2, distributions["failure"].Nodes)
		require.InDelta(t, 0.3, distributions["failure"].P50, 1e-9)
		require.Equal(t, 2, distributions["connect"].Nodes)
		require.InDelta(t, 150, distributions["connect"].P50, 1e-9)
	})

	t.Run("all unmeasured is an empty map", func(t *testing.T) {
		snapshots := []vaneMetricsSnapshot{{}, {}}
		require.Empty(t, vaneDistributionsFromSnapshots(snapshots))
		require.Empty(t, vaneDistributionsFromSnapshots(nil))
	})

	t.Run("non-finite values never fabricate a sample", func(t *testing.T) {
		snapshots := []vaneMetricsSnapshot{
			{throughput: estimate(math.NaN())},
			{throughput: estimate(math.Inf(1))},
			{throughput: estimate(math.Log(25e6))},
		}
		distributions := vaneDistributionsFromSnapshots(snapshots)
		require.Equal(t, 1, distributions["throughput"].Nodes)
		require.InDelta(t, 25e6, distributions["throughput"].P50, 1)
	})

	t.Run("single node returns its value for all three", func(t *testing.T) {
		snapshots := []vaneMetricsSnapshot{
			{latency: estimate(math.Log(123)), success: estimate(0.75)},
		}
		distributions := vaneDistributionsFromSnapshots(snapshots)
		require.Equal(t, 1, distributions["latency"].Nodes)
		require.InDelta(t, 123, distributions["latency"].P10, 1e-9)
		require.InDelta(t, 123, distributions["latency"].P50, 1e-9)
		require.InDelta(t, 123, distributions["latency"].P90, 1e-9)
		require.InDelta(t, 0.75, distributions["success"].P50, 1e-9)
	})
}

// DISTRIBUTIONS-003: the merged snapshot takes TCP first and fills
// failure/connect/jitter from UDP only when TCP has none; response and
// throughput stay TCP-only because UDP never observes them.
func TestVaneMergedNodeSnapshotUDPFallback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	t.Run("udp only node contributes its three dimensions", func(t *testing.T) {
		var state vaneNodeState
		state.udp.observeFailure(now, false)
		state.udp.observeConnect(now, 80*time.Millisecond)
		state.udp.jitter.observeLatency(now, 100)
		state.udp.jitter.observeLatency(now, 120)

		snapshot := vaneMergedNodeSnapshot(&state, now)
		require.True(t, snapshot.failure.valid)
		require.True(t, snapshot.connect.valid)
		require.True(t, snapshot.jitter.valid)
		require.False(t, snapshot.response.valid, "udp never observes response")
		require.False(t, snapshot.throughput.valid, "udp never observes throughput")
		require.InDelta(t, 80, math.Exp(snapshot.connect.value), 1e-9)
	})

	t.Run("tcp wins when both transports measured", func(t *testing.T) {
		var state vaneNodeState
		state.tcp.observeConnect(now, 100*time.Millisecond)
		state.udp.observeConnect(now, 80*time.Millisecond)

		snapshot := vaneMergedNodeSnapshot(&state, now)
		require.True(t, snapshot.connect.valid)
		require.InDelta(t, 100, math.Exp(snapshot.connect.value), 1e-9)
	})
}

// DISTRIBUTIONS-004: end to end through VaneDiagnostics — the distributions
// appear on the API payload with the right counts and human-unit values,
// and a group with no measurements reports no distributions at all.
func TestVaneDiagnosticsDistributionsEndToEnd(t *testing.T) {
	group, clock, alpha, beta, gamma := newVaneRacingEvidenceGroup(t)
	now := clock.Now()

	// No measurements yet: no distributions, and the field stays absent.
	require.Empty(t, group.VaneDiagnostics().Distributions)
	// The published snapshot schema stays at version 3 (additive fields only).
	require.Equal(t, 3, group.VaneDiagnostics().SchemaVersion)

	group.mu.Lock()
	alphaState := group.ensureProxyNodeLocked(alpha, now)
	betaState := group.ensureProxyNodeLocked(beta, now)
	gammaState := group.ensureProxyNodeLocked(gamma, now)
	group.mu.Unlock()
	require.NotNil(t, alphaState)
	require.NotNil(t, betaState)
	require.NotNil(t, gammaState)

	// Dual-metric dimensions through the observe path (bare: the observers
	// take their own locks). Connect is fed twice with the same value so
	// the estimate stays exact and jitter gets its two samples.
	for _, feed := range []struct {
		name       string
		connect    time.Duration
		response   time.Duration
		throughput float64
	}{
		{alpha.Name(), 50 * time.Millisecond, 200 * time.Millisecond, 10e6},
		{beta.Name(), 100 * time.Millisecond, 400 * time.Millisecond, 50e6},
		{gamma.Name(), 200 * time.Millisecond, 800 * time.Millisecond, 100e6},
	} {
		group.observeConnect(feed.name, vaneTransportTCP, now, feed.connect)
		group.observeConnect(feed.name, vaneTransportTCP, now, feed.connect)
		group.observeResponse(feed.name, vaneTransportTCP, now, feed.response)
		group.observeThroughput(feed.name, vaneTransportTCP, now, feed.throughput)
	}

	// Profile dimensions by direct field write under group.mu.
	group.mu.Lock()
	seedDistributionProfile(t, alphaState, now, 0, 50, 9, 1, 20e6, 100*time.Second, 10, 1e6)
	seedDistributionProfile(t, betaState, now, 10, 100, 8, 2, 60e6, 200*time.Second, 10, 10e6)
	seedDistributionProfile(t, gammaState, now, 50, 200, 5, 5, 120e6, 300*time.Second, 10, 100e6)
	// Failure is a dual metric with no test-level observe helper: one
	// sample per node straight into the TCP layer.
	alphaState.tcp.failure.observe(vaneMetricFailure, now, 0, 1)
	betaState.tcp.failure.observe(vaneMetricFailure, now, 0, 1)
	gammaState.tcp.failure.observe(vaneMetricFailure, now, 1, 1)
	group.mu.Unlock()

	distributions := group.VaneDiagnostics().Distributions
	require.Len(t, distributions, 11, "all eleven scoring dimensions measured")

	check := func(name string, nodes int, delta, p10, p50, p90 float64) {
		t.Helper()
		d, ok := distributions[name]
		require.True(t, ok, "dimension %s must be present", name)
		require.Equal(t, nodes, d.Nodes, "dimension %s node count", name)
		require.InDelta(t, p10, d.P10, delta, "dimension %s p10", name)
		require.InDelta(t, p50, d.P50, delta, "dimension %s p50", name)
		require.InDelta(t, p90, d.P90, delta, "dimension %s p90", name)
	}
	// Three values sort the same way in every dimension: [low, mid, high]
	// gives p10 = low*0.8+mid*0.2, p50 = mid, p90 = mid*0.2+high*0.8.
	check("throughput", 3, 1, 18e6, 50e6, 90e6)
	check("connect", 3, 1e-6, 60, 100, 180)
	check("response", 3, 1e-6, 240, 400, 720)
	check("loss", 3, 1e-9, 0.002, 0.01, 0.042)
	check("latency", 3, 1e-6, 60, 100, 180)
	check("success", 3, 1e-9, 0.56, 0.8, 0.88)
	check("maxRate", 3, 1, 28e6, 60e6, 108e6)
	check("duration", 3, 1e-6, 12, 20, 28)
	check("downloadTotal", 3, 1, 2.8e6, 10e6, 82e6)
	check("failure", 3, 1e-9, 0, 0, 0.8)
	// Jitter got two identical connect latencies per node, so every node
	// reads exactly zero — present with all three percentiles zero.
	check("jitter", 3, 1e-9, 0, 0, 0)
}

// seedDistributionProfile fills the node-profile dimensions of one state:
// loss from cumulative retransmissions, latency from the RTT EMA, success
// from the win/loss counters, maxRate from the lifetime peak, duration and
// downloadTotal from the totals.
func seedDistributionProfile(t *testing.T, state *vaneNodeState, now time.Time, retrans uint64, latencyMs float64, success, failure uint64, maxRate float64, totalDuration time.Duration, durationCount uint64, downloadTotal uint64) {
	t.Helper()
	state.cumulSent = 1000
	state.cumulRetrans = retrans
	state.cumulAt = now
	state.latencyMs = latencyMs
	state.latencySamples = 5
	state.latencyAt = now
	state.successCount = success
	state.failureCount = failure
	state.countersAt = now
	state.maxDownloadRate = maxRate
	state.maxRateAt = now
	state.totalDuration = totalDuration
	state.durationCount = durationCount
	state.downloadTotal = downloadTotal
	state.totalsAt = now
}
