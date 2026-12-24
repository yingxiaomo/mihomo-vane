package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func vaneThroughputProfileTime(hour int) time.Time {
	// Local wall clock so the hourly bucket lands deterministically.
	return time.Date(2026, 11, 18, hour, 0, 0, 0, time.Local)
}

// PROFILE-P10-001: the 32-sample ring feeds the 10th percentile over a 6h window;
// expired samples drop, illegal samples never enter, and reads stay pure.
func TestVaneThroughputProfilePercentile10(t *testing.T) {
	now := vaneThroughputProfileTime(10)
	var p vaneThroughputProfile
	_, ok := p.percentile10(now)
	require.False(t, ok, "an empty ring has no percentile")

	// 31 samples at 100..130 Mbps: interpolated rank 0.1*(31-1) = 3.0 →
	// exactly sample 3 → 103.
	for index := 0; index < 31; index++ {
		p.observe(now, float64(100+index)*1_000_000)
	}
	p10, ok := p.percentile10(now)
	require.True(t, ok)
	require.Equal(t, 103*1_000_000.0, p10)

	// The 32nd sample evicts the oldest (100); the interpolated rank moves to
	// 0.1*(32-1) = 3.1, i.e. one tenth of the way from 103 to 104.
	p.observe(now, 131*1_000_000)
	p10, _ = p.percentile10(now)
	require.InDelta(t, 103.1*1_000_000.0, p10, 1,
		"the interpolated percentile moves inside the rank, not by a step")

	// Reads are pure: a second read returns the same value.
	again, _ := p.percentile10(now)
	require.Equal(t, p10, again)

	// Expired samples (older than 6h) drop out of the read.
	stale := now.Add(-vaneThroughputProfileRingWindow - time.Minute)
	fresh := &vaneThroughputProfile{}
	fresh.observe(stale, 999*1_000_000)
	fresh.observe(now, 10*1_000_000)
	p10, _ = fresh.percentile10(now)
	require.Equal(t, 10*1_000_000.0, p10, "the stale sample must not participate")

	// Illegal samples are rejected before touching any statistic.
	guard := &vaneThroughputProfile{}
	guard.observe(now, 5*1_000_000)
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1} {
		guard.observe(now, bad)
	}
	require.Equal(t, 1, guard.ringLen, "NaN/Inf/<=0 never enter the ring")
	peak, ok := guard.peak(now)
	require.True(t, ok)
	require.Equal(t, 5*1_000_000.0, peak)
}

// PROFILE-PEAK-001: the peak tracks the maximum within 24h and expires afterwards.
func TestVaneThroughputProfilePeak(t *testing.T) {
	now := vaneThroughputProfileTime(10)
	var p vaneThroughputProfile
	p.observe(now, 10*1_000_000)
	peak, ok := p.peak(now)
	require.True(t, ok)
	require.Equal(t, 10*1_000_000.0, peak)

	p.observe(now.Add(time.Minute), 5*1_000_000)
	peak, _ = p.peak(now.Add(time.Minute))
	require.Equal(t, 10*1_000_000.0, peak, "a lower sample keeps the peak")

	p.observe(now.Add(2*time.Minute), 50*1_000_000)
	peak, _ = p.peak(now.Add(2 * time.Minute))
	require.Equal(t, 50*1_000_000.0, peak)

	// Beyond 24h the peak reads as nonexistent.
	_, ok = p.peak(now.Add(25 * time.Hour))
	require.False(t, ok)

	// The next sample after expiry becomes the new peak even though it is lower.
	p.observe(now.Add(25*time.Hour+time.Minute), 20*1_000_000)
	peak, ok = p.peak(now.Add(25 * time.Hour).Add(time.Minute))
	require.True(t, ok)
	require.Equal(t, 20*1_000_000.0, peak)
}

// PROFILE-HOURLY-001: each local hour keeps its own count-decaying EMA, first
// sample = estimate, same alpha shape as the loss EMA.
func TestVaneThroughputProfileHourlyProfile(t *testing.T) {
	now := vaneThroughputProfileTime(10)
	var p vaneThroughputProfile
	p.observe(now, 10*1_000_000)
	profile := p.hourProfile()
	require.Equal(t, 10*1_000_000.0, profile[10])
	require.Zero(t, profile[11], "untouched buckets stay zero")

	p.observe(now.Add(time.Minute), 20*1_000_000)
	profile = p.hourProfile()
	alpha := vaneThroughputProfileAlphaBase / (1 + vaneThroughputProfileAlphaDecay)
	require.InDelta(t, 10*1_000_000.0+alpha*(20*1_000_000.0-10*1_000_000.0), profile[10], 1e-6)

	// A different hour lands in its own bucket.
	p.observe(vaneThroughputProfileTime(11), 30*1_000_000)
	profile = p.hourProfile()
	require.Equal(t, 30*1_000_000.0, profile[11])
}

// PROFILE-DIAG-001: ThroughputProfiles only lists nodes with throughput samples and never
// mutates their state.
func TestVaneThroughputProfileDiagnostics(t *testing.T) {
	group, clock, alpha, _, _ := newVaneRacingEvidenceGroup(t)
	group.mu.Lock()
	group.ensureProxyNodeLocked(alpha, clock.Now())
	alphaState := group.nodes[alpha.Name()]
	group.mu.Unlock()
	require.NotNil(t, alphaState)

	// No throughput yet: the node must not appear.
	snapshot := group.VaneDiagnostics()
	require.Empty(t, snapshot.Runtime.ThroughputProfiles)

	// Feed raw samples through the observe path for TCP only. The observer
	// takes its own locks — call it bare.
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, alphaState.epoch, vaneTransportTCP, clock.Now(), 40*1_000_000)
	group.observeThroughputEpochIdentity(alpha.Name(), alpha.identity, alphaState.epoch, vaneTransportTCP, clock.Now().Add(time.Minute), 60*1_000_000)

	snapshot = group.VaneDiagnostics()
	node, ok := snapshot.Runtime.ThroughputProfiles[alpha.Name()]
	require.True(t, ok, "a node with throughput samples must appear")
	require.NotZero(t, node.TCP.P10BPS)
	require.Equal(t, 60*1_000_000.0, node.TCP.PeakBPS)
	require.Len(t, node.TCP.Hours, vaneThroughputProfileBucketCount)
	require.Zero(t, node.UDP.P10BPS, "udp transport without samples stays empty")
	require.Zero(t, node.UDP.PeakBPS)

	// The read must not change the ring: repeat and compare.
	again := group.VaneDiagnostics()
	require.Equal(t, node.TCP.P10BPS, again.Runtime.ThroughputProfiles[alpha.Name()].TCP.P10BPS)
}

// PROFILE-PERSIST-001: the profile survives a persist→restore round trip, expired
// samples drop, bucket counts halve once, old snapshots without the field
// restore empty, and the profile never decides node validity.
func TestVaneThroughputProfilePersistence(t *testing.T) {
	now := vaneThroughputProfileTime(10)

	t.Run("round trip keeps p10, peak and buckets", func(t *testing.T) {
		// Anchor 20 minutes past the hour so every sample sits in the past:
		// the restore must reject anything beyond now+skew by contract.
		now := vaneThroughputProfileTime(10).Add(20 * time.Minute)
		var source vaneThroughputProfile
		for index := 0; index < 20; index++ {
			source.observe(now.Add(-time.Duration(20-index)*time.Minute), float64(40+index)*1_000_000)
		}
		source.observe(now.Add(-time.Minute), 80*1_000_000) // peak

		restored := restoreVaneThroughputProfile(persistVaneThroughputProfile(&source, now), now)
		p10, ok := restored.percentile10(now)
		require.True(t, ok)
		expected, _ := source.percentile10(now)
		require.Equal(t, expected, p10)
		peak, ok := restored.peak(now)
		require.True(t, ok)
		require.Equal(t, 80*1_000_000.0, peak)
		require.Equal(t, source.hourProfile(), restored.hourProfile())
		// Bucket counts halve once: hour 10 held 21 samples.
		require.Equal(t, int64(10), restored.buckets[10].samples)
	})

	t.Run("expired samples drop at persist, future skew drops at restore", func(t *testing.T) {
		var source vaneThroughputProfile
		source.observe(now.Add(-vaneThroughputProfileRingWindow-time.Hour), 5*1_000_000)
		source.observe(now, 50*1_000_000)
		persisted := persistVaneThroughputProfile(&source, now)
		require.Len(t, persisted.Ring, 1, "the expired sample must not persist")

		restored := restoreVaneThroughputProfile(persisted, now)
		require.Equal(t, 1, restored.ringLen)
		p10, ok := restored.percentile10(now)
		require.True(t, ok)
		require.Equal(t, 50*1_000_000.0, p10)

		future := &vanePersistedProfile{Ring: []vanePersistedProfileRingSample{
			{BPS: 1, At: now.Add(2 * vaneFutureStampTolerance)},
			{BPS: 2, At: time.Time{}},
			{BPS: -3, At: now},
			{BPS: math.NaN(), At: now},
		}}
		empty := restoreVaneThroughputProfile(future, now)
		require.Zero(t, empty.ringLen, "future-skewed, zero-time and illegal samples all drop")
	})

	t.Run("bad buckets clear, sane buckets halve", func(t *testing.T) {
		persisted := &vanePersistedProfile{
			BucketEMA: [vaneThroughputProfileBucketCount]float64{10: 1_000_000, 20: -1, 21: math.NaN()},
			BucketN:   [vaneThroughputProfileBucketCount]int64{10: 64, 20: 5, 21: 5},
		}
		restored := restoreVaneThroughputProfile(persisted, now)
		require.Equal(t, 1_000_000.0, restored.buckets[10].ema)
		require.Equal(t, int64(32), restored.buckets[10].samples)
		require.Zero(t, restored.buckets[20].ema, "a negative estimate clears its bucket")
		require.Zero(t, restored.buckets[20].samples)
		require.Zero(t, restored.buckets[21].ema)
	})

	t.Run("old snapshots without a profile restore empty", func(t *testing.T) {
		legacy := vanePersistedMetrics{}
		metrics, _, _ := restoreVaneMetrics(legacy, now)
		require.False(t, metrics.profile.hasData())
		require.Zero(t, metrics.profile.peakBPS)
	})

	t.Run("the profile never decides node validity", func(t *testing.T) {
		node := vanePersistedNode{
			Name: "alpha", Identity: "test:alpha", LastSeen: now,
			TCP: vanePersistedMetrics{Profile: persistVaneThroughputProfile(&vaneThroughputProfile{ringLen: 1, peakBPS: 9, peakAt: now}, now)},
		}
		_, ok, invalid := restoreVaneNode(node, now)
		require.False(t, ok, "a node kept alive only by its profile must not resurrect")
		require.False(t, invalid)
	})
}
