package outboundgroup

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #14: each dual-EMA dimension must reject a hand-edited mean above the top of
// its live domain, and a forged weight must not survive restore.
func TestVaneRestoreRejectsForgedDimensionAverages(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name    string
		maximum float64
		build   func(vanePersistedDecayLayer) vanePersistedMetrics
		layer   func(vaneMetrics) vaneDualMetric
	}{
		{"failure", vaneLearningMaximumFailureAverage,
			func(l vanePersistedDecayLayer) vanePersistedMetrics {
				return vanePersistedMetrics{Failure: vanePersistedDualMetric{Fast: l}}
			}, func(m vaneMetrics) vaneDualMetric { return m.failure }},
		{"connect", vaneLearningMaximumConnectAverage,
			func(l vanePersistedDecayLayer) vanePersistedMetrics {
				return vanePersistedMetrics{Connect: vanePersistedDualMetric{Fast: l}}
			}, func(m vaneMetrics) vaneDualMetric { return m.connect }},
		{"response", vaneLearningMaximumResponseAverage,
			func(l vanePersistedDecayLayer) vanePersistedMetrics {
				return vanePersistedMetrics{Response: vanePersistedDualMetric{Fast: l}}
			}, func(m vaneMetrics) vaneDualMetric { return m.response }},
		{"throughput", vaneLearningMaximumThroughputAverage,
			func(l vanePersistedDecayLayer) vanePersistedMetrics {
				return vanePersistedMetrics{Throughput: vanePersistedDualMetric{Fast: l}}
			}, func(m vaneMetrics) vaneDualMetric { return m.throughput }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			legal := vanePersistedDecayLayer{Weight: 1, Sum: tc.maximum, UpdatedAt: now, Valid: true}
			metrics, valid, invalid := restoreVaneMetrics(tc.build(legal), now)
			require.True(t, valid, "a mean at the top of the domain is legitimate")
			require.False(t, invalid)
			require.True(t, tc.layer(metrics).fast.valid)

			forged := vanePersistedDecayLayer{Weight: 1, Sum: tc.maximum + 1e-6, UpdatedAt: now, Valid: true}
			metrics, valid, invalid = restoreVaneMetrics(tc.build(forged), now)
			require.True(t, invalid, "a mean above the domain top is corruption")
			require.False(t, valid)
			require.False(t, tc.layer(metrics).fast.valid, "a forged mean is dropped, not clamped to the ceiling")

			// The old 1e12 weight ceiling let one forged row hold the layer for
			// ~8.5 days at the 6h half-life; 1e12 must now be rejected outright.
			heavy := vanePersistedDecayLayer{Weight: 1e12, Sum: 1, UpdatedAt: now, Valid: true}
			_, _, invalid = restoreVaneMetrics(tc.build(heavy), now)
			require.True(t, invalid, "a weight above vaneLearningMaximumWeight is corruption")
		})
	}
}

// #14: counters are capped so a hand-edited row cannot freeze a ratio and the
// live path cannot wrap uint64.
func TestVaneRestoreCapsCounters(t *testing.T) {
	now := time.Now().UTC()

	var success vaneNodeState
	valid, invalid := restoreVaneProfile(&success, vanePersistedNode{
		SuccessCount: 1e18, CountersAt: now,
	}, now)
	require.True(t, invalid, "an absurd success count is corruption")
	require.False(t, valid)
	require.Zero(t, success.successCount, "the success ratio must not be frozen at 1 by a forged count")
	require.Zero(t, success.failureCount)

	var latency vaneNodeState
	_, invalidLatency := restoreVaneProfile(&latency, vanePersistedNode{
		LatencyMs: 120, LatencySamples: vaneLearningMaximumCounter + 1, LatencyAt: now,
	}, now)
	require.True(t, invalidLatency, "a latency sample count above the ceiling is corruption")
	require.Zero(t, latency.latencySamples)

	var durations vaneNodeState
	_, invalidDurations := restoreVaneProfile(&durations, vanePersistedNode{
		TotalDuration: 1000, DurationCount: vaneLearningMaximumCounter + 1, TotalsAt: now,
	}, now)
	require.True(t, invalidDurations, "a duration count above the ceiling is corruption")
	require.Zero(t, durations.durationCount)

	var switchAway vaneNodeState
	_, invalidSwitch := restoreVaneProfile(&switchAway, vanePersistedNode{
		SuccessCount: 1, CountersAt: now, SwitchAway: int(vaneLearningMaximumCounter) + 1,
	}, now)
	require.True(t, invalidSwitch, "a switch-away debt above the ceiling is corruption")
	require.Zero(t, switchAway.switchAway)

	_, ok, invalidCumul := restoreVaneNode(vanePersistedNode{
		Name: "alpha", Identity: "test:alpha", LastSeen: now,
		CumulSent: vaneLearningMaximumCounter + 1, CumulObservedAt: now,
	}, now)
	require.False(t, ok, "an absurd cumulative segment count leaves no usable reputation")
	require.True(t, invalidCumul)

	// A value at the ceiling is still adopted: the cap bounds, it does not ban.
	var atCap vaneNodeState
	valid, invalid = restoreVaneProfile(&atCap, vanePersistedNode{
		SuccessCount: vaneLearningMaximumCounter, CountersAt: now,
	}, now)
	require.True(t, valid)
	require.False(t, invalid)
	require.Equal(t, uint64(vaneLearningMaximumCounter), atCap.successCount)
}

// #15: a stamp up to vaneFutureStampTolerance ahead is skew, not corruption:
// restore keeps it with a zero elapsed interval instead of dropping the field
// and letting the next persist write zeros.
func TestVaneRestoreKeepsNearFutureProfileFields(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	future := now.Add(time.Second)
	snapshot := vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion,
		Group:         "vane-test",
		UpdatedAt:     now,
		Nodes: []vanePersistedNode{{
			Name:            "alpha",
			Identity:        "test:alpha",
			LastSeen:        now,
			SuccessCount:    7,
			FailureCount:    2,
			CountersAt:      future,
			MaxDownloadRate: 6_000_000,
			MaxRateAt:       future,
			LatencyMs:       120,
			LatencySamples:  5,
			LatencyAt:       future,
			TotalDuration:   5000,
			DurationCount:   3,
			DownloadTotal:   4096,
			TotalsAt:        future,
			CumulSent:       1000,
			CumulRetrans:    10,
			CumulObservedAt: future,
		}},
	}
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)

	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
	require.NoError(t, restored.restore(payload))
	state := restored.nodes[vaneLearningNodeKey("alpha", "test:alpha")]
	require.NotNil(t, state, "a one-second future stamp must not discard the whole node")
	require.Equal(t, uint64(7), state.successCount)
	require.Equal(t, uint64(2), state.failureCount)
	require.Equal(t, 6_000_000.0, state.maxDownloadRate)
	require.Equal(t, 120.0, state.latencyMs)
	require.Equal(t, uint64(5), state.latencySamples)
	require.Equal(t, uint64(3), state.durationCount)
	require.Equal(t, uint64(4096), state.downloadTotal)
	require.Equal(t, uint64(1000), state.cumulSent)
	require.Equal(t, uint64(10), state.cumulRetrans)
	require.True(t, state.cumulAt.Equal(now), "the cumulative pair is re-stamped to now with a zero interval")

	// Beyond the tolerance the stamp is still corruption: the fields stay dropped.
	require.False(t, vaneFreshness(now.Add(vaneFutureStampTolerance+time.Minute), now))
	late := now.Add(vaneFutureStampTolerance + time.Minute)
	lateSnapshot := snapshot
	lateSnapshot.Nodes = []vanePersistedNode{{
		Name: "beta", Identity: "test:beta", LastSeen: now,
		SuccessCount: 7, CountersAt: late,
		CumulSent: 1000, CumulObservedAt: late,
	}}
	latePayload, err := json.Marshal(lateSnapshot)
	require.NoError(t, err)
	lateRestored := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
	require.NoError(t, lateRestored.restore(latePayload))
	require.Empty(t, lateRestored.nodes, "a stamp past the tolerance leaves no usable evidence")
}

// #15: a live observe after a one-second rollback must not reset the counters.
func TestVaneObserveAfterClockRollbackKeepsCounters(t *testing.T) {
	clock := newVaneConnTestClock()
	state := &vaneNodeState{}
	state.recordSample(clock.Now(), true)
	state.recordSample(clock.Now(), true)
	require.Equal(t, uint64(2), state.successCount)

	clock.Advance(-time.Second)
	state.recordSample(clock.Now(), false)
	require.Equal(t, uint64(2), state.successCount, "a one-second rollback must not erase the counters")
	require.Equal(t, uint64(1), state.failureCount)

	require.True(t, vaneFreshness(clock.Now().Add(-time.Hour), clock.Now()))
	require.True(t, vaneFreshness(clock.Now().Add(vaneFutureStampTolerance), clock.Now()))
	require.False(t, vaneFreshness(clock.Now().Add(vaneFutureStampTolerance+time.Second), clock.Now()))
	require.False(t, vaneFreshness(clock.Now().Add(-(vaneProfileAgeReset+time.Hour)), clock.Now()))
}

// #16: restore must apply the snapshot caps, or a 2 MB row parks thousands of
// extra nodes/targets in memory.
func TestVaneRestoreTruncatesOversizedPayload(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	snapshot := vaneLearningSnapshot{SchemaVersion: VaneLearningSchemaVersion, Group: "vane-test", UpdatedAt: now}
	for index := 0; index < 5000; index++ {
		at := now.Add(-time.Duration(index) * time.Second)
		snapshot.Targets = append(snapshot.Targets, vanePersistedTarget{
			Transport:      "tcp",
			TargetScope:    fmt.Sprintf("target-%04d.example", index),
			Port:           443,
			Candidate:      "alpha",
			Identity:       "test:alpha",
			LossEMA:        0.01,
			LossSamples:    1,
			AttemptCount:   1,
			LastObservedAt: at,
		})
		snapshot.Nodes = append(snapshot.Nodes, vanePersistedNode{
			Name:     fmt.Sprintf("node-%04d", index),
			Identity: fmt.Sprintf("test:node-%04d", index),
			LastSeen: at,
			TCP: vanePersistedMetrics{Throughput: vanePersistedDualMetric{
				Fast: vanePersistedDecayLayer{Weight: 1, Sum: 10, UpdatedAt: at, Valid: true},
			}},
		})
	}
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)

	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
	require.NoError(t, restored.restore(payload))
	require.Len(t, restored.targets, vaneLearningTargetLimit)
	// Nodes keep the deferred deterministic bound (maxStates applies once
	// membership is known); restore only enforces its hard ceiling.
	require.Len(t, restored.nodes, vaneDefaultMaxStates)
	require.Equal(t, vaneDefaultMaxStates, restored.restoredNodes)
	_, newestNode := restored.nodes[vaneLearningNodeKey("node-0000", "test:node-0000")]
	require.True(t, newestNode, "truncation keeps the newest nodes")
	_, oldestNode := restored.nodes[vaneLearningNodeKey("node-4999", "test:node-4999")]
	require.False(t, oldestNode, "truncation drops the oldest nodes")
	require.Contains(t, restored.targets,
		vaneLearningTargetKey(vaneTransportTCP, "target-0000.example", 443, "alpha", "test:alpha"))
	require.NotContains(t, restored.targets,
		vaneLearningTargetKey(vaneTransportTCP, "target-4999.example", 443, "alpha", "test:alpha"))
}

// #16: an over-cap push trims to the limit, and the trim is a single sort, not
// the old O(n²) rescan (which returns zero comparisons here).
func TestVanePushTargetTrimStaysOnePass(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()

	t.Run("over-cap push keeps the limit", func(t *testing.T) {
		state := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
		state.mu.Lock()
		for index := 0; index < vaneLearningTargetLimit; index++ {
			state.targets[vaneLearningTargetKey(vaneTransportTCP, fmt.Sprintf("t-%05d", index), 443, "alpha", "test:alpha")] =
				vanePersistedTarget{
					Transport: "tcp", TargetScope: fmt.Sprintf("t-%05d", index), Port: 443,
					Candidate: "alpha", Identity: "test:alpha", AttemptCount: 1,
					LastObservedAt: now.Add(-time.Duration(index+1) * time.Second),
				}
		}
		state.mu.Unlock()
		state.pushTarget(vanePersistedTarget{
			Transport: "tcp", TargetScope: "newest", Port: 443, Candidate: "alpha", Identity: "test:alpha",
			AttemptCount: 1, LastObservedAt: now,
		}, now)
		require.Len(t, state.targets, vaneLearningTargetLimit)
		require.Contains(t, state.targets, vaneLearningTargetKey(vaneTransportTCP, "newest", 443, "alpha", "test:alpha"))
		require.NotContains(t, state.targets, vaneLearningTargetKey(vaneTransportTCP, fmt.Sprintf("t-%05d", vaneLearningTargetLimit-1), 443, "alpha", "test:alpha"),
			"the oldest entry is evicted first")
	})

	t.Run("trim sorts once instead of rescanning per eviction", func(t *testing.T) {
		state := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
		state.mu.Lock()
		for index := 0; index < 4000; index++ {
			state.targets[vaneLearningTargetKey(vaneTransportTCP, fmt.Sprintf("s-%05d", index), 443, "alpha", "test:alpha")] =
				vanePersistedTarget{
					Transport: "tcp", TargetScope: fmt.Sprintf("s-%05d", index), Port: 443,
					Candidate: "alpha", Identity: "test:alpha", AttemptCount: 1,
					LastObservedAt: now.Add(-time.Duration(index) * time.Second),
				}
		}
		comparisons := state.trimTargetsLocked(len(state.targets) - vaneLearningTargetLimit)
		state.mu.Unlock()
		require.Len(t, state.targets, vaneLearningTargetLimit)
		require.Positive(t, comparisons, "a sort-based trim compares; the old per-eviction rescan compared nothing")
		require.LessOrEqual(t, comparisons, 64*4000, "the trim must stay near n log n, not n²")
	})
}

// #14/#15 sanity: the average caps sit exactly where the live domains clamp.
func TestVaneDimensionAverageCapsMatchLiveDomains(t *testing.T) {
	require.InDelta(t, 1.0, vaneLearningMaximumFailureAverage, 1e-12)
	require.InDelta(t, math.Log(30000), vaneLearningMaximumConnectAverage, 1e-12)
	require.InDelta(t, math.Log(60000), vaneLearningMaximumResponseAverage, 1e-12)
	require.InDelta(t, math.Log(1e9), vaneLearningMaximumThroughputAverage, 1e-12)
	require.InDelta(t, 20.723265836946411, math.Log(1e9), 1e-9)
}
