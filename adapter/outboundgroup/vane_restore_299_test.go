package outboundgroup

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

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

	// The debt restores on its own stamp in restoreVaneNode (#313 PR-E
	// 28/85), no longer inside the counters group.
	switchAway, _, invalidSwitch := restoreVaneNode(vanePersistedNode{
		Name: "alpha", Identity: "test:alpha", LastSeen: now,
		SuccessCount: 1, CountersAt: now, SwitchAway: int64(vaneLearningMaximumCounterInt()) + 1,
		SwitchAwayAt: now,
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

// #14 (review 304): the target table's three counters share the durable-counter
// ceiling. A MaxInt64 row must be counted invalid and never seeded into live
// state — there the next increment would wrap negative and distort stallRate.
func TestVaneRestoreRejectsTargetCountersAboveCeiling(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	target := func(scope string) vanePersistedTarget {
		return vanePersistedTarget{
			Transport: "tcp", TargetScope: scope, Port: 443,
			Candidate: "alpha", Identity: "test:alpha",
			LossEMA: 0.01, LossSamples: 1, AttemptCount: 1, LastObservedAt: now,
		}
	}
	keyOf := func(scope string) string {
		return vaneLearningTargetKey(vaneTransportTCP, scope, 443, "alpha", "test:alpha")
	}

	cases := []struct {
		name   string
		mutate func(*vanePersistedTarget)
	}{
		{"lossSamples", func(target *vanePersistedTarget) { target.LossSamples = math.MaxInt64 }},
		{"attemptCount", func(target *vanePersistedTarget) { target.AttemptCount = math.MaxInt64 }},
		{"suspectedStallCount", func(target *vanePersistedTarget) { target.SuspectedStallCount = math.MaxInt64 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad, good := target("bad.example"), target("good.example")
			tc.mutate(&bad)
			payload, err := json.Marshal(vaneLearningSnapshot{
				SchemaVersion: VaneLearningSchemaVersion, Group: "vane-test", UpdatedAt: now,
				Targets: []vanePersistedTarget{bad, good},
			})
			require.NoError(t, err)

			restored := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
			require.Error(t, restored.restore(payload), "a MaxInt64 target counter is corruption")
			require.NotContains(t, restored.targets, keyOf("bad.example"),
				"an out-of-domain counter drops the whole target row")
			_, seeded := restored.seedTarget(vaneTransportTCP, "bad.example", 443, "alpha", "test:alpha")
			require.False(t, seeded, "a MaxInt64 row must never seed live target state")
			seed, seeded := restored.seedTarget(vaneTransportTCP, "good.example", 443, "alpha", "test:alpha")
			require.True(t, seeded, "one corrupt row must not drop its neighbours")
			require.Equal(t, int64(1), seed.AttemptCount)
		})
	}

	// The cap bounds, it does not ban: a counter exactly at the ceiling is
	// legitimate and still seeds.
	atCap := target("cap.example")
	atCap.LossSamples, atCap.AttemptCount, atCap.SuspectedStallCount = vaneLearningMaximumCounter, vaneLearningMaximumCounter, vaneLearningMaximumCounter
	payload, err := json.Marshal(vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion, Group: "vane-test", UpdatedAt: now,
		Targets: []vanePersistedTarget{atCap},
	})
	require.NoError(t, err)
	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, 64)
	require.NoError(t, restored.restore(payload))
	seed, seeded := restored.seedTarget(vaneTransportTCP, "cap.example", 443, "alpha", "test:alpha")
	require.True(t, seeded)
	require.Equal(t, int64(vaneLearningMaximumCounter), seed.AttemptCount)
}

// #14 (review 304): a jitter sample count above the ceiling invalidates the
// whole layer; a MaxInt value would wrap negative on the next observation.
func TestVaneRestoreRejectsJitterSamplesAboveCeiling(t *testing.T) {
	now := time.Now().UTC()
	layer := vanePersistedDecayLayer{Weight: 1, Sum: 100, UpdatedAt: now, Valid: true}
	dual := vanePersistedDualMetric{Fast: layer, Slow: layer}

	over := &vanePersistedJitter{Mean: dual, Deviation: dual, Samples: int64(vaneLearningMaximumCounterInt()) + 1}
	tracker, valid, invalid := restoreVaneJitter(over, now)
	require.False(t, valid)
	require.True(t, invalid, "samples above the ceiling are corruption")
	require.Zero(t, tracker.samples, "the whole layer is dropped, not clamped")

	negative := &vanePersistedJitter{Mean: dual, Deviation: dual, Samples: -1}
	_, valid, invalid = restoreVaneJitter(negative, now)
	require.False(t, valid)
	require.True(t, invalid, "a negative sample count stays corruption")

	atCap := &vanePersistedJitter{Mean: dual, Deviation: dual, Samples: int64(vaneLearningMaximumCounterInt())}
	tracker, valid, invalid = restoreVaneJitter(atCap, now)
	require.True(t, valid, "the cap bounds, it does not ban")
	require.False(t, invalid)
	require.Equal(t, vaneLearningMaximumCounterInt(), tracker.samples)
}

// #14 (review 304): every live increment of a durable counter saturates at
// vaneLearningMaximumCounter, so the live path can never write a row the next
// restore rejects (or a negative value after wraparound).
func TestVaneLiveCountersSaturate(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now()

	t.Run("loss samples", func(t *testing.T) {
		state := vaneTargetFailureState{lossSamples: vaneLearningMaximumCounter}
		state.feedLoss(0.5, now)
		require.Equal(t, int64(vaneLearningMaximumCounter), state.lossSamples)
	})

	t.Run("stall counters", func(t *testing.T) {
		group, _, _, beta, _ := newVaneRacingEvidenceGroup(t)
		request := newVaneStep3RaceRequest(t, group)
		member := seedVaneCandidateEvidence(t, group, beta, 8_000_000)
		seedVaneFailureState(t, group, request, member, func(state *vaneTargetFailureState) {
			state.attemptCount = vaneLearningMaximumCounter
			state.suspectedStallCount = vaneLearningMaximumCounter
		})
		flow := newVaneFlow(group, beta.Name(), &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		require.NotNil(t, flow)
		flow.identity, flow.nodeEpoch = member.identity, member.epoch
		group.recordStall(flow, vaneConnectionCloseObservation{
			WrotePayload: true, ResponseRecorded: true,
			ResponseBytes: 4096, TotalReadBytes: 4096, ResponseAt: now.Add(-time.Minute),
		}, now)

		group.mu.Lock()
		state := group.targetFailures[vaneTargetFailureKey{target: request.targetKey, member: member}]
		group.mu.Unlock()
		require.Equal(t, int64(vaneLearningMaximumCounter), state.attemptCount)
		require.Equal(t, int64(vaneLearningMaximumCounter), state.suspectedStallCount,
			"a matched stall signature must not wrap the counter")
	})

	t.Run("switch away debt", func(t *testing.T) {
		group, _, alpha, _, _ := newVaneRacingEvidenceGroup(t)
		group.mu.Lock()
		group.ensureProxyNodeLocked(alpha, clock.Now())
		group.nodes[alpha.Name()].switchAway = vaneLearningMaximumCounterInt()
		group.coolNodeLocked(alpha.Name(), clock.Now().Add(vaneSwitchAwayCooldown), true)
		debt := group.nodes[alpha.Name()].switchAway
		group.mu.Unlock()
		require.Equal(t, vaneLearningMaximumCounterInt(), debt,
			"cap+1 would be persisted and then rejected by the next restore")
	})

	t.Run("jitter samples", func(t *testing.T) {
		tracker := vaneJitterTracker{samples: vaneLearningMaximumCounterInt()}
		tracker.observeLatency(now, 10)
		require.Equal(t, vaneLearningMaximumCounterInt(), tracker.samples)
	})

	t.Run("helper boundaries", func(t *testing.T) {
		require.Equal(t, uint64(vaneLearningMaximumCounter), vaneSaturatingAdd(vaneLearningMaximumCounter, 1))
		require.Equal(t, uint64(vaneLearningMaximumCounter), vaneSaturatingAdd(vaneLearningMaximumCounter-1, 2))
		require.Equal(t, uint64(vaneLearningMaximumCounter), vaneSaturatingAdd(0, vaneLearningMaximumCounter+1))
		require.Equal(t, uint64(7), vaneSaturatingAdd(6, 1))

		require.Equal(t, uint64(vaneLearningMaximumTotalBytes),
			vaneSaturatingAddCapped(vaneLearningMaximumTotalBytes-1, 2, vaneLearningMaximumTotalBytes))
		require.Equal(t, uint64(4096), vaneSaturatingAddCapped(2048, 2048, vaneLearningMaximumTotalBytes))

		require.Equal(t, int64(vaneLearningMaximumCounter), vaneSaturatingAddInt64(vaneLearningMaximumCounter, 1))
		require.Equal(t, int64(vaneLearningMaximumCounter), vaneSaturatingAddInt64(vaneLearningMaximumCounter-1, 2))
		require.Equal(t, vaneLearningMaximumCounterInt(), vaneSaturatingAddInt(vaneLearningMaximumCounterInt(), 1))
		require.Equal(t, vaneLearningMaximumCounterInt(), vaneSaturatingAddInt(vaneLearningMaximumCounterInt()-1, 2))
	})
}

// #304 review nit: the hour-profile bucket count is a durable sample counter
// too, so restore rejects a bucket above the ceiling and the live increment
// saturates instead of freezing the bucket EMA at alpha ~ 0.
func TestVaneProfileBucketCountersCapped(t *testing.T) {
	now := time.Now().UTC()
	over := &vanePersistedProfile{
		BucketEMA: [vaneThroughputProfileBucketCount]float64{10: 1_000_000, 11: 2_000_000},
		BucketN:   [vaneThroughputProfileBucketCount]int64{10: vaneLearningMaximumCounter + 1, 11: 64},
	}
	restored := restoreVaneThroughputProfile(over, now)
	require.Zero(t, restored.buckets[10].samples, "a bucket count above the ceiling is corruption")
	require.Equal(t, int64(32), restored.buckets[11].samples, "a legal bucket still halves")

	index := vaneThroughputProfileHourBucket(now)
	profile := vaneThroughputProfile{}
	profile.buckets[index] = vaneThroughputProfileBucket{ema: 1_000_000, samples: vaneLearningMaximumCounter}
	profile.observe(now, 1_000_000)
	require.Equal(t, int64(vaneLearningMaximumCounter), profile.buckets[index].samples,
		"the live bucket sample count must saturate at the ceiling")
}
