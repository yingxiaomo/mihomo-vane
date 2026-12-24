package outboundgroup

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #313 PR-E 28/85: the debt ages on its own stamp. Restamping
// lastObservedAt (ensure/observe) must not renew it.
func TestVanePRE_SwitchAwayDebtAgesOnOwnStamp(t *testing.T) {
	now := newVaneConnTestClock().Now().UTC()
	state := &vaneNodeState{name: "alpha", identity: "test:alpha",
		switchAway: 3, switchAwayAt: now.Add(-8 * 24 * time.Hour), lastObservedAt: now}
	require.Zero(t, state.switchAwayDebt(now), "fresh lastObservedAt must not revive an expired debt")
	state.expireSwitchAway(now)
	require.Zero(t, state.switchAway)

	fresh := &vaneNodeState{name: "beta", identity: "test:beta",
		switchAway: 3, switchAwayAt: now.Add(-time.Hour), lastObservedAt: now.Add(-8 * 24 * time.Hour)}
	require.Equal(t, 3, fresh.switchAwayDebt(now), "a fresh debt survives a stale lastObservedAt")
}

// #313 PR-E 28/85: restore judges the debt by SwitchAwayAt alone — fresh
// counters cannot revive an old debt, stale counters cannot erase a
// fresh one.
func TestVanePRE_SwitchAwayRestoreIndependentOfCounters(t *testing.T) {
	now := newVaneConnTestClock().Now().UTC()
	old := now.Add(-8 * 24 * time.Hour)

	revived, ok, _ := restoreVaneNode(vanePersistedNode{
		Name: "alpha", Identity: "test:alpha", LastSeen: now,
		SuccessCount: 5, CountersAt: now, SwitchAway: 4, SwitchAwayAt: old,
	}, now)
	require.True(t, ok)
	require.Zero(t, revived.switchAway, "fresh counters must not revive an expired debt")

	kept, ok, _ := restoreVaneNode(vanePersistedNode{
		Name: "beta", Identity: "test:beta", LastSeen: now,
		SuccessCount: 5, CountersAt: old, SwitchAway: 4, SwitchAwayAt: now.Add(-time.Hour),
	}, now)
	require.True(t, ok, "a fresh debt alone keeps the row")
	require.Equal(t, 4, kept.switchAway)
	require.Zero(t, kept.successCount, "stale counters still drop")
}

// #313 PR-E 29/59: profile restore caps BPS and drops expired/future
// peak and ring samples.
func TestVanePRE_ProfileRestoreCapsAndExpiry(t *testing.T) {
	now := newVaneConnTestClock().Now().UTC()
	persisted := &vanePersistedProfile{
		Ring: []vanePersistedProfileRingSample{
			{BPS: 1e15, At: now},
			{BPS: 5e6, At: now.Add(-7 * time.Hour)},
			{BPS: 6e6, At: now.Add(time.Hour)},
			{BPS: 7e6, At: now},
		},
		PeakBPS: 1e15, PeakAt: now,
	}
	persisted.BucketEMA[3] = 1e15
	persisted.BucketN[3] = 10
	profile := restoreVaneThroughputProfile(persisted, now)
	require.Equal(t, 1, profile.ringLen, "only the fresh in-cap ring sample survives")
	_, ok := profile.peak(now)
	require.False(t, ok, "an over-cap peak must not restore")
	require.Zero(t, profile.buckets[3].samples, "an over-cap bucket EMA must not restore")

	futurePeak := restoreVaneThroughputProfile(&vanePersistedProfile{
		PeakBPS: 5e6, PeakAt: now.Add(time.Hour),
	}, now)
	_, ok = futurePeak.peak(now)
	require.False(t, ok, "a future peak stamp must not restore")
}

// #313 PR-E 30: Runtime tallies skip stale records and non-members.
func TestVanePRE_DiagnosticsRuntimeFreshnessAndMembership(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	group.mu.Lock()
	group.nodeIdentities["alpha"] = "test:alpha"
	group.nodes["alpha"] = &vaneNodeState{name: "alpha", identity: "test:alpha", epoch: 1, lastObservedAt: now}
	member := vaneMemberLease{name: "alpha", identity: "test:alpha", epoch: 1}
	stale := now.Add(-8 * 24 * time.Hour)
	group.targetFailures[vaneTargetFailureKey{
		target: vaneTargetKey{transport: vaneTransportTCP, targetScope: "stale.example", port: 443},
		member: member,
	}] = vaneTargetFailureState{lossSamples: 3, attemptCount: 3, lastObservedAt: stale,
		capSamples: 2, capAt: stale, blockUntil: now.Add(time.Hour)}
	group.targetFailures[vaneTargetFailureKey{
		target: vaneTargetKey{transport: vaneTransportTCP, targetScope: "gone.example", port: 443},
		member: vaneMemberLease{name: "gone", identity: "test:gone", epoch: 1},
	}] = vaneTargetFailureState{lossSamples: 3, attemptCount: 3, lastObservedAt: now,
		capSamples: 2, capAt: now, blockUntil: now.Add(time.Hour)}
	group.targetFailures[vaneTargetFailureKey{
		target: vaneTargetKey{transport: vaneTransportTCP, targetScope: "live.example", port: 443},
		member: member,
	}] = vaneTargetFailureState{lossSamples: 3, attemptCount: 3, lastObservedAt: now,
		capSamples: 2, capAt: now}
	group.mu.Unlock()

	runtime := group.VaneDiagnostics().Runtime
	require.Equal(t, 1, runtime.LossTargets)
	require.Equal(t, 1, runtime.StallTargets)
	require.Equal(t, 1, runtime.TargetCapabilities)
	require.Equal(t, 1, runtime.ActiveTargetCooldowns, "only the current member's cooldown counts")
}

// #313 PR-E 32/71: log fields with spaces/newlines are quoted, plain
// values stay bare.
func TestVanePRE_LogLineEscapesFields(t *testing.T) {
	line := vaneLogLine(vaneDiagnosticRecord{
		kind: "pick-scored", target: "a.example", from: "node one\n[vane] kind=forged", to: "beta",
	})
	require.NotContains(t, line, "\n")
	require.Contains(t, line, `from="node one\n[vane] kind=forged"`)
	require.Contains(t, line, "to=beta")
	require.Contains(t, line, "target=a.example")
}

// #313 PR-E 33: GEO scope/category casing is normalized and a success
// clears the negative cache.
func TestVanePRE_GeoScopeCaseAndNegativeCacheClear(t *testing.T) {
	rule, err := parseVaneFamilyRule("GEOSITE,YouTube")
	require.NoError(t, err)
	require.Equal(t, "geosite:youtube", rule.scope())
	rule, err = parseVaneFamilyRule("GEOIP,CN")
	require.NoError(t, err)
	require.Equal(t, "geoip:cn", rule.scope())
	category, ok, err := parseVaneGeoSiteEntry("GEOSITE,Telegram")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "telegram", category)

	noteVaneGeoRuleLoadFailure(vaneRuleGeoSite, "YouTube")
	require.True(t, vaneGeoRuleLoadSuppressed(vaneRuleGeoSite, "youtube"),
		"the negative cache key must agree across casings")
	clearVaneGeoRuleLoadFailure(vaneRuleGeoSite, "YOUTUBE")
	require.False(t, vaneGeoRuleLoadSuppressed(vaneRuleGeoSite, "youtube"))
}

// #313 PR-E 34/58: max-states is capped and epoch tombstones are bounded.
func TestVanePRE_MaxStatesCapAndEpochBound(t *testing.T) {
	fallback := newVaneTestProxy("fallback", true, false)
	_, err := NewVane(GroupCommonOption{Name: "vane"},
		VaneOption{MaxStates: vanePtr(vaneMaximumMaxStates + 1)}, fallback, nil)
	require.ErrorContains(t, err, "max-states")

	clock := newVaneConnTestClock()
	state := newVaneLearningState("epochs", clock, nil, time.Hour, 4)
	for i := 0; i < vaneDefaultMaxStates+100; i++ {
		state.nodeEpochs[fmt.Sprintf("dead-%d", i)] = 2
	}
	state.nodes["live"] = &vaneNodeState{name: "live", identity: "test:live"}
	state.nodeEpochs["live"] = 1
	state.pruneNodeEpochsLocked()
	require.LessOrEqual(t, len(state.nodeEpochs), vaneDefaultMaxStates)
	require.Equal(t, uint64(1), state.nodeEpochs["live"], "live epochs are never evicted")
}

// #313 PR-E 35/61/86: the snapshot drops expired targets, max-states 0
// retains nothing at restore or snapshot, and an invalid row self-heals
// on flush.
func TestVanePRE_SnapshotRestoreFilterConsistency(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	state := newVaneLearningState("filters", clock, nil, time.Hour, 10)
	state.targets["expired"] = vanePersistedTarget{
		Transport: "tcp", TargetScope: "a.example", Port: 443, Candidate: "alpha",
		Identity: "test:alpha", LossSamples: 1, LastObservedAt: now.Add(-8 * 24 * time.Hour),
	}
	state.targets["fresh"] = vanePersistedTarget{
		Transport: "tcp", TargetScope: "b.example", Port: 443, Candidate: "alpha",
		Identity: "test:alpha", LossSamples: 1, LastObservedAt: now,
	}
	snapshot := state.snapshotLocked(now)
	require.Len(t, snapshot.Targets, 1, "expired targets are not re-persisted")
	require.Equal(t, "b.example", snapshot.Targets[0].TargetScope)

	zero := newVaneLearningState("filters-zero", clock, nil, time.Hour, 0)
	zero.targets = state.targets
	require.Empty(t, zero.snapshotLocked(now).Targets, "max-states 0 retains no targets")
	require.Zero(t, zero.restoredNodeLimit(), "max-states 0 restores no nodes")

	store := newVaneLearningTestStore()
	payload, err := json.Marshal(vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion, Group: "heal", UpdatedAt: now,
		Nodes: []vanePersistedNode{
			{Name: "alpha", Identity: "test:alpha", LastSeen: now, SuccessCount: 1, CountersAt: now},
			{Name: "", Identity: "test:bad", LastSeen: now},
		},
	})
	require.NoError(t, err)
	store.data[vaneLearningStorageKey("heal")] = payload
	healed := newVaneLearningState("heal", clock, store, time.Hour, 10)
	require.Contains(t, healed.status().LastError, "invalid")
	require.NoError(t, healed.flush())
	var rewritten vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(healed.storageKey), &rewritten))
	require.Len(t, rewritten.Nodes, 1, "flush rewrites the row without the invalid entry")
}

// #313 PR-E 36: a legacy-schema row for another group is never armed for
// rewrite.
func TestVanePRE_SchemaRewriteGroupMismatch(t *testing.T) {
	clock := newVaneConnTestClock()
	store := newVaneLearningTestStore()
	payload, err := json.Marshal(vaneLearningSnapshot{
		SchemaVersion: 1, Group: "other", UpdatedAt: clock.Now().UTC(),
	})
	require.NoError(t, err)
	store.data[vaneLearningStorageKey("mine")] = payload
	state := newVaneLearningState("mine", clock, store, time.Hour, 10)
	require.False(t, state.schemaRewrite, "another group's row must not be overwritten")
	require.NoError(t, state.flush())
	require.Equal(t, payload, store.payload(state.storageKey), "the foreign row stays untouched")
}

// #313 PR-E 37: byte counters are canonical; a wrapped segment counter
// cannot distort the ratio, and segment-only counters scale to bytes.
func TestVanePRE_TCPStatsByteCanonical(t *testing.T) {
	stats := &vaneTCPStats{segsOut: 10, retransSegs: 9, bytesSent: 10_000_000, bytesRetrans: 10_000}
	rate, ok := stats.lossRate()
	require.True(t, ok)
	require.InDelta(t, 0.001, rate, 1e-9, "wrapped segments must not pose as 90% loss")
	sent, retrans := stats.lossCounters()
	require.Equal(t, uint64(10_000_000), sent)
	require.Equal(t, uint64(10_000), retrans)

	segmentOnly := &vaneTCPStats{segsOut: 1000, retransSegs: 10}
	sent, retrans = segmentOnly.lossCounters()
	require.Equal(t, uint64(1000*vaneTCPSegmentBytes), sent, "segment-only counters scale into the byte unit")
	require.Equal(t, uint64(10*vaneTCPSegmentBytes), retrans)

	prev := &vaneTCPStats{segsOut: 4_000_000_000, retransSegs: 1, bytesSent: 1_000_000, bytesRetrans: 100}
	next := &vaneTCPStats{segsOut: 100, retransSegs: 2, bytesSent: 2_000_000, bytesRetrans: 1_100}
	rate, ok = next.windowLossRateSince(prev)
	require.True(t, ok, "a segment wrap inside the window must not void the byte delta")
	require.InDelta(t, 0.001, rate, 1e-9)
}

// #313 PR-E 38: committing a handoff at the cap prunes back to the limit.
func TestVanePRE_CommitHandoffPrunesToLimit(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	now := clock.Now()
	group.mu.Lock()
	lease := group.memberLeaseLocked(alpha.Name(), group.nodeIdentities[alpha.Name()])
	for i := 0; i < vaneTargetStateLimit; i++ {
		key := vaneTargetKey{transport: vaneTransportTCP, targetScope: fmt.Sprintf("h-%d.example", i), port: 443}
		group.targetHandoffs[key] = vaneHandoffLease{
			key: key, from: lease, to: lease,
			expiresAt: now.Add(time.Hour), updatedAt: now.Add(-time.Hour),
		}
	}
	group.mu.Unlock()
	require.Empty(t, group.commitTargetHandoff(plan))
	group.mu.Lock()
	defer group.mu.Unlock()
	require.LessOrEqual(t, len(group.targetHandoffs), vaneTargetStateLimit,
		"the commit insert must not leave the table at limit+1")
}

// #313 PR-E 39: clearing a target failure also drops the learning mirror,
// so the next observation cannot seed the cleared verdict back.
func TestVanePRE_ClearTargetFailureDropsLearningMirror(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	key := vaneTargetKey{transport: vaneTransportTCP, targetScope: "a.example", port: 443}
	member := vaneMemberLease{name: "alpha", identity: "test:alpha", epoch: 1}
	group.learning.pushTarget(vanePersistedTarget{
		Transport: "tcp", TargetScope: "a.example", Port: 443, Candidate: "alpha",
		Identity: "test:alpha", LossEMA: 0.5, LossSamples: 5, AttemptCount: 5,
		SuspectedStallCount: 5, LastObservedAt: now,
	}, now)
	_, ok := group.learning.seedTarget(vaneTransportTCP, "a.example", 443, "alpha", "test:alpha")
	require.True(t, ok)

	group.mu.Lock()
	group.learning.mu.Lock()
	group.targetFailures[vaneTargetFailureKey{target: key, member: member}] =
		vaneTargetFailureState{lossSamples: 5, lastObservedAt: now}
	group.clearTargetFailureLocked(key, member)
	group.learning.mu.Unlock()
	group.mu.Unlock()

	_, ok = group.learning.seedTarget(vaneTransportTCP, "a.example", 443, "alpha", "test:alpha")
	require.False(t, ok, "the cleared verdict must not seed back from the learning mirror")
}

// #313 PR-E 57: totalDuration saturates live and restore rejects totals
// above the shared ceiling.
func TestVanePRE_TotalDurationSaturates(t *testing.T) {
	require.Equal(t, vaneMaximumTotalDuration,
		vaneSaturatingAddDuration(vaneMaximumTotalDuration-time.Second, time.Hour))
	now := newVaneConnTestClock().Now().UTC()
	state, ok, invalid := restoreVaneNode(vanePersistedNode{
		Name: "alpha", Identity: "test:alpha", LastSeen: now,
		TotalDuration: vaneLearningMaximumCounter + 1, DurationCount: 1, TotalsAt: now,
		SuccessCount: 1, CountersAt: now,
	}, now)
	require.True(t, ok)
	require.True(t, invalid)
	require.Zero(t, state.totalDuration)
}

// #313 PR-E 87: flush converges on its entry revision even when every
// save is accompanied by fresh dirtying.
type vanePREDirtyingStore struct {
	*vaneLearningTestStore
	state *vaneLearningState
}

func (s *vanePREDirtyingStore) Save(key string, expectedToken, payload []byte) ([]byte, error) {
	if s.state != nil {
		s.state.mu.Lock()
		s.state.revision++
		s.state.mu.Unlock()
	}
	return s.vaneLearningTestStore.Save(key, expectedToken, payload)
}

func TestVanePRE_FlushConvergesUnderTraffic(t *testing.T) {
	clock := newVaneConnTestClock()
	store := &vanePREDirtyingStore{vaneLearningTestStore: newVaneLearningTestStore()}
	state := newVaneLearningState("flush", clock, store, time.Hour, 10)
	store.state = state
	state.mu.Lock()
	state.nodes[vaneLearningNodeKey("alpha", "test:alpha")] = &vaneNodeState{
		name: "alpha", identity: "test:alpha", successCount: 1,
		countersAt: clock.Now(), lastObservedAt: clock.Now(),
	}
	state.markDirtyLocked(clock.Now())
	state.mu.Unlock()

	done := make(chan error, 1)
	go func() { done <- state.flush() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("flush did not converge under continuous dirtying")
	}
	require.True(t, strings.Contains(string(store.payload(state.storageKey)), "alpha"))
}
