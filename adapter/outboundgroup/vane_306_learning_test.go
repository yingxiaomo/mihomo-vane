package outboundgroup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #306 P2-10: restore must stream the nodes array instead of unmarshalling the
// whole thing into a []vanePersistedNode first. A 2 MB payload of empty "{}"
// objects used to decode into hundreds of thousands of live structs (~700 MB).
// Streaming keeps one scratch element live at a time, so after the call the heap
// must not have grown by anything near the old footprint.
func TestVane306RestoreStreamsNodesWithBoundedMemory(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()

	var payload bytes.Buffer
	payload.WriteString(`{"schemaVersion":3,"group":"vane-test","updatedAt":"`)
	payload.WriteString(now.Format(time.RFC3339Nano))
	payload.WriteString(`","nodes":[`)
	const elements = 300000
	for i := 0; i < elements; i++ {
		if i > 0 {
			payload.WriteByte(',')
		}
		payload.WriteString(`{}`)
	}
	payload.WriteString(`]}`)
	require.Less(t, payload.Len(), vaneLearningPayloadLimit, "stay inside the 2 MB row a real persist can write")

	// Deterministic allocation check: TotalAlloc is cumulative and independent
	// of GC timing, so this cannot flake the way a heap sampler did. The
	// one-pass streaming decoder reuses one scratch struct, so the restore
	// allocates only the decoder buffer (~the payload) plus the bounded retained
	// set. The old full-array decode allocated a []vanePersistedNode holding all
	// `elements` structs (hundreds of MB). Measured delta: 39,576 bytes.
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	err := state.restore(payload.Bytes())
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	// Every "{}" is an invalid node (no name/identity), which is expected; the
	// point is that they were never materialised as a retained slice.
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid entries")

	t.Logf("allocated %d bytes", allocated)
	require.Less(t, allocated, uint64(vane306RestoreAllocCeiling),
		"streaming restore must not materialise %d structs; allocated %d bytes", elements, allocated)
	require.Empty(t, state.nodes, "no node survived, and none was parked in a giant slice")
}

// #306 P2-11: the schema decision must run before this build's node structs
// decode a newer writer's row. A future schema carrying a field this build
// cannot decode must still be flagged read-only (not "corrupt") and must not be
// rewritten — that would clobber the newer writer.
func TestVane306PeekSchemaBeforeDecode(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()

	// lastSeen as a number is undecodable into time.Time, so a decode-first
	// restore would fail as corrupt before it ever looked at the schema.
	payload := []byte(`{"schemaVersion":4,"group":"vane-test","updatedAt":"` +
		now.Format(time.RFC3339Nano) + `","nodes":[{"name":"x","identity":"y","lastSeen":123}]}`)

	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	err := state.restore(payload)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported node-state schema", "schema peek must win over decode")
	require.True(t, state.writeBlocked, "a newer schema stays read-only")
	require.False(t, state.schemaRewrite, "a newer schema must never be rewritten")
	require.Empty(t, state.nodes, "a newer schema's nodes must not be decoded")

	// The same undecodable element at the CURRENT schema is corrupt evidence,
	// not a corrupt snapshot: it counts invalid and is skipped, neighbours live.
	current := []byte(`{"schemaVersion":3,"group":"vane-test","updatedAt":"` +
		now.Format(time.RFC3339Nano) + `","nodes":[{"name":"bad","identity":"y","lastSeen":123},` +
		`{"name":"good","identity":"z","lastSeen":"` + now.Format(time.RFC3339Nano) + `","successCount":1,"failureCount":0,"countersAt":"` + now.Format(time.RFC3339Nano) + `"}]}`)
	state = newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	err = state.restore(current)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid entries")
	require.Len(t, state.nodes, 1, "one bad element must not drop its neighbour")
}

// #311 review blocker: element-level decode errors are not only
// *json.UnmarshalTypeError. time.Time.UnmarshalJSON rejects a bad string with a
// plain *time.ParseError; that is corrupt evidence for THIS element (count
// invalid, neighbour lives), not a whole-snapshot failure. Only stream-level
// errors (*json.SyntaxError / io.EOF / io.ErrUnexpectedEOF) are fatal.
func TestVane306ElementPlainDecodeErrorCountsInvalid(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	stamp := now.Format(time.RFC3339Nano)

	payload := []byte(`{"schemaVersion":3,"group":"vane-test","updatedAt":"` + stamp +
		`","nodes":[{"name":"bad","identity":"y","lastSeen":"not-a-time"},` +
		`{"name":"good","identity":"z","lastSeen":"` + stamp + `","successCount":1,"failureCount":0,"countersAt":"` + stamp + `"}]}`)
	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	err := state.restore(payload)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid entries", "a plain element error must count invalid, not fail the whole snapshot")
	require.Len(t, state.nodes, 1, "one bad element must not drop its neighbour")
	for _, node := range state.nodes {
		require.Equal(t, "good", node.name)
	}

	require.True(t, vaneLearningDecodeStreamError(io.ErrUnexpectedEOF))
	require.True(t, vaneLearningDecodeStreamError(io.EOF))
	var syntaxErr *json.SyntaxError
	require.ErrorAs(t, json.Unmarshal([]byte("{"), &struct{}{}), &syntaxErr)
	require.True(t, vaneLearningDecodeStreamError(syntaxErr))
	require.False(t, vaneLearningDecodeStreamError(&json.UnmarshalTypeError{Value: "number"}))
	require.False(t, vaneLearningDecodeStreamError(errors.New("Time.UnmarshalJSON: input is not a JSON string")))
}

// #306 P2-11 review: the schema peek must not bind group/updatedAt to this
// build's types before the schema decision. A future writer may store them as
// numbers; that must read as "new schema, read-only", never as a decode failure
// that sets schemaRewrite and clobbers the row.
func TestVane306SchemaPeekIgnoresFutureFieldTypes(t *testing.T) {
	clock := newVaneConnTestClock()
	cases := []string{
		`{"schemaVersion":4,"updatedAt":123,"nodes":[{"name":"x","identity":"y","lastSeen":123}]}`,
		`{"schemaVersion":4,"group":42,"updatedAt":123}`,
		`{"schemaVersion":4,"group":42,"updatedAt":"not-a-time"}`,
	}
	for _, payload := range cases {
		state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
		err := state.restore([]byte(payload))
		require.Error(t, err, payload)
		require.Contains(t, err.Error(), "unsupported node-state schema", payload)
		require.True(t, state.writeBlocked, payload)
		require.False(t, state.schemaRewrite, "a future schema must never be marked for rewrite: %s", payload)
		require.Empty(t, state.nodes, payload)
	}
}

// #306 P2-11 (386): the durable int fields are int64 in JSON so a legal 64-bit
// value decodes intact on GOARCH=386 instead of truncating or taking the whole
// snapshot down.
func TestVane306Int64CountersSurviveNarrowArchDecode(t *testing.T) {
	var node vanePersistedNode
	require.NoError(t, json.Unmarshal([]byte(`{"name":"alpha","identity":"test:alpha","switchAway":5000000000}`), &node))
	require.Equal(t, int64(5000000000), node.SwitchAway, "a 64-bit switch-away debt must not truncate")

	var jitter vanePersistedJitter
	require.NoError(t, json.Unmarshal([]byte(`{"samples":3000000000}`), &jitter))
	require.Equal(t, int64(3000000000), jitter.Samples, "a 64-bit sample count must not truncate")

	// And a valid 64-bit debt below the durable ceiling still restores instead
	// of being rejected as a whole row.
	now := newVaneConnTestClock().Now().UTC()
	state, _, invalid := restoreVaneNode(vanePersistedNode{
		Name: "alpha", Identity: "test:alpha", LastSeen: now,
		SuccessCount: 1, CountersAt: now, SwitchAway: 5000000000, SwitchAwayAt: now,
	}, now)
	require.False(t, invalid)
	require.Equal(t, vaneCounterToInt(5000000000), state.switchAway)
}

// #306 P2-12: cooling a node that has no state row must go through the unified
// learning path. The old code created an a.nodes-only orphan the durable cache
// never learned about, so a restart forgot the verdict (split-brain).
func TestVane306CoolNodeKeepsLearningRow(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	name, identity := "cool-node", "test:cool-node"
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	group.nodeIdentities[name] = identity
	before := group.learning.revision
	group.coolNodeLocked(name, now.Add(time.Minute), true)
	after := group.learning.revision
	// Identify the learning row by identity, independent of the internal key.
	found := false
	for _, state := range group.learning.nodes {
		if state != nil && state.identity == identity {
			found = true
			require.Equal(t, 1, state.switchAway, "the switch-away debt lands on the shared row")
			require.Same(t, state, group.nodes[name], "a.nodes must point at the same learning row, not a copy")
		}
	}
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.True(t, found, "cooling must create/update the learning node, not an a.nodes-only orphan")
	require.Greater(t, after, before, "cooling a persisted learning row must mark the state dirty")
	require.NoError(t, owner.flush(), "the dirty revision must drain to the store")
	persisted := store.payload(owner.storageKey)
	require.NotEmpty(t, persisted, "cooling must reach the durable store, not just an in-memory snapshot")

	// Restart round-trip from the bytes that were actually persisted.
	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(persisted))
	require.Len(t, restored.nodes, 1)
	for _, state := range restored.nodes {
		require.Equal(t, identity, state.identity)
		require.Equal(t, 1, state.switchAway, "the debt survives the restart")
	}

	// Cooling an already-bound row does not pass through ensure, so this is the
	// path where coolNodeLocked itself must mark the state dirty and persist.
	group.mu.Lock()
	group.learning.mu.Lock()
	before = group.learning.revision
	group.coolNodeLocked(name, now.Add(2*time.Minute), true)
	after = group.learning.revision
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.Greater(t, after, before, "cooling an existing learning row must mark the state dirty")
	require.NoError(t, owner.flush(), "the second cooling must drain to the store")
	restored = newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(store.payload(owner.storageKey)))
	require.Len(t, restored.nodes, 1)
	for _, state := range restored.nodes {
		require.Equal(t, 2, state.switchAway, "the second cooling's debt must reach the durable store")
	}
}

// #306 P2-12 review: cooling a name that has no current identity must not mint
// an empty-identity durable row (restore rejects those and no proxy can match
// them). The live cooldown stays on a memory-only row; an existing durable row
// for the same name is updated in place instead.
func TestVane306CoolNodeWithoutIdentityDoesNotCreateDurableOrphan(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	delete(group.nodeIdentities, "ghost")
	group.coolNodeLocked("ghost", now.Add(time.Minute), true)
	live := group.nodes["ghost"]
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.NotNil(t, live, "the live pool must still honor the cooldown")
	require.True(t, live.cooldown.After(now), "the in-memory rest is recorded")
	require.Empty(t, group.learning.nodes, "no empty-identity learning row may be created")
	require.NoError(t, owner.flush())
	var persisted vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(owner.storageKey), &persisted))
	for _, node := range persisted.Nodes {
		require.False(t, node.Identity == "" || node.Name == "ghost", "no durable orphan for an unidentified name")
	}

	// An existing durable row recorded under the same name is reused instead of
	// duplicating the name into an empty-identity orphan.
	group.mu.Lock()
	group.learning.mu.Lock()
	orphanKey := vaneLearningTestNodeKey("orphan")
	existing := &vaneNodeState{name: "orphan", identity: "test:orphan", epoch: 1, lastObservedAt: now.Add(-time.Minute)}
	group.learning.nodes[orphanKey] = existing
	group.learning.nodeEpochs[orphanKey] = 1
	delete(group.nodeIdentities, "orphan")
	group.coolNodeLocked("orphan", now.Add(time.Minute), true)
	row := group.learning.nodes[orphanKey]
	bound := group.nodes["orphan"]
	rowCount := len(group.learning.nodes)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.Equal(t, 1, rowCount, "no second learning row for the same name")
	require.Same(t, existing, row)
	require.Same(t, existing, bound, "a.nodes binds the existing learning row")
	require.Equal(t, 1, row.switchAway)
}

// #306 P2-12 review: a memory-only cooled row must be adopted into the durable
// learning row once its identity becomes known, carrying its live debt with it.
// Without the adoption the restart drops the verdict and a.nodes keeps a
// split-brained orphan.
func TestVane306CoolAdoptsMemoryOrphanIntoDurable(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	name, identity := "late-node", "test:late-node"
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	delete(group.nodeIdentities, name)
	delete(group.nodes, name)
	group.coolNodeLocked(name, now.Add(time.Minute), true)
	require.Empty(t, group.learning.nodes, "no identity yet: the row stays memory-only")
	live := group.nodes[name]
	require.NotNil(t, live)
	require.Empty(t, live.identity)

	// The provider set arrives; the next cooling must adopt the orphan.
	group.nodeIdentities[name] = identity
	group.coolNodeLocked(name, now.Add(2*time.Minute), true)
	row := group.learning.nodes[vaneLearningTestNodeKey(name)]
	require.NotNil(t, row, "the orphan must be adopted into the durable row")
	require.Equal(t, identity, row.identity)
	require.Equal(t, 2, row.switchAway, "the orphan's debt survives adoption and this cooling adds one")
	require.Same(t, row, group.nodes[name], "a.nodes must point at the adopted durable row")
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.NoError(t, owner.flush())
	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(store.payload(owner.storageKey)))
	require.Len(t, restored.nodes, 1)
	for _, state := range restored.nodes {
		require.Equal(t, identity, state.identity)
		require.Equal(t, 2, state.switchAway, "the adopted debt must reach the durable store")
	}
}

// #311 review blocker: adopting a memory-only cooled orphan into a durable row
// whose lastObservedAt is 8 days old must not resurrect the durable row's
// expired debt. Age the durable row first (7-day window), then merge the
// orphan (1) and add this cooling (+1) => 2, not 5+1.
func TestVane306AdoptCooledOrphanAgesStaleDurableDebt(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	name, identity := "stale-adopt", "test:stale-adopt"
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	key := vaneLearningTestNodeKey(name)
	group.learning.nodes[key] = &vaneNodeState{
		name: name, identity: identity, epoch: 1,
		switchAway: 5, lastObservedAt: now.Add(-8 * 24 * time.Hour),
	}
	group.learning.nodeEpochs[key] = 1
	group.nodeIdentities[name] = identity
	group.nodes[name] = &vaneNodeState{name: name, switchAway: 1, lastObservedAt: now}
	group.coolNodeLocked(name, now.Add(time.Minute), true)
	row := group.learning.nodes[key]
	require.NotNil(t, row)
	require.Equal(t, 2, row.switchAway, "the 8-day-old durable debt ages out before the orphan (1) merges and this cooling adds one")
	require.True(t, row.lastObservedAt.Equal(now), "cooling must refresh lastObservedAt")
	require.Same(t, row, group.nodes[name], "a.nodes must point at the adopted durable row")
	group.learning.mu.Unlock()
	group.mu.Unlock()
}

// #306 P2-13 review: cooling an existing durable row whose evidence is older
// than the 7-day window must discard the stale debt before incrementing, and
// refresh lastObservedAt. Otherwise the debt is persisted but reads back as 0
// after restore, and the stale value lengthens the cooldown.
func TestVane306CoolAgesStaleDebtBeforeExtending(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	name, identity := "stale-debt", "test:stale-debt"
	stale := now.Add(-8 * 24 * time.Hour)
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	group.nodeIdentities[name] = identity
	key := vaneLearningTestNodeKey(name)
	group.learning.nodes[key] = &vaneNodeState{name: name, identity: identity, epoch: 1, switchAway: 5, lastObservedAt: stale}
	group.learning.nodeEpochs[key] = 1
	delete(group.nodes, name)
	group.coolNodeLocked(name, now.Add(time.Minute), true)
	row := group.learning.nodes[key]
	require.NotNil(t, row)
	require.Equal(t, 1, row.switchAway, "stale debt is discarded before this cooling adds one")
	require.True(t, row.lastObservedAt.Equal(now), "cooling must refresh lastObservedAt")
	require.True(t, row.cooldown.Equal(now.Add(time.Minute)), "the rest uses the fresh debt, not the stale 5")
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.NoError(t, owner.flush())
	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(store.payload(owner.storageKey)))
	require.Len(t, restored.nodes, 1)
	for _, state := range restored.nodes {
		require.Equal(t, 1, state.switchAway, "the fresh debt must read back, not zero")
	}
}

// #311 review blocker: ensureNodeIdentityEpochLocked restamps lastObservedAt on
// both of its paths (a bound a.nodes row, a durable learning row). It must age
// a stale switch-away debt by the same 7-day window first, or the restamp makes
// an expired strike look fresh again.
func TestVane306EnsureRestampAgesStaleDebt(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	stale := now.Add(-8 * 24 * time.Hour)

	group.mu.Lock()
	group.learning.mu.Lock()

	// Path 1: a.nodes[name] is already bound to the same identity.
	bound := &vaneNodeState{name: "bound-stale", identity: "test:bound-stale", epoch: 1, switchAway: 5, lastObservedAt: stale}
	group.nodes["bound-stale"] = bound
	group.learning.nodes[vaneLearningTestNodeKey("bound-stale")] = bound
	group.learning.nodeEpochs[vaneLearningTestNodeKey("bound-stale")] = 1
	group.nodeIdentities["bound-stale"] = "test:bound-stale"
	got := group.ensureNodeIdentityEpochLocked("bound-stale", "test:bound-stale", 0, now)
	require.Same(t, bound, got)
	require.Zero(t, got.switchAway, "the bound-row restamp must age the stale debt first")
	require.True(t, got.lastObservedAt.Equal(now))

	// Path 2: only the durable learning row exists (a.nodes has no binding).
	key := vaneLearningTestNodeKey("durable-stale")
	durable := &vaneNodeState{name: "durable-stale", identity: "test:durable-stale", epoch: 1, switchAway: 5, lastObservedAt: stale}
	group.learning.nodes[key] = durable
	group.learning.nodeEpochs[key] = 1
	group.nodeIdentities["durable-stale"] = "test:durable-stale"
	delete(group.nodes, "durable-stale")
	got = group.ensureNodeIdentityEpochLocked("durable-stale", "test:durable-stale", 0, now)
	require.Same(t, durable, got)
	require.Zero(t, got.switchAway, "the durable-row restamp must age the stale debt first")
	require.True(t, got.lastObservedAt.Equal(now))

	// A fresh debt is left alone: only evidence outside the window is aged.
	bound.switchAway = 2
	bound.lastObservedAt = now.Add(-time.Hour)
	got = group.ensureNodeIdentityEpochLocked("bound-stale", "test:bound-stale", 0, now)
	require.Same(t, bound, got)
	require.Equal(t, 2, got.switchAway, "a fresh debt must survive the restamp")
	group.learning.mu.Unlock()
	group.mu.Unlock()
}

// #306 P2-12 review: creating a durable learning row through the unified
// ensure path must mark the state dirty, so the node reaches the next save even
// when no other writer bumps the revision.
func TestVane306EnsureNodeMarksDirtyForNewLearningRow(t *testing.T) {
	group, clock, _, _, _ := newTargetGroupForTest(t)
	now := clock.Now().UTC()
	store := newVaneLearningTestStore()
	owner := newVaneLearningState("vane-test", clock, store, time.Hour, vaneDefaultMaxStates)
	owner.persistInterval = time.Hour
	attachVaneLearningForTest(group, owner, owner.generation)

	group.mu.Lock()
	group.learning.mu.Lock()
	group.nodeIdentities["fresh"] = "test:fresh"
	before := group.learning.revision
	state := group.ensureNodeIdentityEpochLocked("fresh", "test:fresh", 0, now)
	after := group.learning.revision
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.NotNil(t, state)
	require.Equal(t, before+1, after, "creating a durable learning row must mark the state dirty")
	require.NoError(t, owner.flush())
	var persisted vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(owner.storageKey), &persisted))
	require.Len(t, persisted.Nodes, 1)
	require.Equal(t, "fresh", persisted.Nodes[0].Name)
	require.Equal(t, "test:fresh", persisted.Nodes[0].Identity)
}

// #306 P2-13 / review BLOCKER: a debt earned against stale counters must not be
// revived just because cooling refreshed LastSeen. Only a pure-cooling row
// (CountersAt zero) takes its debt from LastSeen. And an out-of-domain debt on
// a fresh counters row is field-level invalid, not a reason to drop the row.
func TestVane306RestoreDoesNotReviveDebtAgainstStaleCounters(t *testing.T) {
	now := newVaneConnTestClock().Now().UTC()
	stale := now.Add(-8 * 24 * time.Hour)
	freshTCP := vanePersistedMetrics{Connect: vanePersistedDualMetric{Fast: vanePersistedDecayLayer{
		Weight: 1, Sum: 0.1, UpdatedAt: now, Valid: true,
	}}}

	// Stale counters + fresh LastSeen + debt: the debt ages out with the
	// counters it was earned against.
	staleCounters := vanePersistedNode{
		Name: "alpha", Identity: "test:alpha",
		LastSeen:     now.Add(-time.Hour),
		TCP:          freshTCP,
		SuccessCount: 9, FailureCount: 1, CountersAt: stale,
		SwitchAway: 5,
	}
	state, ok, invalid := restoreVaneNode(staleCounters, now)
	require.True(t, ok, "the fresh TCP evidence keeps the node")
	require.False(t, invalid)
	require.Zero(t, state.switchAway, "a fresh LastSeen must not revive debt earned against 8-day-old counters")
	require.Zero(t, state.successCount+state.failureCount, "stale counters are dropped too")

	// Fresh counters + out-of-domain debt: field-level invalid, the rest of
	// the profile survives instead of the whole row being discarded.
	badDebt := vanePersistedNode{
		Name: "beta", Identity: "test:beta",
		LastSeen:     now.Add(-time.Hour),
		SuccessCount: 7, FailureCount: 2, CountersAt: now.Add(-time.Hour),
		SwitchAway: -3,
	}
	state, ok, invalid = restoreVaneNode(badDebt, now)
	require.True(t, ok, "an invalid debt field must not drop the whole row")
	require.True(t, invalid)
	require.Equal(t, uint64(7), state.successCount)
	require.Equal(t, uint64(2), state.failureCount)
	require.Equal(t, now.Add(-time.Hour), state.countersAt)
	require.Zero(t, state.switchAway)

	// Pure-cooling row with an out-of-domain debt: still field-level invalid,
	// other fresh evidence on the row survives.
	badCooledDebt := vanePersistedNode{
		Name: "delta", Identity: "test:delta",
		LastSeen: now.Add(-time.Hour), TCP: freshTCP, SwitchAway: -4,
	}
	state, ok, invalid = restoreVaneNode(badCooledDebt, now)
	require.True(t, ok, "an invalid debt on a pure-cooled row must not drop its other fresh metrics")
	require.True(t, invalid)
	require.Zero(t, state.switchAway)

	// A pure-cooling row (CountersAt zero) still carries its debt via LastSeen.
	cooledOnly := vanePersistedNode{
		Name: "gamma", Identity: "test:gamma",
		LastSeen: now.Add(-time.Hour), SwitchAway: 2,
	}
	state, ok, invalid = restoreVaneNode(cooledOnly, now)
	require.True(t, ok, "a pure-cooled node keeps its verdict")
	require.False(t, invalid)
	require.Equal(t, 2, state.switchAway)

	// The full streaming restore path applies the same rule.
	payload := mustMarshalVane(vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion,
		Group:         "vane-test",
		UpdatedAt:     now,
		Nodes:         []vanePersistedNode{staleCounters},
	}, t)
	restored := newVaneLearningState("vane-test", newVaneConnTestClock(), nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(payload))
	require.Len(t, restored.nodes, 1)
	for _, node := range restored.nodes {
		require.Zero(t, node.switchAway)
	}
}

// #306 P2-13: loss/stall evidence and the switch-away debt obey the same 7-day
// window as the node profiles. A stale record must not be read as live evidence,
// and the first fresh sample must start clean instead of inheriting the old
// counts.
func TestVane306StaleEvidenceDoesNotRevive(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	stale := now.Add(-8 * 24 * time.Hour)

	staleTarget := vaneTargetFailureState{
		lossEMA: 0.9, lossSamples: 40, attemptCount: 40, suspectedStallCount: 40,
		lastObservedAt: stale,
	}
	require.False(t, staleTarget.lossDegraded(now), "8-day-old loss evidence is expired")
	require.False(t, staleTarget.stallFrequent(now), "8-day-old stall evidence is expired")

	freshTarget := staleTarget
	freshTarget.lastObservedAt = now.Add(-time.Hour)
	require.True(t, freshTarget.lossDegraded(now), "fresh loss evidence still degrades")
	require.True(t, freshTarget.stallFrequent(now), "fresh stall evidence still trips")

	// The first fresh sample clears the old counts before folding in.
	group, _, _, _, _ := newTargetGroupForTest(t)
	group.mu.Lock()
	cleared := group.discardStaleTargetEvidenceLocked(staleTarget, now)
	require.Zero(t, cleared.lossSamples)
	require.Zero(t, cleared.attemptCount)
	require.Zero(t, cleared.suspectedStallCount)
	require.True(t, cleared.lastObservedAt.IsZero())
	cleared.feedLoss(0.0, now)
	require.Equal(t, int64(1), cleared.lossSamples, "the new sample is the first, not the 41st")
	require.Zero(t, cleared.lossEMA)
	group.mu.Unlock()

	// Stale counters restart, and a debt past its own stamp (#313 PR-E
	// 28/85) does not survive the sample either.
	node := &vaneNodeState{name: "alpha", identity: "test:alpha", successCount: 9, failureCount: 2, countersAt: stale, switchAway: 5, switchAwayAt: stale}
	node.recordSample(now, true)
	require.Equal(t, uint64(1), node.successCount, "stale counters restart at the new sample")
	require.Zero(t, node.switchAway, "the stale debt does not survive the sample")

	// The read path must not score an expired debt either.
	group, _, _, _, _ = newTargetGroupForTest(t)
	group.mu.Lock()
	group.nodes["alpha"] = &vaneNodeState{name: "alpha", identity: "test:alpha", switchAway: 5, lastObservedAt: stale}
	require.Zero(t, group.switchAwayOfLocked("alpha", "test:alpha", now), "expired debt reads as zero")
	group.nodes["alpha"].lastObservedAt = now.Add(-time.Hour)
	require.Equal(t, 5, group.switchAwayOfLocked("alpha", "test:alpha", now), "fresh debt still scores")
	group.mu.Unlock()
}

// #307 P2-4: a snapshot header ahead of now is a wall-clock rollback, not
// corruption. The 7-day archive must survive a >5min backwards step instead of
// being rejected wholesale.
func TestVane306ClockRollbackKeepsArchive(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	// The header is 10 minutes in the future — past the 5-minute skew tolerance.
	header := now.Add(10 * time.Minute)

	payload, err := json.Marshal(vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion,
		Group:         "vane-test",
		UpdatedAt:     header,
		Nodes: []vanePersistedNode{{
			Name: "alpha", Identity: "test:alpha",
			LastSeen:     now.Add(-time.Hour),
			SuccessCount: 7, FailureCount: 1, CountersAt: now.Add(-time.Hour),
			SwitchAway: 2,
		}},
	})
	require.NoError(t, err)

	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, state.restore(payload), "a future header must not discard the archive")
	require.Len(t, state.nodes, 1)
	for _, node := range state.nodes {
		require.Equal(t, uint64(7), node.successCount, "the 7-day profile survives the rollback")
		require.Equal(t, 2, node.switchAway)
	}
}

// #307 P2-4 boundary: an extreme future header is still a clock problem, not
// corruption. Restore must not fail or block writes; per-field freshness is
// simply judged against the (clamped-up) header clock, so evidence stamped
// before that clock ages out normally.
func TestVane306ClockRollbackExtremeHeaderIsNotCorruption(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now().UTC()
	header := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	payload := mustMarshalVane(vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion,
		Group:         "vane-test",
		UpdatedAt:     header,
		Nodes: []vanePersistedNode{{
			Name: "alpha", Identity: "test:alpha",
			LastSeen:     now.Add(-time.Hour),
			SuccessCount: 7, FailureCount: 1, CountersAt: now.Add(-time.Hour),
		}},
	}, t)
	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, state.restore(payload), "an extreme future header must not be rejected as corrupt")
	require.False(t, state.writeBlocked, "a clock rollback must not freeze the archive read-only")
	require.Empty(t, state.nodes, "per-field freshness is judged against the clamped header clock")
}

// #306 P2-13 review: the first sample of a pure-cooling row (countersAt zero)
// must age its debt from lastObservedAt. A brand-new live debt is kept though.
func TestVane306RecordSampleAgesDebtWithoutCounters(t *testing.T) {
	now := newVaneConnTestClock().Now().UTC()

	stale := &vaneNodeState{name: "alpha", identity: "test:alpha", switchAway: 5, lastObservedAt: now.Add(-8 * 24 * time.Hour)}
	stale.recordSample(now, true)
	require.Zero(t, stale.switchAway, "stale pure-cooling debt must age out with lastObservedAt")
	require.Equal(t, uint64(1), stale.successCount)
	require.Equal(t, now, stale.countersAt)

	fresh := &vaneNodeState{name: "beta", identity: "test:beta", switchAway: 2, lastObservedAt: now}
	fresh.recordSample(now, true)
	require.Equal(t, 1, fresh.switchAway, "a fresh live debt is kept and paid down one step")
}

// #306 P2-13 review: a settlement cap write must discard stale loss/stall
// evidence and restart the stale capability count instead of restamping the
// old record with lastObservedAt = now.
func TestVane306SettleHandoffAgesStaleCapEvidence(t *testing.T) {
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	token := decision.handoff
	key := vaneTargetFailureKey{target: token.targetKey, member: token.toLease}
	stale := clock.Now().Add(-8 * 24 * time.Hour)
	group.mu.Lock()
	group.targetFailures[key] = vaneTargetFailureState{
		lossEMA: 0.5, lossSamples: 7, attemptCount: 7, suspectedStallCount: 7,
		lastObservedAt: stale, capSamples: 9,
	}
	group.mu.Unlock()

	require.True(t, group.settleTargetHandoff(token, token.toLease, vaneThroughputObservation{
		BitsPerSecond: 300_000, TotalBytes: 4 << 20, Age: 20 * time.Second,
	}))

	group.mu.Lock()
	got := group.targetFailures[key]
	group.mu.Unlock()
	require.Equal(t, int64(1), got.capSamples, "a stale capability count restarts at the fresh sample")
	require.Zero(t, got.lossSamples)
	require.Zero(t, got.attemptCount)
	require.Zero(t, got.suspectedStallCount)
	require.Equal(t, clock.Now(), got.lastObservedAt)
}

func mustMarshalVane(snapshot vaneLearningSnapshot, t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)
	return payload
}
