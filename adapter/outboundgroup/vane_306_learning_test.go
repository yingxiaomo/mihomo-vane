package outboundgroup

import (
	"bytes"
	"encoding/json"
	"runtime"
	"sync/atomic"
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

	// Measure PEAK live heap while restore runs. A streaming decode keeps one
	// element live at a time; the old full-array decode held all `elements`
	// structs live for the whole adopt loop (~90 MB here). Sampling catches
	// that window; measuring after the call would miss it.
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	base := baseline.HeapAlloc

	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var stats runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
			}
			runtime.ReadMemStats(&stats)
			if stats.HeapAlloc > peak.Load() {
				peak.Store(stats.HeapAlloc)
			}
			time.Sleep(time.Millisecond)
		}
	}()

	state := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	err := state.restore(payload.Bytes())
	close(stop)
	<-done

	// Every "{}" is an invalid node (no name/identity), which is expected; the
	// point is that they were never materialised as a retained slice.
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid entries")

	const ceiling = 48 << 20
	growth := int64(peak.Load()) - int64(base)
	require.Less(t, growth, int64(ceiling),
		"streaming restore must not hold %d decoded structs live; peak heap grew %d bytes", elements, growth)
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
	var state vaneNodeState
	_, invalid := restoreVaneProfile(&state, vanePersistedNode{
		Name: "alpha", Identity: "test:alpha",
		SuccessCount: 1, CountersAt: now, SwitchAway: 5000000000,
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

	group.mu.Lock()
	group.learning.mu.Lock()
	group.nodeIdentities[name] = identity
	group.coolNodeLocked(name, now.Add(time.Minute), true)
	// Identify the learning row by identity, independent of the internal key.
	found := false
	for _, state := range group.learning.nodes {
		if state != nil && state.identity == identity {
			found = true
			require.Equal(t, 1, state.switchAway, "the switch-away debt lands on the shared row")
		}
	}
	snapshot := group.learning.snapshotLocked(now)
	group.learning.mu.Unlock()
	group.mu.Unlock()

	require.True(t, found, "cooling must create/update the learning node, not an a.nodes-only orphan")
	require.Len(t, snapshot.Nodes, 1)
	require.Equal(t, identity, snapshot.Nodes[0].Identity)
	require.Equal(t, int64(1), snapshot.Nodes[0].SwitchAway)

	// Restart round-trip: the cooled node's verdict must come back.
	restored := newVaneLearningState("vane-test", clock, nil, time.Hour, vaneDefaultMaxStates)
	require.NoError(t, restored.restore(mustMarshalVane(snapshot, t)))
	require.Len(t, restored.nodes, 1)
	for _, state := range restored.nodes {
		require.Equal(t, identity, state.identity)
		require.Equal(t, 1, state.switchAway, "the debt survives the restart")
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

	// Node counters and the debt age out together: an 8-day-old counters row
	// must not keep its strikes when the next sample arrives.
	node := &vaneNodeState{name: "alpha", identity: "test:alpha", successCount: 9, failureCount: 2, countersAt: stale, switchAway: 5}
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

func mustMarshalVane(snapshot vaneLearningSnapshot, t *testing.T) []byte {
	t.Helper()
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)
	return payload
}
