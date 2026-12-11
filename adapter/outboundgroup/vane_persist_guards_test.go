package outboundgroup

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneRestoreUnusableIsMarked pins #257: a payload that fails a
// whole-snapshot check (decode / schema / group / timestamp) adopts nothing,
// so it must carry errVaneStateUnusable -- the caller then logs "discarded"
// instead of the misleading "partially restored".
func TestVaneRestoreUnusableIsMarked(t *testing.T) {
	t.Run("legacy schema is migrated, not frozen", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{"schemaVersion":1}`))
		require.ErrorIs(t, err, errVaneStateUnusable)
		// A bare v1 payload has no group, so the whole-snapshot check still
		// discards it -- but the schema no longer freezes the row: the
		// constructor rewrites it at the current schema (#273).
		require.Contains(t, err.Error(), "group mismatch")
		require.False(t, s.writeBlocked, "a legacy schema must not become permanently read-only (#273)")
		require.Equal(t, 1, s.schemaMigratedFrom)
	})

	t.Run("newer schema is also read-only", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{"schemaVersion":999}`))
		require.ErrorIs(t, err, errVaneStateUnusable)
		require.True(t, s.writeBlocked, "a newer schema is read-only too (#257)")
	})

	t.Run("group mismatch", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{"schemaVersion":3,"group":"other"}`))
		require.ErrorIs(t, err, errVaneStateUnusable)
		require.Contains(t, err.Error(), "group mismatch")
	})

	t.Run("timestamp missing", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{"schemaVersion":3,"group":"g"}`))
		require.ErrorIs(t, err, errVaneStateUnusable)
		require.Contains(t, err.Error(), "timestamp missing")
	})

	t.Run("decode failure", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{not json`))
		require.ErrorIs(t, err, errVaneStateUnusable)
	})
}

// TestVaneRestoreRejectsAbsurdScalars pins #257: a corrupted state file must
// not slip an absurd finite peak rate or cumulative byte count past the
// domain checks and pin the node as "best".
func TestVaneRestoreRejectsAbsurdScalars(t *testing.T) {
	now := time.Now()

	var peak vaneNodeState
	_, invalid := restoreVaneProfile(&peak, vanePersistedNode{
		MaxDownloadRate: vaneLearningMaximumRateBPS + 1,
		MaxRateAt:       now,
	}, now)
	require.True(t, invalid, "a peak above the sanity ceiling is invalid")
	require.Zero(t, peak.maxDownloadRate, "an absurd peak is not adopted")

	var total vaneNodeState
	_, invalidTotal := restoreVaneProfile(&total, vanePersistedNode{
		DownloadTotal: vaneLearningMaximumTotalBytes + 1,
		TotalsAt:      now,
	}, now)
	require.True(t, invalidTotal, "a byte total above the sanity ceiling is invalid")
	require.Zero(t, total.downloadTotal, "an absurd byte total is not adopted")
}

// TestVaneLegacySchemaMigratesInPlace pins #273: a row written by an older
// schema is adopted (the fields added since v1 default to zero) and rewritten
// at the current schema, so it stops being permanently read-only and the
// learning state survives an upgrade instead of being lost on every restart.
func TestVaneLegacySchemaMigratesInPlace(t *testing.T) {
	now := time.Now().UTC()
	legacy := vaneLearningSnapshot{
		SchemaVersion: 2,
		Group:         "legacy",
		UpdatedAt:     now,
		Nodes: []vanePersistedNode{{
			Name:     "alpha",
			Identity: "test:alpha",
			LastSeen: now,
			TCP: vanePersistedMetrics{
				Throughput: vanePersistedDualMetric{
					Fast: vanePersistedDecayLayer{Weight: 3, Sum: 30, UpdatedAt: now, Valid: true},
					Slow: vanePersistedDecayLayer{Weight: 1, Sum: 10, UpdatedAt: now, Valid: true},
				},
			},
		}},
	}
	payload, err := json.Marshal(legacy)
	require.NoError(t, err)

	key := vaneLearningStorageKey("legacy")
	store := newVaneLearningTestStore()
	store.data[key] = payload

	state := newVaneLearningState("legacy", vaneSystemClock{}, store, time.Hour, 16)
	require.False(t, state.writeBlocked, "a legacy row must not be frozen read-only (#273)")
	require.Equal(t, 2, state.schemaMigratedFrom)
	require.Equal(t, 1, state.restoredNodes, "the legacy node must be adopted")

	require.NoError(t, state.flush())
	rewritten := store.payload(key)
	var migrated vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(rewritten, &migrated))
	require.Equal(t, VaneLearningSchemaVersion, migrated.SchemaVersion,
		"the legacy row must be rewritten at the current schema")
	require.Len(t, migrated.Nodes, 1)
	require.Equal(t, "alpha", migrated.Nodes[0].Name)
}
