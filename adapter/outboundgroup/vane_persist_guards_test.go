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
		// discards it -- but the schema no longer freezes the row: the owner
		// rewrites it at the current schema (#273).
		require.Contains(t, err.Error(), "group mismatch")
		require.False(t, s.writeBlocked, "a legacy schema must not become permanently read-only (#273)")
		require.Equal(t, 1, s.schemaMigratedFrom)
		require.True(t, s.schemaRewrite)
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
		// Undecodable rows are rewritten too: a newer writer still emits valid
		// JSON, so the stale row can be cleared safely (#273 review).
		require.True(t, s.schemaRewrite)
	})
}

// TestVaneRestoreRejectsAbsurdScalars pins #257: a corrupted state file must
// not slip an absurd finite peak rate, cumulative byte count, or latency past
// the domain checks and pin the node as "best" (or, for latency, bury it as
// worst on the strength of a hand-edited number).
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

	var latency vaneNodeState
	_, invalidLatency := restoreVaneProfile(&latency, vanePersistedNode{
		LatencyMs:      1e300,
		LatencySamples: 20,
		LatencyAt:      now,
	}, now)
	require.True(t, invalidLatency, "a latency above the sanity ceiling is invalid")
	require.Zero(t, latency.latencyMs, "an absurd latency is not adopted")

	var sane vaneNodeState
	_, invalidSane := restoreVaneProfile(&sane, vanePersistedNode{
		LatencyMs:      120,
		LatencySamples: 20,
		LatencyAt:      now,
	}, now)
	require.False(t, invalidSane, "an ordinary latency is accepted")
	require.Equal(t, 120.0, sane.latencyMs, "an ordinary latency is adopted")

	// Stale entries are expired evidence, not corruption: an absurd value
	// stamped outside the profile window is dropped silently for latency
	// exactly as for the peak rate, instead of flagging a partial restore.
	stale := now.Add(-2 * vaneProfileAgeReset)
	var staleLatency vaneNodeState
	_, invalidStaleLatency := restoreVaneProfile(&staleLatency, vanePersistedNode{
		LatencyMs:      1e300,
		LatencySamples: 20,
		LatencyAt:      stale,
	}, now)
	require.False(t, invalidStaleLatency, "a stale absurd latency is expired, not invalid")
	require.Zero(t, staleLatency.latencyMs, "a stale latency is not adopted")

	var stalePeak vaneNodeState
	_, invalidStalePeak := restoreVaneProfile(&stalePeak, vanePersistedNode{
		MaxDownloadRate: vaneLearningMaximumRateBPS + 1,
		MaxRateAt:       stale,
	}, now)
	require.False(t, invalidStalePeak, "a stale absurd peak is expired, not invalid")
	require.Zero(t, stalePeak.maxDownloadRate, "a stale peak is not adopted")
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
	require.True(t, state.schemaRewrite)
	require.Equal(t, 1, state.restoredNodes, "the legacy node must be adopted")

	// The constructor no longer schedules the rewrite itself (#273 review):
	// only the owning caller may, so an orphan built for a reopen cannot steal
	// the lease token.
	state.mu.Lock()
	state.scheduleLegacySchemaRewriteLocked(time.Now().UTC())
	state.mu.Unlock()
	require.NoError(t, state.flush())
	rewritten := store.payload(key)
	var migrated vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(rewritten, &migrated))
	require.Equal(t, VaneLearningSchemaVersion, migrated.SchemaVersion,
		"the legacy row must be rewritten at the current schema")
	require.Len(t, migrated.Nodes, 1)
	require.Equal(t, "alpha", migrated.Nodes[0].Name)
}

// TestVaneSchemaOneRowMigrates pins the v1 shape (name/identity/lastSeen/tcp/
// udp only) actually adopts and rewrites, not just the v2 shape (#273 review).
func TestVaneSchemaOneRowMigrates(t *testing.T) {
	now := time.Now().UTC()
	legacy := vaneLearningSnapshot{
		SchemaVersion: 1,
		Group:         "v1",
		UpdatedAt:     now,
		Nodes: []vanePersistedNode{{
			Name:     "beta",
			Identity: "test:beta",
			LastSeen: now,
			TCP: vanePersistedMetrics{
				Throughput: vanePersistedDualMetric{
					Fast: vanePersistedDecayLayer{Weight: 2, Sum: 20, UpdatedAt: now, Valid: true},
					Slow: vanePersistedDecayLayer{Weight: 1, Sum: 10, UpdatedAt: now, Valid: true},
				},
			},
		}},
	}
	payload, err := json.Marshal(legacy)
	require.NoError(t, err)

	key := vaneLearningStorageKey("v1")
	store := newVaneLearningTestStore()
	store.data[key] = payload

	state := newVaneLearningState("v1", vaneSystemClock{}, store, time.Hour, 16)
	require.False(t, state.writeBlocked)
	require.Equal(t, 1, state.schemaMigratedFrom)
	require.Equal(t, 1, state.restoredNodes, "the v1 node must be adopted")

	state.mu.Lock()
	state.scheduleLegacySchemaRewriteLocked(time.Now().UTC())
	state.mu.Unlock()
	require.NoError(t, state.flush())
	var migrated vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(key), &migrated))
	require.Equal(t, VaneLearningSchemaVersion, migrated.SchemaVersion)
	require.Len(t, migrated.Nodes, 1)
	require.Equal(t, "beta", migrated.Nodes[0].Name)
}

// TestVaneReopenMigratesLegacyRowOnOwner pins the #273 review blocker: a
// reopenAfterLoadFailure that loads a legacy row must copy the migration
// fields onto the canonical state and schedule the rewrite on that owner, not
// leave a throwaway state's persistLoop holding the live lease token.
func TestVaneReopenMigratesLegacyRowOnOwner(t *testing.T) {
	now := time.Now().UTC()
	legacy := vaneLearningSnapshot{
		SchemaVersion: 2,
		Group:         "reopen",
		UpdatedAt:     now,
		Nodes: []vanePersistedNode{{
			Name:     "gamma",
			Identity: "test:gamma",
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

	key := vaneLearningStorageKey("reopen")
	store := newVaneLearningTestStore()
	store.data[key] = payload

	// Start with no store (the initial Load-failure path) and reopen against it.
	owner := newVaneLearningState("reopen", vaneSystemClock{}, nil, time.Hour, 16)
	require.Nil(t, owner.store)
	owner.reopenAfterLoadFailure(store)

	// Give any (buggy) orphan persistLoop a chance to grab the lease first, so
	// the token-fencing half of this test actually runs the conflict case when
	// the fix is reverted (#273 review). On correct code there is no orphan.
	time.Sleep(200 * time.Millisecond)

	require.NotNil(t, owner.store)
	require.False(t, owner.writeBlocked)
	require.Equal(t, 2, owner.schemaMigratedFrom)
	require.Equal(t, 1, owner.restoredNodes)
	require.NoError(t, owner.flush())

	var migrated vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(key), &migrated))
	require.Equal(t, VaneLearningSchemaVersion, migrated.SchemaVersion,
		"the owner must rewrite the legacy row, not the throwaway loaded state")
	require.Len(t, migrated.Nodes, 1)
	require.Equal(t, "gamma", migrated.Nodes[0].Name)

	// The owner's token must still fence the row: a follow-up write must not
	// conflict (the reopen used to let an orphan goroutine rotate the lease).
	owner.mu.Lock()
	owner.revision++
	owner.schedulePersistLocked(now)
	owner.mu.Unlock()
	require.NoError(t, owner.flush())
}

// TestVaneAcquireSchedulesLegacyRewrite pins that the registry acquire path also
// rewrites a legacy row: dropping that call left the whole suite green, so this
// covers it directly (#273 review).
func TestVaneAcquireSchedulesLegacyRewrite(t *testing.T) {
	now := time.Now().UTC()
	legacy := vaneLearningSnapshot{
		SchemaVersion: 2,
		Group:         "acquired",
		UpdatedAt:     now,
		Nodes: []vanePersistedNode{{
			Name:     "delta",
			Identity: "test:delta",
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

	key := vaneLearningStorageKey("acquired")
	store := newVaneLearningTestStore()
	store.data[key] = payload

	// Isolate the global registry: leftover entries from earlier tests could
	// push it to capacity and degrade acquire into a no-store candidate, which
	// would mask the rewrite this test pins (#273 review).
	vaneLearningRegistry.Lock()
	savedEntries := vaneLearningRegistry.entries
	savedFactory := vaneLearningRegistry.storeFactory
	vaneLearningRegistry.entries = make(map[string]*vaneLearningState)
	vaneLearningRegistry.storeFactory = func() vaneLearningStore { return store }
	vaneLearningRegistry.Unlock()
	t.Cleanup(func() {
		vaneLearningRegistry.Lock()
		vaneLearningRegistry.entries = savedEntries
		vaneLearningRegistry.storeFactory = savedFactory
		vaneLearningRegistry.Unlock()
	})

	candidate := acquireVaneLearningState("acquired", vaneSystemClock{}, time.Hour, 16)
	require.NotNil(t, candidate)
	require.False(t, candidate.writeBlocked)
	require.Equal(t, 2, candidate.schemaMigratedFrom)
	require.Equal(t, 1, candidate.restoredNodes)
	require.NoError(t, candidate.flush())

	var migrated vaneLearningSnapshot
	require.NoError(t, json.Unmarshal(store.payload(key), &migrated))
	require.Equal(t, VaneLearningSchemaVersion, migrated.SchemaVersion,
		"the acquire path must rewrite the legacy row at the current schema")
	require.Len(t, migrated.Nodes, 1)
	require.Equal(t, "delta", migrated.Nodes[0].Name)
}
