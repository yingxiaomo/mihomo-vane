package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneRestoreUnusableIsMarked pins #257: a payload that fails a
// whole-snapshot check (decode / schema / group / timestamp) adopts nothing,
// so it must carry errVaneStateUnusable -- the caller then logs "discarded"
// instead of the misleading "partially restored".
func TestVaneRestoreUnusableIsMarked(t *testing.T) {
	t.Run("schema mismatch", func(t *testing.T) {
		s := &vaneLearningState{clock: vaneSystemClock{}, group: "g"}
		err := s.restore([]byte(`{"schemaVersion":1}`))
		require.ErrorIs(t, err, errVaneStateUnusable)
		require.Contains(t, err.Error(), "unsupported node-state schema")
		require.True(t, s.writeBlocked, "an old schema is read-only so its row is not clobbered (#257)")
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
