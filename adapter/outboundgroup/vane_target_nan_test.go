package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneTargetEvidenceRejectsNaN pins #258 item 2: recordTargetEvidenceLocked
// used to accept a NaN/Inf sample (NaN <= 0 is false), poisoning the target
// evidence map. It must now drop non-finite bit rates before storing anything.
//
// The lease must be current: an empty lease fails memberLeaseCurrentLocked
// and the function returns early for ANY bps, so a test with an empty lease
// passes even with the guard reverted. The positive control below proves the
// fixture itself can write, so the rejections above it are real.
func TestVaneTargetEvidenceRejectsNaN(t *testing.T) {
	var a Vane
	a.targetEvidence = make(map[vaneTargetEvidenceKey]vaneTargetEvidence)
	a.nodeIdentities = map[string]string{"node-a": "id-a"}
	member := a.memberLeaseLocked("node-a", "id-a")
	key := vaneTargetKey{targetScope: "t.example", port: 443}
	now := time.Now()

	a.recordTargetEvidenceLocked(key, member, math.NaN(), false, now)
	require.Empty(t, a.targetEvidence, "NaN bps is rejected")

	a.recordTargetEvidenceLocked(key, member, math.Inf(1), false, now)
	require.Empty(t, a.targetEvidence, "+Inf bps is rejected")

	a.recordTargetEvidenceLocked(key, member, math.Inf(-1), false, now)
	require.Empty(t, a.targetEvidence, "-Inf bps is rejected")

	// Positive control: a finite positive rate is stored.
	a.recordTargetEvidenceLocked(key, member, 8_000_000, false, now)
	require.Len(t, a.targetEvidence, 1, "a finite positive bps must be stored")
	record := a.targetEvidence[vaneTargetEvidenceKey{target: key, member: member}]
	require.Equal(t, 8_000_000.0, record.bitsPerSecond)
}
