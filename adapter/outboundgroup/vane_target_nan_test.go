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
func TestVaneTargetEvidenceRejectsNaN(t *testing.T) {
	var a Vane
	a.targetEvidence = make(map[vaneTargetEvidenceKey]vaneTargetEvidence)
	key := vaneTargetKey{targetScope: "t.example", port: 443}
	now := time.Now()

	a.recordTargetEvidenceLocked(key, vaneMemberLease{}, math.NaN(), false, now)
	require.Empty(t, a.targetEvidence, "NaN bps is rejected")

	a.recordTargetEvidenceLocked(key, vaneMemberLease{}, math.Inf(1), false, now)
	require.Empty(t, a.targetEvidence, "+Inf bps is rejected")
}
