package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Regression tests for the 2026-12 design audit fixes.

// pacedVerifiedLocked used to overshoot vanePacedBackoffMax: the doubling loop
// stepped 8 -> 16 past the 10-minute cap. It must clamp at 10 minutes.
func TestVaneAudit202612PacedBackoffClamped(t *testing.T) {
	now := time.Now()
	f := &vaneFlow{pacedAt: now, pacedChecks: 60}
	require.True(t, f.pacedVerifiedLocked(now.Add(9*time.Minute)), "9m is inside the 10m cap")
	require.False(t, f.pacedVerifiedLocked(now.Add(11*time.Minute)), "must not vouch for 16m")
}

// A liveness verdict was cached by node name only, so a provider rebinding a
// display name to a new backend reused the old alive/dead verdict. It is keyed
// by name+identity now, and the first success trusts only vaneLivenessTrustMin.
func TestVaneAudit202612LivenessKeyedByIdentity(t *testing.T) {
	clock := &vaneFakeClock{now: time.Now()}
	a := &Vane{clock: clock}
	a.racingRuntime = newVaneRacingRuntime()

	a.recordLiveness("node", "id-1", "a.example", 443, true)
	a.recordLiveness("node", "id-2", "a.example", 443, false)

	v1 := a.racingRuntime.liveness[vaneLivenessKey{name: "node", identity: "id-1", target: "a.example", port: 443}]
	v2 := a.racingRuntime.liveness[vaneLivenessKey{name: "node", identity: "id-2", target: "a.example", port: 443}]
	require.True(t, v1.ok)
	require.False(t, v2.ok)
	require.Equal(t, vaneLivenessTrustMin, v1.trust, "first success must trust 30s, not 60s")
}

// A node whose only surviving reputation is the cumulative TCP loss pair used
// to be dropped on restore for lacking an EMA/profile sample, contradicting the
// "a restart must not erase a node's reputation" contract.
func TestVaneAudit202612RestoreKeepsCumulOnlyNode(t *testing.T) {
	now := time.Now()
	node := vanePersistedNode{
		Name: "n", Identity: "i",
		CumulSent: 1000, CumulRetrans: 50,
		CumulObservedAt: now.Add(-time.Minute),
	}
	state, ok, _ := restoreVaneNode(node, now)
	require.True(t, ok)
	require.NotNil(t, state)
	require.Greater(t, state.cumulSent, uint64(0))
}
