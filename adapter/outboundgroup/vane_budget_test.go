package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// C: a starving flow (bps below vaneStarvingBPS) gets vaneSwitchBudgetStarvingExtra
// more switches before the budget brakes it — a bounded allowance, not a full skip.
func TestVaneStarvingFlowGetsExtraBudget(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	group.flow.budgetMax = 3
	group.flow.budgetWindow = 2 * time.Hour
	key := vaneFlowKey{target: "rr-starve.googlevideo.com", port: 443}
	base := clock.Now()

	group.mu.Lock()
	defer group.mu.Unlock()
	// Consume the base quota with a non-starving flow, spaced past the observe
	// window so only the budget can brake it.
	for i := 0; i < group.flow.budgetMax; i++ {
		group.noteSwitchLocked(key, key, "alpha", base.Add(time.Duration(i)*time.Minute))
	}
	at := base.Add(30 * time.Minute)
	require.Equal(t, "target-budget", group.ledgerThrottleReasonLocked(key, key, false, false, at),
		"a slow flow is braked at the base limit")
	require.Empty(t, group.ledgerThrottleReasonLocked(key, key, true, false, at),
		"a dead flow gets the extra allowance")

	for i := 0; i < vaneSwitchBudgetStarvingExtra; i++ {
		group.noteSwitchLocked(key, key, "alpha", at.Add(time.Duration(i)*time.Minute))
	}
	late := at.Add(10 * time.Minute)
	require.Equal(t, "target-budget", group.ledgerThrottleReasonLocked(key, key, true, false, late),
		"the extra allowance is bounded — a dead flow is eventually braked too")
}

// B: the switch quota is per host, so one shard spending its quota does not
// brake a sibling shard behind the same family bucket.
func TestVaneSwitchBudgetPerHostIndependent(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	group.flow.budgetMax = 2
	group.flow.budgetWindow = time.Hour
	bucket := vaneFlowKey{target: "googlevideo.com", port: 443}
	hostA := budgetKeyForTarget("rr-a.googlevideo.com", 443)
	hostB := budgetKeyForTarget("rr-b.googlevideo.com", 443)
	base := clock.Now()

	group.mu.Lock()
	defer group.mu.Unlock()
	group.noteSwitchLocked(bucket, hostA, "alpha", base.Add(-time.Minute))
	group.noteSwitchLocked(bucket, hostA, "alpha", base.Add(-time.Minute))
	at := base.Add(30 * time.Minute)
	require.Equal(t, "target-budget", group.ledgerThrottleReasonLocked(bucket, hostA, false, false, at),
		"host A spent its quota")
	require.Empty(t, group.ledgerThrottleReasonLocked(bucket, hostB, false, false, at),
		"host B keeps its own quota")
}
