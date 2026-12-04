package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func (f *vaneFlow) scheduleRace(sample vaneThroughputObservation, lowWindows int, suppressionRecorded bool) {
	f.scheduleRaceWithCooldown(sample, lowWindows, suppressionRecorded, false)
}

func TestVaneCreditStarvingRaceKeepsObservationExemption(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bps        float64
		bytes      int64
		budgetFull bool
		wantCommit bool
	}{
		{"credit-starving-above-1Mbps", 2_000_000, 4 << 20, false, true},
		{"bps-starving", 500_000, 4 << 20, false, true},
		{"credit-starving-budget-full", 2_000_000, 4 << 20, true, false},
		{"buffered-flow-still-observing", 2_000_000, 64 << 20, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			beta := newVaneTestProxy("beta", true, true)
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
			t.Cleanup(func() { _ = group.Close() })
			configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
			configureVaneSwitchForTest(t, group, vaneSwitchLive)
			group.flow.lowThroughputBPS = 5_000_000
			group.flow.demandBPS = 5_000_000
			group.flow.maxLowWindows = 4
			group.flow.minAge = 15 * time.Second
			group.flow.minBytes = 2 << 20
			group.flow.bufferGuard = 5 * time.Second
			metadata := &C.Metadata{Host: "rr-starving.googlevideo.com", DstPort: 443, NetWork: C.TCP}
			decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, "alpha", decision.proxy.Name())
			flow := newVaneFlow(group, decision.proxy.Name(), metadata)
			require.NotNil(t, flow)
			flow.identity, flow.nodeEpoch = decision.identity, decision.nodeEpoch
			t.Cleanup(flow.markClosed)
			group.mu.Lock()
			group.learning.mu.Lock()
			group.ensureProxyNodeLocked(beta, clock.Now())
			member := group.memberLeaseLocked(beta.Name(), vaneProxyPersistentIdentity(beta))
			group.learning.mu.Unlock()
			group.mu.Unlock()
			seedChain01Capability(t, group, member, 12_000_000, clock.Now())
			group.mu.Lock()
			group.ledger[flow.targetKey] = vaneSwitchLedger{lastSwitch: clock.Now().Add(-time.Second)}
			count := 1
			if tc.budgetFull {
				count = group.flow.budgetMax
			}
			group.budget[budgetKeyForTarget(metadata.Host, 443)] = vaneSwitchBudget{windowFrom: clock.Now(), count: count}
			group.mu.Unlock()
			closed := make(chan vaneConnectionCloseObservation, 1)
			conn := newVaneControlledConnWithNative(&vaneConnTestConn{}, clock, nil, nil, nil, nil, func(o vaneConnectionCloseObservation) { closed <- o }, nil, flow.markClosed)
			observed := conn.(*vaneObservedConn)
			flow.setPolicySubmitter(observed.submitPolicyAction)
			t.Cleanup(func() { _ = conn.Close() })
			sample := vaneThroughputObservation{BitsPerSecond: tc.bps, TotalBytes: tc.bytes, Age: 30 * time.Second, Delivered: true}
			for i := 0; i < 4; i++ {
				if action := flow.observe(sample); action != nil {
					flow.submitPolicyAction(action, true)
				}
			}
			if tc.wantCommit {
				select {
				case o := <-closed:
					require.True(t, o.PolicyClosed)
				case <-time.After(2 * time.Second):
					t.Fatalf("async rescue did not commit; qualified=%d observing=%d", countVaneEvents(group, "race-candidate-qualified", "capability-cache"), countVaneEvents(group, "reconnect-rejected", "switch-observing"))
				}
				require.Equal(t, 1, countVaneEvents(group, "handoff-committed", ""))
				require.Equal(t, 1, countVaneEvents(group, "race-candidate-qualified", "capability-cache"))
				group.mu.Lock()
				leases := len(group.targetHandoffs)
				group.mu.Unlock()
				require.Equal(t, 1, leases)
			} else {
				require.Zero(t, countVaneEvents(group, "handoff-committed", ""))
				require.Zero(t, countVaneEvents(group, "race-started", ""))
				reason := "switch-observing"
				if tc.budgetFull {
					reason = "target-budget"
				}
				require.Positive(t, countVaneEvents(group, "reconnect-suppressed", reason))
			}
		})
	}
}
