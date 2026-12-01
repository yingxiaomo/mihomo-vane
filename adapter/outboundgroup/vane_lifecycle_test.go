package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVaneQueuedPolicyActionRejectedAfterGroupClose(t *testing.T) {
	for _, targetCommit := range []bool{false, true} {
		name := "baseline"
		if targetCommit {
			name = "target"
		}
		t.Run(name, func(t *testing.T) {
			group, clock, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.NotEqual(t, plan.current, plan.challenger)
			flow := newVaneFlow(group, plan.current, metadata)
			t.Cleanup(flow.releaseActiveFlowCount)
			flow.identity, flow.nodeEpoch, flow.lowWindows = plan.identity, plan.nodeEpoch, plan.lowWindows
			sample := vaneThroughputObservation{BitsPerSecond: plan.currentBPS, TotalBytes: plan.totalBytes, Age: plan.age}
			action := flow.policyActionForPlan(plan, sample, plan.lowWindows, targetCommit)
			raw := &vaneConnTestConn{}
			conn := newVaneObservedConn(raw, clock, nil, nil).(*vaneObservedConn)
			conn.submitPolicyAction(action, false)
			require.NoError(t, group.Close())
			conn.drainPendingAbort()
			require.Zero(t, raw.closeCalls, "a closed group must leave the existing connection running")
			require.False(t, flow.policyAborted())
			group.mu.Lock()
			handoffs, hints, ledger := len(group.targetHandoffs), len(group.hints), len(group.ledger)
			cooling := group.nodeCoolingLocked(plan.current, clock.Now())
			group.mu.Unlock()
			require.Zero(t, handoffs)
			require.Zero(t, hints)
			require.Zero(t, ledger)
			require.False(t, cooling)
			require.False(t, group.racingGenerationCurrent(plan.generation))
		})
	}
}

func TestVaneSiblingPolicyActionRejectedAfterGroupClose(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	flow := newVaneFlow(group, alpha.Name(), metadata)
	t.Cleanup(flow.releaseActiveFlowCount)
	flow.lowWindows = group.flow.maxLowWindows
	flow.hasSample = true
	flow.lastSampleAt = clock.Now()
	flow.lastSample = vaneThroughputObservation{BitsPerSecond: 1_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second}
	require.True(t, flow.needsSiblingCloseLocked(clock.Now()), "the sibling would otherwise qualify for policy close")
	action := flow.siblingCloseAction(vaneReconnectPlan{targetKey: flow.targetKey, current: alpha.Name(), challenger: beta.Name()}, flow.lastSample)
	require.NoError(t, group.Close())
	require.False(t, action())
	require.False(t, flow.policyAborted())
}
