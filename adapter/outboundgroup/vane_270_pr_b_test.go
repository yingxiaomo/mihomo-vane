package outboundgroup

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 17: the newest queued plan replaces the older one instead of being
// silently discarded.
func TestVanePendingActionNewestWins(t *testing.T) {
	clock := newVaneConnTestClock()
	conn := newVaneObservedConn(&vaneConnTestConn{}, clock, nil, nil).(*vaneObservedConn)
	ran := ""
	conn.submitPolicyAction(func() bool { ran = "old"; return false }, false)
	conn.submitPolicyAction(func() bool { ran = "new"; return false }, false)
	conn.drainPendingAbort()
	require.Equal(t, "new", ran)
}

// 54: a queued action older than the TTL is dropped, not executed stale.
func TestVanePendingActionStaleDropped(t *testing.T) {
	clock := newVaneConnTestClock()
	conn := newVaneObservedConn(&vaneConnTestConn{}, clock, nil, nil).(*vaneObservedConn)
	ran := false
	conn.submitPolicyAction(func() bool { ran = true; return false }, false)
	clock.Advance(vanePendingActionTTL + time.Second)
	conn.drainPendingAbort()
	require.False(t, ran)
	require.Nil(t, conn.pendingAction)
}

// 16: a handoff registration that first starts the watchdog must publish
// watchdogDone so Close can wait for the ticker.
func TestVaneRegisterHandoffPublishesWatchdogDone(t *testing.T) {
	group, _, _, _, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	token := &vaneHandoffToken{id: 4242, targetKey: vaneTargetKey{targetScope: metadata.Host, port: metadata.DstPort}}
	group.mu.Lock()
	group.registerHandoffLocked(token, group.clock.Now().Add(vaneHandoffTTL), false)
	group.mu.Unlock()
	group.watchdogMu.Lock()
	done := group.watchdogDone
	group.watchdogMu.Unlock()
	require.NotNil(t, done, "watchdog started via registerHandoff must publish its exit channel")
}

// 18: the goroutine panic guard recovers instead of crashing.
func TestVaneRecoverGoroutine(t *testing.T) {
	require.NotPanics(t, func() {
		defer vaneRecoverGoroutine("test")
		panic("boom")
	})
}

// 89: markClosed cannot interleave between the policy action's recheck
// and its commit; the commit is serialized against the close.
func TestVanePolicyCommitSerializedAgainstMarkClosed(t *testing.T) {
	group, _, _, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	flow := newVaneFlow(group, plan.current, metadata)
	t.Cleanup(flow.releaseActiveFlowCount)
	flow.identity, flow.nodeEpoch, flow.lowWindows = plan.identity, plan.nodeEpoch, plan.lowWindows
	sample := vaneThroughputObservation{BitsPerSecond: plan.currentBPS, TotalBytes: plan.totalBytes, Age: plan.age}
	action := flow.policyActionForPlan(plan, sample, plan.lowWindows, true)

	// Block the commit on group.mu; the action passes its top rechecks and
	// parks inside commit while holding flow.mu.
	group.mu.Lock()
	actionDone := make(chan bool, 1)
	go func() { actionDone <- action() }()
	time.Sleep(100 * time.Millisecond)
	var closedMarked atomic.Bool
	go func() {
		flow.markClosed()
		closedMarked.Store(true)
	}()
	time.Sleep(100 * time.Millisecond)
	require.False(t, closedMarked.Load(), "markClosed must wait for the in-flight commit")
	group.mu.Unlock()
	require.True(t, <-actionDone)
	require.Eventually(t, closedMarked.Load, time.Second, time.Millisecond)
}
