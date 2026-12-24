package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// #270 PR-C item 14/52: the unmeasured-recovery one shot is claimed, not
// spent, when the valve runs. A valve that finds no challenger releases the
// claim (and its throttle stamp); only a commit that lands spends it.
func TestVane270PRCUnmeasuredRecoveryClaimSettle(t *testing.T) {
	// No rescue challenger: the valve cannot commit, so nothing is spent.
	group, clock, _, _, _, _ := newVaneHandoffConnection(t, false)
	var flow *vaneFlow
	group.flowsMu.Lock()
	for candidate := range group.flowSet {
		flow = candidate
	}
	group.flowsMu.Unlock()
	require.NotNil(t, flow)
	require.False(t, flow.recoverUnmeasuredHandoff(clock.Now()),
		"with no challenger the valve submits nothing")
	flow.mu.Lock()
	tried, claim := flow.handoffStallTried, flow.handoffStallClaim
	flow.mu.Unlock()
	require.False(t, tried, "a valve that found no challenger must not spend the one shot")
	require.Zero(t, claim, "the claim must be released for a later tick")
	group.mu.Lock()
	_, throttled := group.valveLastRun[flow.targetStateKey]
	group.mu.Unlock()
	require.False(t, throttled, "a failed valve run must not occupy the throttle window")

	// With a rescue challenger but a submitter that only captures the
	// action, the claim is released at submit time and spent when the
	// captured action actually commits.
	group2, clock2, _, _, _, _ := newVaneHandoffConnection(t, true)
	var flow2 *vaneFlow
	group2.flowsMu.Lock()
	for candidate := range group2.flowSet {
		flow2 = candidate
	}
	group2.flowsMu.Unlock()
	require.NotNil(t, flow2)
	var queued vanePolicyAction
	flow2.setPolicySubmitter(func(action vanePolicyAction, _ bool) { queued = action })
	require.False(t, flow2.recoverUnmeasuredHandoff(clock2.Now()),
		"a captured-but-unrun action is not a submitted recovery")
	require.NotNil(t, queued)
	flow2.mu.Lock()
	tried, claim = flow2.handoffStallTried, flow2.handoffStallClaim
	flow2.mu.Unlock()
	require.False(t, tried)
	require.Zero(t, claim)
	require.True(t, queued(), "the captured recovery action commits")
	flow2.mu.Lock()
	tried = flow2.handoffStallTried
	flow2.mu.Unlock()
	require.True(t, tried, "only the landed commit spends the one shot")
}

// #270 PR-C item 15: a no-write close is unmeasured, so it returns the
// handoff claim for a bounded next attempt instead of cancelling the whole
// handoff.
func TestVane270PRCNoWriteCloseReturnsClaim(t *testing.T) {
	group, _, _, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))

	for claim := 1; claim <= vaneHandoffMaxClaims; claim++ {
		decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
		require.NotNil(t, decision.handoff, "claim %d must still be offered", claim)
		group.settleHandoffOnClose(decision.handoff, vaneConnectionCloseObservation{WrotePayload: false})
	}
	counters := group.VaneDiagnostics().Counters
	require.Zero(t, counters.HandoffCancelled, "a no-write close must not cancel the handoff")
	require.Equal(t, uint64(1), counters.HandoffInsufficient,
		"the bounded claims end as insufficient, not cancelled")
}

// #270 PR-C item 19: churn must not count our own policy closes as short
// connections, matching gray's policy-close exclusion.
func TestVane270PRCChurnIgnoresPolicyClose(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	metadata := &C.Metadata{Host: "api.example.com", DstPort: 443, NetWork: C.TCP}
	observation := vaneConnectionCloseObservation{
		WrotePayload:   true,
		PolicyClosed:   true,
		TotalReadBytes: 1,
		Age:            5 * time.Second,
	}
	for i := 0; i < vaneChurnLimit; i++ {
		group.observeChurnClose("alpha", "test:alpha", metadata, observation)
		clock.Advance(time.Second)
	}
	require.Zero(t, group.VaneDiagnostics().Counters.ChurnCandidates)
	require.Zero(t, group.VaneDiagnostics().Counters.ChurnSuspected)
	require.Equal(t, vaneChurnLimit, countVaneEvents(group, "churn-suppressed", "policy-close"))
}

// #270 PR-C item 20: stall tolerance follows the remaining buffer credit
// (cumulative bytes minus demand over the sample age), not the cumulative
// byte count alone.
func TestVane270PRCStallToleranceUsesBufferCredit(t *testing.T) {
	group, _, flow := newVaneObservationRig(t, vaneSwitchLive)
	group.flow.demandBPS = 20_000_000
	flow.mu.Lock()
	// 100 MB at 20 Mbps is 40s of playback if it all just arrived.
	flow.lastSample = vaneThroughputObservation{TotalBytes: 100 * 1000 * 1000, Age: 5 * time.Second}
	credited := flow.stallToleranceLocked()
	// The same lifetime total spread over 39s leaves ~1s of buffer.
	flow.lastSample.Age = 39 * time.Second
	spent := flow.stallToleranceLocked()
	flow.mu.Unlock()
	require.Equal(t, 35*time.Second, credited)
	require.Equal(t, vaneStallToleranceMin, spent,
		"a lifetime total already played back must not buy stall tolerance")
}

// #270 PR-C item 21: a deferred weak-handoff debt materializes before
// prepare and race ranking, not only on pick/watchdog/commit.
func TestVane270PRCWeakDebtMaterializesBeforePrepareAndRace(t *testing.T) {
	setup := func(t *testing.T) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *C.Metadata) {
		group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
		t.Cleanup(func() { _ = group.Close() })
		plan := prepareTargetHandoffForTest(t, group, metadata, beta)
		plan.weakTrigger = true
		require.Empty(t, group.commitTargetHandoff(plan))
		group.mu.Lock()
		var token *vaneHandoffToken
		for _, pending := range group.pendingHandoffs {
			token = pending.token
		}
		group.mu.Unlock()
		require.NotNil(t, token)
		group.discardTargetHandoff(token)
		group.mu.Lock()
		_, debtRecorded := group.weakHandoffDebts[vaneWeakHandoffDebtKey{name: alpha.Name(), identity: alpha.identity}]
		group.mu.Unlock()
		require.True(t, debtRecorded, "the discard records the debt without materializing it")
		return group, clock, alpha, beta, metadata
	}
	assertMaterialized := func(t *testing.T, group *Vane, clock *vaneConnTestClock, alpha *vaneTestProxy) {
		t.Helper()
		group.mu.Lock()
		_, debtLeft := group.weakHandoffDebts[vaneWeakHandoffDebtKey{name: alpha.Name(), identity: alpha.identity}]
		rest := group.nodes[alpha.Name()].cooldown.Sub(clock.Now())
		debt := group.nodes[alpha.Name()].switchAway
		group.mu.Unlock()
		require.False(t, debtLeft, "the debt must materialize before ranking")
		require.Equal(t, vaneSwitchAwayCooldown, rest)
		require.Equal(t, 1, debt)
	}

	t.Run("prepare", func(t *testing.T) {
		group, clock, alpha, beta, metadata := setup(t)
		scopeKey := group.targetScopeKey(metadata.Host, metadata.DstPort)
		_, _ = group.prepareReconnectForNodeDetailedSkipCooldown(
			scopeKey, metadata.Host, metadata.DstPort, beta.Name(), "", 0, 1_000_000, true, metadata)
		assertMaterialized(t, group, clock, alpha)
	})

	t.Run("race", func(t *testing.T) {
		group, clock, alpha, beta, metadata := setup(t)
		targetKey, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
		require.True(t, ok)
		group.mu.Lock()
		current := group.memberLeaseLocked(beta.Name(), vaneProxyPersistentIdentity(beta))
		generation := group.learningGeneration
		group.mu.Unlock()
		_, _ = group.snapshotRaceCandidates(vaneRaceRequest{
			targetKey: targetKey, target: metadata.Host, port: metadata.DstPort,
			current: current, requiredBPS: 5_000_000, generation: generation,
		})
		assertMaterialized(t, group, clock, alpha)
	})
}

// #270 PR-C item 51: a dead-path verdict ages out like other evidence
// instead of making every later synthetic trigger strong for the flow's
// whole life.
func TestVane270PRCPathDeadVerdictExpires(t *testing.T) {
	_, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	now := clock.Now()
	flow.mu.Lock()
	flow.pathDeadAt = now.Add(-time.Minute)
	flow.mu.Unlock()
	require.False(t, flow.weakTrigger(), "a fresh dead-path verdict is strong evidence")
	flow.mu.Lock()
	flow.pathDeadAt = now.Add(-vaneEvidenceMaxAge - time.Second)
	flow.mu.Unlock()
	require.True(t, flow.weakTrigger(), "an aged-out dead-path verdict must not charge in full forever")
}

// #270 PR-C item 55: synthetic stall windows book the connection's real
// cumulative bytes and real age, in both the zero-sample and sampled
// branches.
func TestVane270PRCSyntheticWindowBooksRealBytesAndAge(t *testing.T) {
	t.Run("zero-sample partial read", func(t *testing.T) {
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		now := clock.Now()
		flow.mu.Lock()
		flow.createdAt = now.Add(-3 * time.Minute)
		flow.mu.Unlock()
		flow.setLastReadFunc(func() (time.Time, int64) {
			return now.Add(-vaneLowVolumeAge - 5*time.Second), 12345
		})
		flow.observeSyntheticStall(now)
		var found bool
		for _, event := range vaneRecordedEvents(group) {
			if event.TotalBytes == 12345 && event.Age == 3*time.Minute {
				found = true
			}
		}
		require.True(t, found, "the synthetic window must carry the real byte total and age")
	})

	t.Run("sampled flow with bytes after the last sample", func(t *testing.T) {
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		now := clock.Now()
		flow.mu.Lock()
		flow.createdAt = now.Add(-5 * time.Minute)
		flow.hasSample = true
		flow.lastSample = vaneThroughputObservation{BitsPerSecond: 6_000_000, TotalBytes: 1 << 20, Age: 20 * time.Second}
		flow.lastSampleAt = now.Add(-time.Minute)
		flow.mu.Unlock()
		flow.setLastReadFunc(func() (time.Time, int64) {
			return now.Add(-50 * time.Second), 8 << 20
		})
		flow.observeSyntheticStall(now)
		var found bool
		for _, event := range vaneRecordedEvents(group) {
			if event.TotalBytes == 8<<20 && event.Age == 5*time.Minute {
				found = true
			}
		}
		require.True(t, found, "bytes after the last sample and the real age must reach the synthetic window")
	})
}

// #270 PR-C item 56: with the low line disabled (lowThroughputBPS == 0) a
// synthetic window is still a stall verdict: it must not run recovery
// bookkeeping (clearing the race token / stamping lastNonLowAt), and the
// backlog excuse must still apply to it.
func TestVane270PRCSyntheticWindowWithLowLineDisabled(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	group.flow.lowThroughputBPS = 0
	flow.mu.Lock()
	flow.raceToken = 7
	flow.mu.Unlock()
	flow.observe(vaneThroughputObservation{
		BitsPerSecond: 1, TotalBytes: 8 << 20, Age: time.Minute,
		untrusted: true, synthetic: true, silence: time.Minute,
	})
	flow.mu.Lock()
	raceToken, lastNonLowAt := flow.raceToken, flow.lastNonLowAt
	flow.mu.Unlock()
	require.Equal(t, uint64(7), raceToken, "a synthetic window must not clear the in-flight race")
	require.True(t, lastNonLowAt.IsZero(), "a synthetic window is not a fast window")

	flow.mu.Lock()
	flow.lowWindows = 2
	flow.backloggedAt = clock.Now()
	flow.mu.Unlock()
	flow.observe(vaneThroughputObservation{
		BitsPerSecond: 1, TotalBytes: 8 << 20, Age: 2 * time.Minute,
		untrusted: true, synthetic: true, silence: time.Minute,
	})
	flow.mu.Lock()
	streak := flow.lowWindows
	flow.mu.Unlock()
	require.Zero(t, streak, "the backlog excuse must still clear the streak with the low line disabled")
}
