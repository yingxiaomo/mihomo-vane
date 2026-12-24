package outboundgroup

import (
	"context"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// newFixFlowGroup builds a live group with alpha (current), beta and gamma on
// the production flow thresholds.
func newFixFlowGroup(t *testing.T) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *vaneTestProxy) {
	t.Helper()
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta, gamma)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	chain01ProductionValues(t, group, 2_000_000)
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	return group, clock, alpha, beta, gamma
}

func fixFlowNodeLease(t *testing.T, group *Vane, proxy *vaneTestProxy) (string, uint64) {
	t.Helper()
	group.mu.Lock()
	group.learning.mu.Lock()
	defer func() {
		group.learning.mu.Unlock()
		group.mu.Unlock()
	}()
	state := group.ensureProxyNodeLocked(proxy, group.clock.Now())
	require.NotNil(t, state)
	return state.identity, state.epoch
}

func fixFlowFillBudget(group *Vane, budgetKey vaneFlowKey, now time.Time) {
	group.mu.Lock()
	group.budget[budgetKey] = vaneSwitchBudget{
		windowFrom: now.Add(-time.Minute),
		count:      group.flow.budgetMax,
	}
	group.mu.Unlock()
}

// F1: after a reload the retired group's flows keep feeding observe(), and a
// slow landing or no-gain settlement there used to cool the canonical node the
// successor picks from, without the learning lock. Run with -race.
func TestVaneFixFlowRetiredGroupDoesNotCoolSharedNode(t *testing.T) {
	for _, closeOld := range []bool{true, false} {
		name := "superseded"
		if closeOld {
			name = "closed"
		}
		t.Run(name, func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
			oldGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
			oldGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
			configureVaneFlowForTest(t, oldGroup, "DOMAIN-SUFFIX,googlevideo.com")
			oldDecision := oldGroup.pickDecision(context.Background(), nil, vaneTransportTCP, false, true)

			newGroup, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
			newGroup.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
			newGroup.pick(nil, vaneTransportTCP, false, true)
			require.Same(t, oldGroup.nodes[alpha.Name()], newGroup.nodes[alpha.Name()], "reload generations share the canonical node")
			t.Cleanup(func() {
				_ = oldGroup.Close()
				_ = newGroup.Close()
				dropVaneRecordedEvents(oldGroup)
				dropVaneRecordedEvents(newGroup)
			})
			if closeOld {
				require.NoError(t, oldGroup.Close())
			}

			key := vaneFlowKey{target: "googlevideo.com", port: 443}
			stateKey := vaneTargetKey{transport: vaneTransportTCP, targetScope: "googlevideo.com", port: 443}
			member := vaneMemberLease{name: alpha.Name(), identity: alpha.identity, epoch: oldDecision.nodeEpoch}
			base := clock.Now()

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 200; i++ {
					// Each round re-arms the landing marker and moves past the
					// previous penalty, so every round would write the cooldown.
					now := base.Add(time.Duration(i) * (vaneVerifyPenaltyCooldown + time.Minute))
					oldGroup.mu.Lock()
					oldGroup.ledger[key] = vaneSwitchLedger{lastSwitch: now, verifyNode: alpha.Name(), verifyAt: now}
					oldGroup.budget[key] = vaneSwitchBudget{windowFrom: now, count: 1}
					oldGroup.mu.Unlock()
					oldGroup.penalizeSlowLanding(key, alpha.Name(), now, "slow-landing", 1_000_000, vaneVerifyPenaltyLowWindows)
					oldGroup.settleTargetHandoff(&vaneHandoffToken{
						id: uint64(i + 1), targetKey: stateKey, baseline: true, previousBPS: 10_000_000,
						from: "other", to: alpha.Name(),
					}, member, vaneThroughputObservation{
						BitsPerSecond: 1_000_000, TotalBytes: 8 * 1024 * 1024, Age: 10 * time.Second, Duration: 5 * time.Second,
					})
				}
			}()
			close(start)
			for i := 0; i < 200; i++ {
				_ = newGroup.VaneDiagnostics()
				newGroup.pick(nil, vaneTransportTCP, false, true)
			}
			wg.Wait()

			newGroup.mu.Lock()
			newGroup.learning.mu.Lock()
			state := newGroup.nodes[alpha.Name()]
			cooldown, switchAway := state.cooldown, state.switchAway
			newGroup.learning.mu.Unlock()
			newGroup.mu.Unlock()
			require.True(t, cooldown.IsZero(), "the successor must not inherit a cooldown written by a retired group")
			require.Zero(t, switchAway)
			oldGroup.mu.Lock()
			oldLedger := oldGroup.ledger[key]
			oldBudget := oldGroup.budget[key]
			oldGroup.mu.Unlock()
			require.NotZero(t, oldBudget.count, "a retired group's settlement must not touch its budget either")
			require.False(t, oldLedger.lastSwitch.IsZero())
		})
	}
}

// F2: the starving / valve exemption lifts only the observation window; the
// per-target budget applies on every path.
func TestVaneFixFlowSkipCooldownStillHonorsBudget(t *testing.T) {
	t.Run("prepare", func(t *testing.T) {
		group, clock, alpha, beta, _ := newFixFlowGroup(t)
		seedChain01Traffic(t, group, beta.Name(), clock.Now(), 12_000_000)
		identity, epoch := fixFlowNodeLease(t, group, alpha)
		key := vaneFlowKey{target: "googlevideo.com", port: 443}
		host := "rr1.googlevideo.com"

		// The observation window alone is still lifted by the exemption.
		group.mu.Lock()
		group.ledger[key] = vaneSwitchLedger{lastSwitch: clock.Now()}
		group.mu.Unlock()
		_, reason := group.prepareReconnectForNodeDetailedSkipCooldown(key, host, 443, alpha.Name(), identity, epoch, 1_600_000, false)
		require.Equal(t, "switch-observing", reason)
		plan, reason := group.prepareReconnectForNodeDetailedSkipCooldown(key, host, 443, alpha.Name(), identity, epoch, 1_600_000, true)
		require.Empty(t, reason, "a starving or valve plan skips the observation window")
		require.Equal(t, beta.Name(), plan.challenger)

		group.mu.Lock()
		group.budget[budgetKeyForTarget(host, 443)] = vaneSwitchBudget{windowFrom: clock.Now().Add(-time.Minute), count: group.flow.budgetMax + vaneSwitchBudgetStarvingExtra}
		group.mu.Unlock()
		for _, skip := range []bool{false, true} {
			_, reason = group.prepareReconnectForNodeDetailedSkipCooldown(key, host, 443, alpha.Name(), identity, epoch, 1, skip)
			require.Equal(t, "target-budget", reason, "skip=%v must not bypass the budget", skip)
		}
	})

	t.Run("baseline commit", func(t *testing.T) {
		group, clock, alpha, beta, _ := newFixFlowGroup(t)
		seedChain01Traffic(t, group, beta.Name(), clock.Now(), 12_000_000)
		identity, epoch := fixFlowNodeLease(t, group, alpha)
		key := vaneFlowKey{target: "googlevideo.com", port: 443}
		plan, reason := group.prepareReconnectForNodeDetailedSkipCooldown(key, "rr1.googlevideo.com", 443, alpha.Name(), identity, epoch, 1, true)
		require.Empty(t, reason)
		require.True(t, plan.skipReconnectCooldown)

		group.mu.Lock()
		group.budget[budgetKeyForTarget("rr1.googlevideo.com", 443)] = vaneSwitchBudget{windowFrom: clock.Now().Add(-time.Minute), count: group.flow.budgetMax + vaneSwitchBudgetStarvingExtra}
		group.mu.Unlock()
		require.Equal(t, "target-budget", group.commitReconnectDetailed(plan))
		group.mu.Lock()
		budget := group.budget[budgetKeyForTarget(plan.target, plan.port)]
		group.mu.Unlock()
		require.Equal(t, group.flow.budgetMax+vaneSwitchBudgetStarvingExtra, budget.count, "a rejected commit must not consume budget past the limit")
	})

	t.Run("target commit", func(t *testing.T) {
		group, clock, _, beta, metadata := newTargetGroupForTest(t)
		plan := prepareTargetHandoffForTest(t, group, metadata, beta)
		plan.skipReconnectCooldown = true
		fixFlowFillBudget(group, budgetKeyForTarget(plan.target, plan.port), clock.Now())
		require.Equal(t, "target-budget", group.commitTargetHandoff(plan))
	})
}

// F3: a no-gain settlement lifts the observation window but keeps the budget
// count, so the budget keeps counting across no-gain landings.
func TestVaneFixFlowNoGainKeepsBudgetCount(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)
	seedChain01Traffic(t, group, beta.Name(), clock.Now(), 12_000_000)

	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := chain01Prepare(t, group, metadata, alpha, 1_600_000)
	require.Empty(t, reason)
	require.Empty(t, group.commitReconnectDetailed(plan))

	// The target host has spent its whole budget in this window.
	group.mu.Lock()
	group.budget[budgetKeyForTarget(plan.target, plan.port)] = vaneSwitchBudget{windowFrom: clock.Now(), count: group.flow.budgetMax}
	group.mu.Unlock()

	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	member := vaneMemberLease{name: plan.challenger, identity: plan.challengerIdentity, epoch: plan.challengerEpoch}
	group.settleTargetHandoff(decision.handoff, member, vaneThroughputObservation{
		BitsPerSecond: 1_500_000, TotalBytes: 8 * 1024 * 1024, Age: 30 * time.Second,
	})

	now := clock.Now()
	group.mu.Lock()
	group.pruneFlowStateLocked(now)
	after := group.ledger[key]
	afterBudget := group.budget[budgetKeyForTarget(plan.target, plan.port)]
	throttle := group.ledgerThrottleReasonLocked(key, budgetKeyForTarget(plan.target, plan.port), false, false, now)
	group.mu.Unlock()
	require.Equal(t, group.flow.budgetMax, afterBudget.count, "no-gain must keep the switch budget count")
	require.True(t, after.lastSwitch.IsZero(), "no-gain lifts the observation window")
	require.Empty(t, after.verifyNode, "the no-gain landing is already judged; its verify marker goes")
	require.Equal(t, "target-budget", throttle, "the spent budget still applies after no-gain")
}

// F4: prepare must skip a challenger whose fresh target evidence is degraded,
// exactly like every commit gate does, so the next qualified one gets its turn.
func TestVaneFixFlowPrepareSkipsDegradedTargetEvidence(t *testing.T) {
	group, clock, alpha, beta, gamma := newFixFlowGroup(t)
	now := clock.Now()
	seedChain01Traffic(t, group, beta.Name(), now, 12_000_000)
	seedChain01Traffic(t, group, gamma.Name(), now, 12_000_000)
	identity, epoch := fixFlowNodeLease(t, group, alpha)
	host := "rr1.googlevideo.com"
	key := vaneFlowKey{target: "googlevideo.com", port: 443}

	plan, reason := group.prepareReconnectForNodeDetailed(key, host, 443, alpha.Name(), identity, epoch, 1_600_000)
	require.Empty(t, reason)
	require.Equal(t, beta.Name(), plan.challenger, "beta wins the tie before it is degraded")

	group.mu.Lock()
	stateKey := group.flowStateKeyForTarget(host, 443)
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.recordTargetEvidenceLocked(stateKey, betaLease, 12_000_000, true, now)
	group.mu.Unlock()

	plan, reason = group.prepareReconnectForNodeDetailed(key, host, 443, alpha.Name(), identity, epoch, 1_600_000)
	require.Empty(t, reason)
	require.Equal(t, gamma.Name(), plan.challenger, "a degraded challenger must not shadow a qualified one")
	require.Empty(t, group.commitReconnectDetailed(plan), "the prepared challenger passes the commit gates")
}

// F5: a non-family host's hint is written under its own host key, so the
// reconnect pick must read it back under the same key and claim the handoff.
func TestVaneFixFlowNonFamilyHintIsRead(t *testing.T) {
	group, clock, alpha, beta, _ := newFixFlowGroup(t)
	seedChain01Traffic(t, group, beta.Name(), clock.Now(), 12_000_000)
	identity, epoch := fixFlowNodeLease(t, group, alpha)
	metadata := &C.Metadata{Host: "plain.example", DstPort: 443, NetWork: C.TCP}

	flow := newVaneFlow(group, alpha.Name(), metadata)
	require.NotNil(t, flow)
	t.Cleanup(flow.releaseActiveFlowCount)
	require.False(t, flow.targetScoped)
	require.Equal(t, vaneFlowKey{target: "host:plain.example", port: 443}, flow.targetKey)

	plan, reason := group.prepareReconnectForNodeDetailed(flow.targetKey, flow.target, flow.port, alpha.Name(), identity, epoch, 1_600_000)
	require.Empty(t, reason)
	require.Equal(t, beta.Name(), plan.challenger)
	require.Empty(t, group.commitReconnectDetailed(plan))

	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Same(t, beta, decision.proxy)
	require.NotNil(t, decision.handoff, "the reconnect must claim the baseline handoff the commit wrote")
	require.Equal(t, beta.Name(), decision.handoff.to)
}
