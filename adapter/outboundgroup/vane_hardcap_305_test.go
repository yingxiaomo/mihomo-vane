package outboundgroup

// PR #305 review regressions:
//   - RACE-PLAN-METADATA: the race path builds its own vaneReconnectPlan, so it
//     must carry the flow's dial metadata or commitTargetHandoff's hash-pin
//     check cannot match PROCESS / IN-NAME / IN-USER / SRC rules.
//   - NODE-CONTROL-IDENTITY: prepare/commit read nodeControls by name, so a
//     same-name provider rebind handed the new endpoint the old endpoint's
//     throughput evidence and admitted it as knownGood.

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

// installVaneProcessHashRuleSet installs a classical RULE-SET whose only rule
// matches on dial metadata (PROCESS-NAME). A domain-only rule set cannot tell
// a metadata-carrying plan from one whose metadata was dropped, because the
// target/port fallback synthesizes the host anyway.
func installVaneProcessHashRuleSet(t *testing.T, name, process string) {
	t.Helper()
	oldProviders := tunnel.RuleProviders()
	oldRules := tunnel.Rules()
	provider := RP.NewRuleSetProvider(name, P.Classical, P.YamlRule, 0, nil, []string{"PROCESS-NAME," + process}, nil, rules.ParseRule)
	tunnel.UpdateRules(nil, nil, map[string]P.RuleProvider{name: provider})
	t.Cleanup(func() { tunnel.UpdateRules(oldRules, nil, oldProviders) })
}

// RACE-PLAN-METADATA-01 pins the race plan construction point itself: the plan
// the race callback hands to commitTargetHandoff must carry the flow's dial
// metadata (same pointer, not a copy of the target/port fallback) and the
// race's hard-capped verdict.
func TestVaneRaceReconnectPlanCarriesFlowMetadata(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close() })
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")

	metadata := &C.Metadata{Host: "rr-race-plan.googlevideo.com", DstPort: 443, NetWork: C.TCP, Process: "chrome.exe"}
	flow := newVaneFlow(group, alpha.Name(), metadata)
	require.NotNil(t, flow)
	flow.identity = alpha.identity
	t.Cleanup(flow.markClosed)

	sample := vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 4 << 20, Age: 30 * time.Second, Delivered: true}
	result := vaneRaceResult{
		request:       vaneRaceRequest{generation: group.learningGeneration, current: vaneMemberLease{name: alpha.Name(), identity: alpha.identity}},
		taskID:        7,
		winner:        vaneMemberLease{name: beta.Name(), identity: beta.identity},
		lowerBoundBPS: 12_000_000,
		source:        "capability-cache",
		hardCapped:    true,
	}

	plan := flow.raceReconnectPlan(result, sample, 4, true)
	require.Same(t, flow.metadata, plan.metadata,
		"the race plan must carry the flow's dial metadata: commitTargetHandoff matches PROCESS / IN-NAME / IN-USER / SRC rules on plan.metadata")
	require.True(t, plan.capFallback, "the race's hard-capped verdict must ride the plan")
	require.Equal(t, alpha.Name(), plan.current)
	require.Equal(t, alpha.identity, plan.identity)
	require.Equal(t, beta.Name(), plan.challenger)
	require.Equal(t, beta.identity, plan.challengerIdentity)
	require.Equal(t, 4, plan.lowWindows)
	require.True(t, plan.skipReconnectCooldown)

	result.hardCapped = false
	require.False(t, flow.raceReconnectPlan(result, sample, 4, false).capFallback)
}

// RACE-PLAN-METADATA-02 feeds the plan the race constructor builds into
// commitTargetHandoff with a PROCESS-only pin: the commit must refuse with
// "hash-pinned". With plan.metadata dropped the pin check synthesizes
// target/port metadata, the PROCESS rule never matches, and the same commit
// goes through — so this asserts the construction point, not commit alone.
func TestVaneRacePlanReachesCommitTargetHandoffHashPin(t *testing.T) {
	newFixture := func(t *testing.T) (*Vane, vaneReconnectPlan) {
		t.Helper()
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		beta := newVaneTestProxy("beta", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
		t.Cleanup(func() { _ = group.Close() })
		t.Cleanup(func() { dropVaneRecordedEvents(group) })
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)

		const providerName = "vane-race-pin-process"
		installVaneProcessHashRuleSet(t, providerName, "chrome.exe")
		group.hashRules = []vaneFamilyRule{{kind: vaneRuleRuleSet, value: providerName}}

		metadata := &C.Metadata{Host: "rr-race-pin.googlevideo.com", DstPort: 443, NetWork: C.TCP, Process: "chrome.exe"}
		decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
		require.NotNil(t, decision.proxy, "the PROCESS rule set must pin one member")
		current := decision.proxy
		challenger := beta
		if current.Name() == beta.Name() {
			challenger = alpha
		}
		require.NotEqual(t, current.Name(), challenger.Name())

		flow := newVaneFlow(group, current.Name(), metadata)
		require.NotNil(t, flow)
		flow.identity, flow.nodeEpoch = decision.identity, decision.nodeEpoch
		t.Cleanup(flow.markClosed)

		group.mu.Lock()
		group.learning.mu.Lock()
		challengerState := group.ensureProxyNodeLocked(challenger, clock.Now())
		generation := group.learningGeneration
		group.learning.mu.Unlock()
		group.mu.Unlock()
		require.NotNil(t, challengerState)

		sample := vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 4 << 20, Age: 30 * time.Second, Delivered: true}
		result := vaneRaceResult{
			request: vaneRaceRequest{generation: generation, current: vaneMemberLease{name: current.Name(), identity: decision.identity}},
			taskID:  9,
			winner:  vaneMemberLease{name: challenger.Name(), identity: vaneProxyPersistentIdentity(challenger), epoch: challengerState.epoch},
			source:  "capability-cache",
		}
		return group, flow.raceReconnectPlan(result, sample, 4, false)
	}

	t.Run("carried metadata matches the PROCESS pin", func(t *testing.T) {
		group, plan := newFixture(t)
		require.NotNil(t, plan.metadata)
		require.Equal(t, "hash-pinned", group.commitTargetHandoff(plan),
			"the race plan's metadata must let commitTargetHandoff's hash-pin check match the PROCESS rule")
	})
	t.Run("nil metadata cannot match the PROCESS pin", func(t *testing.T) {
		group, plan := newFixture(t)
		plan.metadata = nil
		require.NotEqual(t, "hash-pinned", group.commitTargetHandoff(plan),
			"control: without metadata the PROCESS rule cannot match, which is exactly what carrying it prevents")
	})
}

// NODE-CONTROL-IDENTITY-05: a cooldown recorded on the incarnation a provider
// rebind replaced must not park the new endpoint at the commit-side gates.
func TestVaneNodeCoolingRequiresIdentity(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.identity = "alpha-old"
	group, provider := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	t.Cleanup(func() { _ = group.Close() })
	now := clock.Now()

	group.mu.Lock()
	group.learning.mu.Lock()
	group.coolNodeLocked(alpha.Name(), now.Add(time.Minute), true)
	oldCooling := group.nodeCoolingForIdentityLocked(alpha.Name(), "alpha-old", now)
	nameWideCooling := group.nodeCoolingForIdentityLocked(alpha.Name(), "", now)
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.True(t, oldCooling)
	require.True(t, nameWideCooling, "an empty identity keeps the name-wide read")

	newAlpha := newVaneTestProxy("alpha", true, true)
	newAlpha.identity = "alpha-new"
	provider.setProxies(newAlpha)

	group.mu.Lock()
	newIdentityCooling := group.nodeCoolingForIdentityLocked(alpha.Name(), "alpha-new", now)
	group.mu.Unlock()
	require.False(t, newIdentityCooling, "the replaced incarnation's cooldown must not park the new one")
}

// NODE-CONTROL-IDENTITY-04: single challenger, no beta to mask the admission.
// alpha-old seeds fresh throughput evidence; the same name rebinds to
// alpha-new; prepare must not admit the new identity as knownGood, because the
// evidence belongs to the old endpoint.
func TestVanePrepareReconnectRejectsReboundThroughputEvidence(t *testing.T) {
	clock := newVaneConnTestClock()
	cur := newVaneTestProxy("cur", true, true)
	alpha := newVaneTestProxy("alpha", true, true)
	alpha.identity = "alpha-old"
	alpha.delay = 20
	group, provider := newVaneGroupForTest(clock, 10, time.Hour, cur, alpha)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	metadata := &C.Metadata{Host: "rr-rebind-solo.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	key := group.targetScopeKey(metadata.Host, metadata.DstPort)

	now := clock.Now()
	for i := 0; i < 3; i++ {
		group.observeThroughput(alpha.Name(), vaneTransportTCP, now, 50_000_000)
	}
	seedVaneHardCapThroughput(group, alpha.Name(), 50_000_000)
	seedVaneHardCapLatency(t, group, alpha, 80, 10)

	plan, reason := group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Empty(t, reason)
	require.Equal(t, alpha.Name(), plan.challenger, "the old identity's evidence is admissible before the rebind")
	require.True(t, plan.knownGood, "control: fresh throughput above demand admits the old identity as knownGood")

	newAlpha := newVaneTestProxy("alpha", true, true)
	newAlpha.identity = "alpha-new"
	newAlpha.delay = 20
	provider.setProxies(cur, newAlpha)

	plan, reason = group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, cur.Name(), "", 0, 2_000_000)
	require.Equal(t, "no-evidence-candidate", reason,
		"the rebound identity has no evidence of its own; the old identity's throughput must not admit it")
	require.Empty(t, plan.challenger)
	require.False(t, plan.knownGood)
}
