package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// Target-level guard records as the settlement path leaves them: a member that
// stalled in half of ten settled attempts, and one whose smoothed loss is 20%.
var (
	vaneGuardStallFrequent = vaneTargetFailureState{attemptCount: 10, suspectedStallCount: 5}
	vaneGuardLossDegraded  = vaneTargetFailureState{lossEMA: 0.2, lossSamples: 4}
)

func seedVaneTargetGuardForTest(t *testing.T, group *Vane, key vaneTargetKey, name, identity string, state vaneTargetFailureState) {
	t.Helper()
	now := group.clock.Now()
	if state.lastObservedAt.IsZero() {
		state.lastObservedAt = now
	}
	require.True(t, state.stallFrequent(now) || state.lossDegraded(now), "seed must trip a guard")
	group.mu.Lock()
	defer group.mu.Unlock()
	member := group.memberLeaseLocked(name, identity)
	group.targetFailures[vaneTargetFailureKey{target: key, member: member}] = state
}

// TARGET-GUARDS: the baseline (knownGood) path applies the race's target-level
// loss and stall guards in prepare, so a guarded candidate never reaches the
// direct commit.
func TestVaneBaselinePrepareHonorsTargetGuards(t *testing.T) {
	type evidence int
	const (
		nodeTraffic evidence = iota
		capabilityOnly
	)
	newGuardGroup := func(t *testing.T, kind evidence) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *C.Metadata, string, uint64) {
		t.Helper()
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		alpha.identity = "alpha"
		alpha.delay = 20
		beta := newVaneTestProxy("beta", true, true)
		beta.identity = "beta"
		beta.delay = 10
		gamma := newVaneTestProxy("gamma", true, true)
		gamma.identity = "gamma"
		gamma.delay = 30
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
		t.Cleanup(func() { _ = group.Close() })
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		metadata := &C.Metadata{Host: "rr-guard.googlevideo.com", DstPort: 443, NetWork: C.TCP}
		require.Equal(t, "alpha", group.pick(metadata, vaneTransportTCP, false, true).Name())
		for _, challenger := range []*vaneTestProxy{beta, gamma} {
			switch kind {
			case nodeTraffic:
				seedChain01Traffic(t, group, challenger.Name(), clock.Now(), 5_000_000)
			case capabilityOnly:
				// Without real traffic both rank on what admitted them: beta's
				// probe is the faster one, so it wins unless a guard drops it.
				bps := 6_000_000.0
				if challenger == beta {
					bps = 8_000_000
				}
				group.mu.Lock()
				group.learning.mu.Lock()
				group.ensureNodeLocked(challenger.Name(), clock.Now())
				member := group.memberLeaseLocked(challenger.Name(), challenger.identity)
				group.learning.mu.Unlock()
				group.mu.Unlock()
				seedChain01Capability(t, group, member, bps, clock.Now())
			}
		}
		group.mu.Lock()
		state := group.nodes["alpha"]
		identity, epoch := state.identity, state.epoch
		group.mu.Unlock()
		return group, clock, beta, gamma, metadata, identity, epoch
	}
	prepare := func(group *Vane, metadata *C.Metadata, identity string, epoch uint64) (vaneReconnectPlan, string) {
		key := group.targetScopeKey(metadata.Host, metadata.DstPort)
		return group.prepareReconnectForNodeDetailed(key, metadata.Host, metadata.DstPort, "alpha", identity, epoch, 2_000_000)
	}

	t.Run("control: the baseline picks beta when no guard trips", func(t *testing.T) {
		for _, kind := range []evidence{nodeTraffic, capabilityOnly} {
			group, _, _, _, metadata, identity, epoch := newGuardGroup(t, kind)
			plan, reason := prepare(group, metadata, identity, epoch)
			require.Empty(t, reason)
			require.Equal(t, "beta", plan.challenger)
			require.Equal(t, kind == nodeTraffic, plan.knownGood)
		}
	})

	t.Run("a frequent staller cannot become knownGood; the idle one is picked", func(t *testing.T) {
		group, _, beta, _, metadata, identity, epoch := newGuardGroup(t, nodeTraffic)
		seedVaneTargetGuardForTest(t, group, group.flowStateKeyForTarget(metadata.Host, metadata.DstPort), beta.Name(), beta.identity, vaneGuardStallFrequent)
		plan, reason := prepare(group, metadata, identity, epoch)
		require.Empty(t, reason)
		require.Equal(t, "gamma", plan.challenger)
		require.True(t, plan.knownGood)
	})

	t.Run("only frequent stallers left means no baseline plan", func(t *testing.T) {
		group, _, beta, gamma, metadata, identity, epoch := newGuardGroup(t, nodeTraffic)
		stateKey := group.flowStateKeyForTarget(metadata.Host, metadata.DstPort)
		seedVaneTargetGuardForTest(t, group, stateKey, beta.Name(), beta.identity, vaneGuardStallFrequent)
		seedVaneTargetGuardForTest(t, group, stateKey, gamma.Name(), gamma.identity, vaneGuardStallFrequent)
		plan, reason := prepare(group, metadata, identity, epoch)
		require.Equal(t, "no-evidence-candidate", reason, "observe races on this reason")
		require.False(t, plan.knownGood)
	})

	t.Run("a lossy member with node-level evidence only is skipped", func(t *testing.T) {
		group, _, beta, _, metadata, identity, epoch := newGuardGroup(t, nodeTraffic)
		seedVaneTargetGuardForTest(t, group, group.flowStateKeyForTarget(metadata.Host, metadata.DstPort), beta.Name(), beta.identity, vaneGuardLossDegraded)
		plan, reason := prepare(group, metadata, identity, epoch)
		require.Empty(t, reason)
		require.Equal(t, "gamma", plan.challenger)
		require.True(t, plan.knownGood)
	})

	t.Run("a lossy member with capability evidence only is skipped", func(t *testing.T) {
		group, _, beta, _, metadata, identity, epoch := newGuardGroup(t, capabilityOnly)
		seedVaneTargetGuardForTest(t, group, group.flowStateKeyForTarget(metadata.Host, metadata.DstPort), beta.Name(), beta.identity, vaneGuardLossDegraded)
		plan, reason := prepare(group, metadata, identity, epoch)
		require.Empty(t, reason)
		require.Equal(t, "gamma", plan.challenger)
	})

	t.Run("a lossy member with fresh target traffic above the bar stays knownGood", func(t *testing.T) {
		group, clock, beta, _, metadata, identity, epoch := newGuardGroup(t, nodeTraffic)
		stateKey := group.flowStateKeyForTarget(metadata.Host, metadata.DstPort)
		seedVaneTargetGuardForTest(t, group, stateKey, beta.Name(), beta.identity, vaneGuardLossDegraded)
		group.mu.Lock()
		member := group.memberLeaseLocked(beta.Name(), beta.identity)
		group.recordTargetEvidenceLocked(stateKey, member, 8_000_000, false, clock.Now())
		group.mu.Unlock()
		plan, reason := prepare(group, metadata, identity, epoch)
		require.Empty(t, reason)
		require.Equal(t, "beta", plan.challenger, "real traffic for this target already cleared the bar under the measured loss")
		require.True(t, plan.knownGood)
	})
}

// TARGET-GUARDS: a skipped baseline candidate must leave the flow on the race
// path (large flow) or the small-flow suppression, never commit it directly.
func TestVaneBaselineGuardSkipFallsThroughToRace(t *testing.T) {
	type guard int
	const (
		noGuard guard = iota
		stallGuard
		lossGuard
	)
	setup := func(t *testing.T, g guard) (*Vane, *vaneFlow) {
		t.Helper()
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		dropVaneRecordedEvents(group)
		t.Cleanup(func() { dropVaneRecordedEvents(group) })
		other := "beta"
		if flow.candidate == "beta" {
			other = "alpha"
		}
		identity := ""
		for _, proxy := range group.GetProxies(false) {
			if proxy.Name() == other {
				identity = vaneProxyPersistentIdentity(proxy)
			}
		}
		require.NotEmpty(t, identity)
		// Fresh node-level traffic makes the other member a knownGood baseline.
		seedChain01Traffic(t, group, other, clock.Now(), 6_000_000)
		switch g {
		case stallGuard:
			seedVaneTargetGuardForTest(t, group, flow.targetStateKey, other, identity, vaneGuardStallFrequent)
		case lossGuard:
			seedVaneTargetGuardForTest(t, group, flow.targetStateKey, other, identity, vaneGuardLossDegraded)
		}
		return group, flow
	}

	cases := []struct {
		name       string
		guard      guard
		wantRace   bool
		wantCommit bool
	}{
		{name: "control commits the knownGood baseline", guard: noGuard, wantCommit: true},
		{name: "frequent staller goes to the race", guard: stallGuard, wantRace: true},
		{name: "lossy member without target traffic goes to the race", guard: lossGuard, wantRace: true},
	}
	for _, tc := range cases {
		t.Run("large flow/"+tc.name, func(t *testing.T) {
			group, flow := setup(t, tc.guard)
			var action vanePolicyAction
			for i := 0; i < 3 && action == nil; i++ {
				action = flow.observe(vaneObservationLowSample())
			}
			require.Equal(t, tc.wantCommit, action != nil, "baseline commit")
			require.Equal(t, tc.wantRace, countVaneEvents(group, "race-scheduled", "") == 1, "race scheduled")
		})
	}

	t.Run("small flow/control rescues onto the ranked challenger", func(t *testing.T) {
		group, flow := setup(t, noGuard)
		require.NotNil(t, observeStalledSmallFlowForTest(flow))
		require.Zero(t, countVaneEvents(group, "reconnect-suppressed", "small-flow-no-known-good"))
	})
	for name, g := range map[string]guard{"frequent staller": stallGuard, "lossy member": lossGuard} {
		t.Run("small flow/"+name+" is not rescued onto", func(t *testing.T) {
			group, flow := setup(t, g)
			require.Nil(t, observeStalledSmallFlowForTest(flow))
			require.Equal(t, 1, countVaneEvents(group, "reconnect-suppressed", "small-flow-no-known-good"))
		})
	}
}

// observeStalledSmallFlowForTest feeds one watchdog window for a target-scoped
// flow that read 512 KiB and then stayed silent past the small-flow line.
func observeStalledSmallFlowForTest(flow *vaneFlow) vanePolicyAction {
	flow.mu.Lock()
	flow.targetScoped = true
	flow.mu.Unlock()
	silence := vaneLowVolumeAge + time.Second
	return flow.observe(vaneThroughputObservation{
		BitsPerSecond: 1,
		synthetic:     true,
		untrusted:     true,
		silence:       silence,
		TotalBytes:    512 * 1024,
		Age:           silence,
	})
}
