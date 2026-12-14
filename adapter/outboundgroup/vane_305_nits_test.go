package outboundgroup

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// #305 review nit: the race prefilter read node cooling by display name only,
// so a cooldown recorded on the incarnation a provider rebind replaced still
// parked the new endpoint out of the race pool (up to the slow cooldown).
func TestVaneRaceSnapshotCoolingIdentityGate(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	beta.identity = "beta-old"
	group, provider := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	request := newVaneStep3RaceRequest(t, group)

	group.mu.Lock()
	group.learning.mu.Lock()
	group.coolNodeLocked(beta.Name(), clock.Now().Add(time.Minute), true)
	group.learning.mu.Unlock()
	group.mu.Unlock()

	newBeta := newVaneTestProxy("beta", true, true)
	newBeta.identity = "beta-new"
	provider.setProxies(alpha, newBeta)

	candidates, reason := group.snapshotRaceCandidates(request)
	require.Empty(t, reason)
	var found bool
	for _, candidate := range candidates {
		if candidate.member.name != beta.Name() {
			continue
		}
		found = true
		require.Equal(t, "beta-new", candidate.member.identity)
		require.False(t, candidate.commitBlocked, "the old incarnation's cooldown must not block the new candidate")
		require.True(t, candidate.blockUntil.IsZero(), "the old incarnation's cooldown must not set blockUntil")
	}
	require.True(t, found, "the rebound beta must remain in the race snapshot")
}

// #305 review nit: lastExplored was read by display name only, so a rebind
// inherited the old incarnation's exploration ordinal (a tie-break only).
func TestVaneExplorationLastExploredIdentityGate(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta, gamma)
	enableVaneExplorationForTest(group, 1)
	now := clock.Now()
	metadata := vaneExplorationMetadata("example.com", C.TCP)

	group.mu.Lock()
	group.nodeControls[beta.Name()] = &vaneNodeControlState{
		identity:     "beta-old",
		lastExplored: [vaneExplorationScopeCount]uint64{99},
	}
	group.mu.Unlock()

	ranked := []vaneRankedProxy{
		{vaneCandidateScore: vaneCandidateScore{name: alpha.Name(), scoreMicros: 5_000_000}, proxy: alpha, identity: alpha.identity, evidenceCoverageMicros: 100},
		{vaneCandidateScore: vaneCandidateScore{name: beta.Name(), scoreMicros: 5_000_000}, proxy: beta, identity: beta.identity, evidenceCoverageMicros: 100},
		{vaneCandidateScore: vaneCandidateScore{name: gamma.Name(), scoreMicros: 5_000_000}, proxy: gamma, identity: gamma.identity, evidenceCoverageMicros: 100},
	}
	anchor := vaneAnchor{name: alpha.Name()}
	sel := group.maybeSelectExplorationLocked(metadata, vaneTransportTCP, now, "example.com", 443, ranked, ranked[0], anchor, false, true)
	require.NotNil(t, sel)
	require.Equal(t, beta.Name(), sel.toCandidate,
		"the stale ordinal belongs to the old incarnation and must not steer the tie-break")
}
