package outboundgroup

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// FIX-MISC M1: the all-cooling fallback only recovers a challenger held back
// by the stall park alone. A node cooldown or target backoff is refused at
// commit, so such a candidate must never be probed; with nothing else left
// the race ends on the no-winner path and installs the normal suppression.
func TestVaneRaceFallbackSkipsCommitBlockedCandidates(t *testing.T) {
	t.Run("node cooldown and target backoff are not probed", func(t *testing.T) {
		group, clock, _, beta, gamma := newVaneRacingEvidenceGroup(t)
		var probes atomic.Int32
		group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
			probes.Add(1)
			return vaneProbeResult{valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap, duration: time.Second, lowerBoundBPS: 80_000_000, capHit: true}
		}
		request := newVaneStep3RaceRequest(t, group)
		group.mu.Lock()
		// beta was just switched away from: five-minute node cooldown.
		group.coolNodeLocked(beta.Name(), clock.Now().Add(vaneSwitchAwayCooldown), true)
		// gamma failed on this target: a short target backoff.
		group.recordTargetFailureLocked(request.targetKey, group.memberLeaseLocked(gamma.Name(), gamma.identity), clock.Now())
		group.mu.Unlock()

		candidates, reason := group.snapshotRaceCandidates(request)
		require.Empty(t, candidates)
		require.Equal(t, "challengers-cooling", reason)

		var winners atomic.Int32
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) { winners.Add(1) })
		require.True(t, scheduled, reason)
		waitVaneRaceIdle(t, group)
		require.Zero(t, probes.Load(), "a commit-blocked challenger must not be probed")
		require.Zero(t, winners.Load(), "a commit-blocked challenger must not win")
		require.Positive(t, group.VaneDiagnostics().Counters.RaceNoWinner)

		scheduled, reason = group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.False(t, scheduled)
		require.Equal(t, "no-winner-cooldown", reason, "the all-cooling round must install the no-winner suppression")
	})

	t.Run("a stall-parked challenger is still recovered over an earlier node cooldown", func(t *testing.T) {
		group, clock, _, beta, gamma := newVaneRacingEvidenceGroup(t)
		request := newVaneStep3RaceRequest(t, group)
		gammaMember := seedVaneCandidateEvidence(t, group, gamma, 8_000_000)
		seedVaneFailureState(t, group, request, gammaMember, func(state *vaneTargetFailureState) {
			state.suspectedStallCount, state.attemptCount = 3, 10
		})
		group.mu.Lock()
		// beta's node cooldown ends before gamma's stall park: the old
		// earliest-expiry fallback picked beta, which commit then refused.
		group.coolNodeLocked(beta.Name(), clock.Now().Add(5*time.Second), true)
		group.mu.Unlock()

		candidates, reason := group.snapshotRaceCandidates(request)
		require.Empty(t, reason)
		require.Equal(t, []string{"gamma"}, raceCandidateNames(candidates))
	})
}

// FIX-MISC M2: a capability probed while the node had no live state is stored
// under epoch 0. After the node is adopted (epoch >= 1) the race snapshot must
// still find that record instead of re-probing it for the whole TTL.
func TestVaneRaceSnapshotCapabilityZeroEpochFallback(t *testing.T) {
	t.Run("zero-epoch record is found after adoption", func(t *testing.T) {
		group, clock, _, beta, _ := newVaneRacingEvidenceGroup(t)
		request := newVaneStep3RaceRequest(t, group)
		group.mu.Lock()
		zeroLease := group.memberLeaseLocked(beta.Name(), beta.identity)
		group.mu.Unlock()
		require.Zero(t, zeroLease.epoch, "beta has never been selected")
		group.racingRuntime.mu.Lock()
		// A cached slow result: below the race bar, so a re-probe is waste.
		group.racingRuntime.capabilities[zeroLease] = vaneCapabilityRecord{lowerBoundBPS: 500_000, bytes: 4096, observedAt: clock.Now()}
		group.racingRuntime.mu.Unlock()

		group.mu.Lock()
		group.ensureProxyNodeLocked(beta, clock.Now())
		adopted := group.memberLeaseLocked(beta.Name(), beta.identity)
		group.mu.Unlock()
		require.NotZero(t, adopted.epoch)

		candidates, reason := group.snapshotRaceCandidates(request)
		require.Empty(t, reason)
		var found bool
		for _, candidate := range candidates {
			if candidate.member.name != beta.Name() {
				continue
			}
			found = true
			require.Equal(t, adopted, candidate.member)
			require.True(t, candidate.capFresh, "the epoch-0 record must count as fresh capability")
			require.InDelta(t, 500_000, candidate.capabilityBPS, 0.5)
		}
		require.True(t, found)
		for _, candidate := range group.selectRaceProbeCandidates(request.targetKey, candidates, clock.Now()) {
			require.NotEqual(t, beta.Name(), candidate.member.name, "a cached capability must not be re-probed")
		}
	})

	t.Run("exact lease wins over the zero-epoch record", func(t *testing.T) {
		group, clock, _, beta, _ := newVaneRacingEvidenceGroup(t)
		request := newVaneStep3RaceRequest(t, group)
		group.mu.Lock()
		zeroLease := group.memberLeaseLocked(beta.Name(), beta.identity)
		group.ensureProxyNodeLocked(beta, clock.Now())
		adopted := group.memberLeaseLocked(beta.Name(), beta.identity)
		group.mu.Unlock()
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[zeroLease] = vaneCapabilityRecord{lowerBoundBPS: 500_000, bytes: 4096, observedAt: clock.Now()}
		group.racingRuntime.capabilities[adopted] = vaneCapabilityRecord{lowerBoundBPS: 9_000_000, bytes: 4096, observedAt: clock.Now()}
		group.racingRuntime.mu.Unlock()

		candidates, reason := group.snapshotRaceCandidates(request)
		require.Empty(t, reason)
		for _, candidate := range candidates {
			if candidate.member.name == beta.Name() {
				require.InDelta(t, 9_000_000, candidate.capabilityBPS, 0.5)
				return
			}
		}
		t.Fatal("beta missing from the snapshot")
	})
}
