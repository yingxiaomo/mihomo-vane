package outboundgroup

// TARGET-CAP-RANK: a node that a real-traffic settlement proved to deliver
// ~300 kbps must not outrank a node the probe cleared. Before the pick
// scoring wire-up the settlement record was record-only, so a
// streaming-throttled node (probe/latency/loss all healthy, media throughput
// ~0) kept its probe-inflated score and stayed first.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVaneTargetCapDemotesPickScore(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)

	// Make beta the committed challenger, then settle one real window at
	// 300 kbps — the streaming risk-control signature: the probe still runs
	// fine, the media flow collapses.
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	require.Equal(t, beta.Name(), decision.handoff.to)
	require.True(t, group.settleTargetHandoff(decision.handoff, decision.handoff.toLease, vaneThroughputObservation{
		BitsPerSecond: 300_000,
		TotalBytes:    4 * 1024 * 1024,
		Age:           20 * time.Second,
	}), "a 4 MB window at 300 kbps must settle and record the capability sample")

	// The probe still sees beta as fast: exactly the evidence gap this fix
	// closes. Seeded at the same moment as the settle (T0), so the cap
	// record is not older than the probe and must win.
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, betaLease, 50_000_000, clock.Now())

	// The no-gain settlement rested beta for five minutes; step past that
	// rest but stay inside the ten-minute evidence TTL.
	clock.Advance(5*time.Minute + time.Second)

	picked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, alpha.Name(), picked.proxy.Name(),
		"a node settled at 300 kbps must not rank above a probe-clean node")
}

// CONTROL: without any cap record, the probe alone picks beta — the cap
// record (not some other dimension) is what flips the ranking in the test
// above.
func TestVaneTargetCapControlProbeOnlyPicksBeta(t *testing.T) {
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)

	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, betaLease, 50_000_000, clock.Now())

	picked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, beta.Name(), picked.proxy.Name(),
		"with no settlement record the fresh probe must rank beta first")
}

// FRESHNESS-DEMOTED (#231): a probe that real traffic demoted is no probe
// evidence at all, so it must not veto the older per-target cap record the
// way a fresh healthy probe does. Same setup as the freshness test above,
// except the 50 Mbps probe is demoted by a 400 kbps real-traffic window
// before the pick: the 300 kbps cap from T0 must win and alpha must rank
// first. Without the fix the demoted probe still counts as "fresher
// evidence", the cap is dropped, and beta keeps its learned score.
func TestVaneTargetCapDemotedProbeDoesNotVetoCap(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)

	// Settle beta at 300 kbps at T0.
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	require.Equal(t, beta.Name(), decision.handoff.to)
	require.True(t, group.settleTargetHandoff(decision.handoff, decision.handoff.toLease, vaneThroughputObservation{
		BitsPerSecond: 300_000,
		TotalBytes:    4 * 1024 * 1024,
		Age:           20 * time.Second,
	}))

	// Four minutes later the racing probe re-measures beta at 50 Mbps —
	// then real traffic comes in at 400 kbps, far below the probe claim,
	// and demotes the probe. The demotion keeps the probe's observedAt, so
	// a freshness comparison that ignores the demoted flag still reads it
	// as newer than the T0 cap.
	clock.Advance(4 * time.Minute)
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, betaLease, 50_000_000, clock.Now())
	group.demoteProbeCapabilityLease(betaLease, 400_000, clock.Now())

	// Step past the no-gain rest; the cap record (T0) is the only live
	// evidence left, so it must drag beta below alpha.
	clock.Advance(time.Minute + time.Second)
	picked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, alpha.Name(), picked.proxy.Name(),
		"a demoted probe must not veto the older per-target cap record")
}

// FRESHNESS: a cap record older than the node's latest probe must not
// overwrite that probe — 10 seconds of fresh probe evidence (50 Mbps, capHit
// lower bound) outweighs a settlement from four minutes ago (300 kbps), which
// may just have been a paused player draining a 2 MB window. Without the
// freshness gate the cap would bench a healthy node for the rest of its TTL.
func TestVaneTargetCapDoesNotOverrideFresherProbe(t *testing.T) {
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	chain01ProductionValues(t, group, 2_000_000)

	// Settle beta at 300 kbps at T0.
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, decision.handoff)
	require.Equal(t, beta.Name(), decision.handoff.to)
	require.True(t, group.settleTargetHandoff(decision.handoff, decision.handoff.toLease, vaneThroughputObservation{
		BitsPerSecond: 300_000,
		TotalBytes:    4 * 1024 * 1024,
		Age:           20 * time.Second,
	}))

	// Four minutes later the racing probe re-measures beta at 50 Mbps —
	// fresher evidence, and a capHit lower bound that a paused player may
	// have voted down.
	clock.Advance(4 * time.Minute)
	group.mu.Lock()
	betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, betaLease, 50_000_000, clock.Now())

	// Step past the no-gain rest; the probe (T0+4m) is newer than the cap
	// record (T0), so the cap must not override it.
	clock.Advance(time.Minute + time.Second)
	picked := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, picked.proxy)
	require.Equal(t, beta.Name(), picked.proxy.Name(),
		"fresher probe evidence must beat an older settlement record: without the freshness gate the 300 kbps cap from four minutes ago would bench beta for the rest of its TTL")
}
