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
	// closes. Seeded after the settle so the first pick above still starts
	// from alpha.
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
