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

// latency-cap: nodes whose throughput-window RTT EMA exceeds vaneLatencyHardCapMs
// are not ranked, unless that would empty the pool.

func newLatencyCapGroup(t *testing.T) (*Vane, *vaneConnTestClock, *vaneTestProxy, *vaneTestProxy, *C.Metadata) {
	t.Helper()
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	metadata := &C.Metadata{Host: "rr-latency.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	return group, clock, alpha, beta, metadata
}

// seedLatencyCapNodes gives alpha a clean loss profile and beta 5%, so alpha
// wins on more than latency alone: a test that only differs in RTT would pass
// with the cap deleted.
func seedLatencyCapNodes(t *testing.T, group *Vane, clock *vaneConnTestClock, alpha, beta *vaneTestProxy,
	alphaLatency, betaLatency float64, alphaAt time.Time) {
	t.Helper()
	now := clock.Now()
	group.mu.Lock()
	defer group.mu.Unlock()
	group.learning.mu.Lock()
	defer group.learning.mu.Unlock()
	a := group.ensureProxyNodeLocked(alpha, now)
	b := group.ensureProxyNodeLocked(beta, now)
	if alphaLatency > 0 {
		a.latencyMs, a.latencySamples, a.latencyAt = alphaLatency, 10, alphaAt
	}
	b.latencyMs, b.latencySamples, b.latencyAt = betaLatency, 10, now
	// Cumulative counters are bytes (#313 PR-E 37): 2000 segments' worth.
	a.cumulSent, a.cumulRetrans, a.cumulAt = 2000*vaneTCPSegmentBytes, 0, now
	b.cumulSent, b.cumulRetrans, b.cumulAt = 2000*vaneTCPSegmentBytes, 100*vaneTCPSegmentBytes, now
}

// LATENCY-CAP-01: the slower node is dropped even though it wins on loss.
func TestVaneLatencyCapExcludesOverCap(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 600, 100, clock.Now())

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "beta", decision.proxy.Name())
	require.Equal(t, 1, countVaneEvents(group, "latency-cap-excluded", ""))
	require.EqualValues(t, 1, group.VaneDiagnostics().Counters.LatencyCapExcluded)
}

// LATENCY-CAP-02: every candidate over the cap -> fail open, slowest dropped.
func TestVaneLatencyCapFailOpenWhenAllCapped(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 600, 700, clock.Now())

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "alpha", decision.proxy.Name())
	occurrences := 0
	for _, event := range vaneRecordedEvents(group) {
		if event.Kind == "latency-cap-excluded" {
			occurrences = event.Occurrences
		}
	}
	require.Equal(t, 2, occurrences)
	require.EqualValues(t, 2, group.VaneDiagnostics().Counters.LatencyCapExcluded)
}

// LATENCY-CAP-03: a node with no latency samples is never capped.
func TestVaneLatencyCapIgnoresMissingSamples(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 0, 100, clock.Now())

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "alpha", decision.proxy.Name())
	require.Zero(t, countVaneEvents(group, "latency-cap-excluded", ""))
}

// LATENCY-CAP-04: exactly at the cap is allowed (">", not ">=").
func TestVaneLatencyCapBoundaryAllowsExactlyCap(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 500, 100, clock.Now())

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "alpha", decision.proxy.Name())
	require.Zero(t, countVaneEvents(group, "latency-cap-excluded", ""))
}

// LATENCY-CAP-05: stale samples are no evidence and never cap.
func TestVaneLatencyCapIgnoresStaleSamples(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 600, 100, clock.Now().Add(-8*24*time.Hour))

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "alpha", decision.proxy.Name())
	require.Zero(t, countVaneEvents(group, "latency-cap-excluded", ""))
}

// LATENCY-CAP-06: nobody over the cap -> normal ranking.
func TestVaneLatencyCapAllowsUnderCap(t *testing.T) {
	group, clock, alpha, beta, metadata := newLatencyCapGroup(t)
	seedLatencyCapNodes(t, group, clock, alpha, beta, 100, 200, clock.Now())

	decision := group.pickInternalDecision(context.Background(), metadata, vaneTransportTCP, false, true, false)
	require.Equal(t, "alpha", decision.proxy.Name())
	require.Zero(t, countVaneEvents(group, "latency-cap-excluded", ""))
}

// seedRaceLatency gives each proxy a fresh RTT EMA, in milliseconds.
func seedRaceLatency(group *Vane, clock *vaneConnTestClock, millis float64, proxies ...*vaneTestProxy) {
	now := clock.Now()
	group.mu.Lock()
	defer group.mu.Unlock()
	group.learning.mu.Lock()
	defer group.learning.mu.Unlock()
	for _, proxy := range proxies {
		state := group.ensureProxyNodeLocked(proxy, now)
		state.latencyMs, state.latencySamples, state.latencyAt = millis, 10, now
	}
}

// LATENCY-CAP-RACE: pick refuses a node over the cap, so the race pool must
// too. A capped node with the best proof used to win a fast path and commit a
// handoff pick would never choose. Alpha carries the flow; beta and gamma
// challenge it, and no race may spend a probe here.
func TestVaneLatencyCapRacePoolRefusesCappedChallenger(t *testing.T) {
	tests := []struct {
		name       string
		betaMS     float64
		gammaMS    float64
		capCurrent bool // the current node is capped too, so the whole pick pool is
		withTarget bool // both carry target evidence, gamma the better one
		want       string
		wantSource string
	}{
		{name: "capped node has the fastest cached proof", betaMS: 100, gammaMS: 900, want: "beta", wantSource: "capability-cache"},
		{name: "capped node has the best target evidence", betaMS: 100, gammaMS: 900, withTarget: true, want: "beta", wantSource: "target-evidence"},
		{name: "every candidate capped fails open", betaMS: 950, gammaMS: 900, capCurrent: true, want: "gamma", wantSource: "capability-cache"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			group, clock, alpha, beta, gamma := newVaneRacingEvidenceGroup(t)
			request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-cap.googlevideo.com", DstPort: 443, NetWork: C.TCP})
			// The fail-open case needs the CURRENT node capped as well: pick's
			// capFallback is over the whole pool, so an uncapped current would
			// (correctly) forbid racing to a capped challenger (#306 P2-1).
			if test.capCurrent {
				seedRaceLatency(group, clock, 950, alpha)
			}
			var probes atomic.Int32
			group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
				probes.Add(1)
				return vaneProbeResult{valid: false, reason: "early-eof"}
			}
			seedRaceLatency(group, clock, test.betaMS, beta)
			seedRaceLatency(group, clock, test.gammaMS, gamma)
			seedVaneCapability(group, clock, beta, 50_000_000)
			seedVaneCapability(group, clock, gamma, 80_000_000)
			if test.withTarget {
				group.mu.Lock()
				betaLease := group.memberLeaseLocked(beta.Name(), beta.identity)
				gammaLease := group.memberLeaseLocked(gamma.Name(), gamma.identity)
				group.mu.Unlock()
				group.recordTargetEvidence(request.targetKey, betaLease, 5_000_000, false)
				group.recordTargetEvidence(request.targetKey, gammaLease, 9_000_000, false)
			}

			resultCh := make(chan vaneRaceResult, 1)
			scheduled, reason := group.scheduleReconnectRace(request, func(result vaneRaceResult) { resultCh <- result })
			require.True(t, scheduled, reason)
			result := <-resultCh
			require.Equal(t, test.want, result.winner.name, "a node over the latency cap must not win a race pick would refuse it for")
			require.Equal(t, test.wantSource, result.source)
			require.Zero(t, probes.Load())
			waitVaneRaceIdle(t, group)
		})
	}
}
