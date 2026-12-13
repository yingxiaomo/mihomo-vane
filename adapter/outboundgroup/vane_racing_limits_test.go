package outboundgroup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// RACE-ROUND-DEADLINE (Vane #255): one race round runs on a bounded context.
// When a probe never self-terminates (a silently stalled endpoint whose body
// read only ends on cancellation), the round must still return at the context
// deadline instead of holding the slot for the whole round. We pass a short
// parent deadline so the test does not wait out the production 32s bound; the
// same inheritance applies to vaneRacingRoundTimeout in production.
func TestVaneRaceRoundHonorsContextDeadline(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	// No preflight: go straight to the full probe pool so the stalled probe is
	// what bounds the round.
	group.racing.preflight = nil
	group.racingRuntime = newVaneRacingRuntime()
	probed := make(chan struct{}, 8)
	group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		select {
		case probed <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return vaneProbeResult{reason: "canceled"}
	}

	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-deadline.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	won := make(chan string, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	started := time.Now()
	group.runReconnectRace(ctx, cancel, 1, request, func(r vaneRaceResult) { won <- r.winner.name }, nil)
	elapsed := time.Since(started)

	require.Less(t, elapsed, 3*time.Second,
		"a race whose probes never self-terminate must end at the ctx deadline, not hang the slot")
	select {
	case <-probed:
	case <-time.After(time.Second):
		t.Fatal("the stalled probe must have been started")
	}
	select {
	case name := <-won:
		t.Fatalf("no winner expected when the round is canceled, got %q", name)
	default:
	}
}

// RACE-SLOW-PROBE (Vane #255): with a real httptest endpoint that sends headers
// then goes silent, the race probe must end at one read-idle window and the
// whole round must finish well under the 32s bound — the endpoint cannot drag a
// race slot to the connection deadline.
func TestVaneRaceSlowProbeEndsWithinDeadline(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		<-request.Context().Done() // header only, then silence
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "example.com"}
	endpoint, err := url.Parse(server.URL + "/slow")
	require.NoError(t, err)

	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.budgetBytesHour = 64 << 20
	group.racing.preflight = nil
	probeProxy := newVaneNetworkTestProxy("slow")
	group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		return probeVaneCapabilityWithTLSConfig(ctx, probeProxy, endpoint, limit, tlsConfig)
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-slow.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	won := make(chan string, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	started := time.Now()
	group.runReconnectRace(ctx, cancel, 2, request, func(r vaneRaceResult) { won <- r.winner.name }, nil)
	elapsed := time.Since(started)

	// Bound relative to the idle window, not a bare literal: one window is
	// the mechanism, three windows is -race headroom, and either way it
	// stays far under the 8s connection deadline this replaced.
	require.Less(t, elapsed, 3*vaneRacingProbeReadIdle,
		"a silently stalled probe must end at one read-idle window, not the 8s connection deadline")
	require.Less(t, elapsed, vaneRacingRoundTimeout)
	select {
	case name := <-won:
		t.Fatalf("a silent endpoint must not win a race, got %q", name)
	default:
	}
}

// CAPACITY-STARVE-RACE (Vane #255): after many low-throughput flows exhaust the
// auxiliary capacity-check sub-budget, a real reconnect race must still be
// funded and produce a winner instead of recording race budget-denied.
func TestVaneRaceSurvivesCapacityBudgetExhaustion(t *testing.T) {
	group, clock, _ := newVaneObservationRig(t, vaneSwitchLive)
	per := int64(vaneVerifyProbeBytes)
	// budget/divisor decides the capacity slice; 4*per leaves capacity 1*per.
	group.racing.budgetBytesHour = 4 * per
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now()}

	// Simulate repeated low windows: each flow reserves and spends a full
	// capacity check until the sub-budget is gone.
	for i := 0; i < 16; i++ {
		limits := group.reserveCapacityBudgetBytes(1, per, clock.Now())
		if len(limits) == 0 {
			break
		}
		group.settleCapacityBudget(limits[0], per)
	}
	require.Empty(t, group.reserveCapacityBudgetBytes(1, per, clock.Now()),
		"the capacity sub-budget must be exhausted for this test to mean anything")

	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 8 * float64(limit), capHit: true}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-cap-boost.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	resultCh := make(chan vaneRaceResult, 1)
	scheduled, reason := group.scheduleReconnectRace(request, func(r vaneRaceResult) { resultCh <- r })
	require.True(t, scheduled, reason)

	select {
	case result := <-resultCh:
		require.NotEmpty(t, result.winner.name, "the race must still win with the capacity budget spent")
	case <-time.After(5 * time.Second):
		t.Fatal("the race did not complete; it may have been budget-denied")
	}
	require.Zero(t, group.VaneDiagnostics().Counters.RaceNoWinner,
		"a capacity-exhausted pool must not starve the reconnect race into a no-winner")
}

// PREFLIGHT-416-STORM (Vane #255): a hostile endpoint that answers 416 to every
// Range request must not spin the preflight forever. The retry loop is bounded
// and each attempt dials a fresh connection, so the call returns a non-2xx well
// under the round timeout rather than blowing the race round past its budget.
func TestVanePreflight416StormBounded(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// 416 with no Content-Range: the probe can only guess rangeBytes/4 and
		// keeps shrinking, exercising the bounded retry loop.
		requests.Add(1)
		writer.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "example.com"}
	endpoint, err := url.Parse(server.URL + "/storm")
	require.NoError(t, err)

	started := time.Now()
	result := preflightVaneCandidateWithTLSConfig(t.Context(), newVaneNetworkTestProxy("pf"), endpoint, 64*1024, tlsConfig)
	elapsed := time.Since(started)

	require.Equal(t, "non-2xx", result.reason, "a 416 storm must end as a failed preflight, not a hang")
	// One initial request plus at most vaneRacingPreflight416MaxRetries
	// retries, whatever the starting window: dropping the retry bound lets
	// the shrinking loop run further and trips this assertion.
	require.LessOrEqual(t, int(requests.Load()), 1+vaneRacingPreflight416MaxRetries,
		"preflight 416 retries must stay bounded")
	require.Greater(t, int(requests.Load()), 1, "the 416 path must actually retry at least once")
	require.Less(t, elapsed, 6*time.Second, "bounded retries must finish far below the round timeout")
	require.Less(t, elapsed, vaneRacingRoundTimeout, "a 416 storm must not outlast one race round")
}

// PREFLIGHT-READ-IDLE (Vane #255): a preflight body that sends its header then
// goes silent must end at one read-idle window instead of holding until the
// ≤12s transfer budget. Before the per-read deadline it blocked the full
// budget.
func TestVanePreflightStalledBodyEndsWithinReadIdle(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		<-request.Context().Done() // header only, then silence
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "example.com"}
	endpoint, err := url.Parse(server.URL + "/stalled")
	require.NoError(t, err)

	started := time.Now()
	result := preflightVaneCandidateWithTLSConfig(t.Context(), newVaneNetworkTestProxy("pf-idle"), endpoint, 64*1024, tlsConfig)
	elapsed := time.Since(started)

	require.Equal(t, "read-error", result.reason, "a silently stalled preflight body must fail as a read error")
	require.Less(t, elapsed, 4*time.Second,
		"a stalled preflight body must end at one ~2s read-idle window, not the ≤12s transfer budget")
}
