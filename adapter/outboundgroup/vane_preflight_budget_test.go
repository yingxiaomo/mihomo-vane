package outboundgroup

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// PREFLIGHT-CLAMP-01: the Range window is clamped to what the endpoint
// advertises. An endpoint with no bytes parameter keeps the default window,
// and a broken parameter must not silently produce a window the endpoint
// cannot serve.
func TestVanePreflightRangeClamp(t *testing.T) {
	mustParse := func(raw string) *url.URL {
		parsed, err := url.Parse(raw)
		require.NoError(t, err)
		return parsed
	}

	require.Equal(t, vaneRacingPreflightRangeBytes,
		vanePreflightRangeFor(mustParse("https://example.test/down")),
		"an endpoint without a bytes parameter keeps the default window")
	require.Equal(t, int64(1024),
		vanePreflightRangeFor(mustParse("https://example.test/down?bytes=1024")),
		"a smaller advertised size clamps the window")
	require.Equal(t, vaneRacingPreflightRangeBytes,
		vanePreflightRangeFor(mustParse("https://example.test/down?bytes=999999999")),
		"a larger advertised size does not widen the window")
	// Broken parameters fall back to the default rather than to zero: a zero
	// Range would ask for an empty body.
	for _, raw := range []string{"0", "-1", "abc", ""} {
		require.Equal(t, vaneRacingPreflightRangeBytes,
			vanePreflightRangeFor(mustParse("https://example.test/down?bytes="+raw)),
			"a broken bytes parameter must fall back to the default window")
	}
}

// PREFLIGHT-RESERVE-01: the reservation must match what the request will
// really ask for. Reserving the full window for a clamped endpoint
// over-reserves the budget and can deny a concurrent race.
func TestVanePreflightReservesTheActualRange(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha, beta := newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close() })
	const window = int64(8 << 10)
	group.racing.budgetBytesHour = 2 * window
	endpoint, err := url.Parse("https://example.test/down?bytes=8192")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.preflight = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vanePreflightResult {
		if limit != window {
			t.Errorf("preflight limit = %d, want %d", limit, window)
		}
		return vanePreflightResult{ok: true, reason: "range", bytes: window}
	}

	passed := group.preflightRaceCandidates(t.Context(), newVanePreflightTestCandidates(alpha, beta))
	require.Len(t, passed, 2, "two small ranges fit in the remaining budget")
	require.Equal(t, 2*window, group.racingRuntime.budget.used)
	require.Zero(t, group.racingRuntime.budget.reserved)
}

func TestVanePreflightReadsOnlyItsReservation(t *testing.T) {
	const remaining = int64(128 << 10)
	ranges := make(chan string, 1)
	server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ranges <- r.Header.Get("Range")
		// Some endpoints ignore Range. Reading the response must still stop at the reservation.
		_, _ = w.Write(make([]byte, vaneRacingPreflightRangeBytes))
	}))
	proxy := newVanePreflightProxyFor(t, server)
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, proxy)
	t.Cleanup(func() { _ = group.Close() })
	group.racing.url = endpoint
	group.racing.budgetBytesHour = 64 << 20
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now(), used: group.racing.budgetBytesHour - remaining}
	var result vanePreflightResult
	group.racing.preflight = func(ctx context.Context, proxy C.Proxy, endpoint *url.URL, limit int64) vanePreflightResult {
		result = preflightVaneCandidateWithTLSConfig(ctx, proxy, endpoint, limit, tlsConfig)
		return result
	}

	passed := group.preflightRaceCandidates(t.Context(), newVanePreflightTestCandidates(proxy))
	require.Len(t, passed, 1)
	require.EqualValues(t, remaining, result.bytes, "bound the read, not just the accounting")
	require.Equal(t, "bytes=0-131071", <-ranges)
	require.Equal(t, group.racing.budgetBytesHour, group.racingRuntime.budget.used)
	require.Zero(t, group.racingRuntime.budget.reserved)
}

// PREFLIGHT-ORDER-01: the candidates that pass the preflight must keep the
// scored order. The preflight runs concurrently, so the results arrive in
// completion order — but the caller probes the FIRST two survivors, so the
// order decides which nodes are measured.
func TestVanePreflightKeepsTheScoredOrder(t *testing.T) {
	clock := newVaneConnTestClock()
	first := newVaneTestProxy("first", true, true)
	second := newVaneTestProxy("second", true, true)
	third := newVaneTestProxy("third", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, first, second, third)
	group.racing.budgetBytesHour = 64 * 1024 * 1024
	// The last candidate finishes first, the first candidate finishes last.
	group.racing.preflight = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vanePreflightResult {
		switch proxy.Name() {
		case "first":
			time.Sleep(30 * time.Millisecond)
		case "second":
			time.Sleep(15 * time.Millisecond)
		}
		return vanePreflightResult{ok: true, reason: "range", bytes: 1024}
	}

	passed := group.preflightRaceCandidates(t.Context(),
		newVanePreflightTestCandidates(first, second, third))
	require.Len(t, passed, 3)
	require.Equal(t, "first", passed[0].proxy.Name())
	require.Equal(t, "second", passed[1].proxy.Name())
	require.Equal(t, "third", passed[2].proxy.Name())
}

// PREFLIGHT-SETTLE-01: a candidate that consumed fewer bytes than reserved
// must release the difference, and one that consumed more must not push the
// budget past the reservation.
func TestVanePreflightSettleAccounting(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	group.racing.budgetBytesHour = 64 * 1024 * 1024
	group.racing.preflight = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vanePreflightResult {
		if proxy.Name() == "alpha" {
			return vanePreflightResult{ok: true, reason: "range", bytes: 4096}
		}
		return vanePreflightResult{ok: true, reason: "range", bytes: vaneRacingPreflightRangeBytes}
	}

	passed := group.preflightRaceCandidates(t.Context(), newVanePreflightTestCandidates(alpha, beta))
	require.Len(t, passed, 2)
	require.EqualValues(t, 4096+vaneRacingPreflightRangeBytes, group.racingRuntime.budget.used,
		"the budget records the bytes actually served")
	require.Zero(t, group.racingRuntime.budget.reserved,
		"every reservation must be released")
}

// PREFLIGHT-CONSTANTS-01: the preflight knobs are load-bearing for the
// traffic budget, so their values are pinned.
func TestVanePreflightConstants(t *testing.T) {
	require.Equal(t, int64(512*1024), vaneRacingPreflightRangeBytes)
	require.Equal(t, int64(64*1024), vaneRacingPreflightMinRateBytes)
	require.Equal(t, 8, vaneRacingPreflightCandidates)
	require.Equal(t, 8, vaneRacingPreflightTransferRTTFactor)
	require.Greater(t, vaneRacingPreflightTimeout, time.Duration(0))
}
