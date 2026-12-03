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

func newVanePreflightTestCandidates(proxies ...C.Proxy) []vaneRaceCandidate {
	candidates := make([]vaneRaceCandidate, 0, len(proxies))
	for _, proxy := range proxies {
		candidates = append(candidates, vaneRaceCandidate{proxy: proxy})
	}
	return candidates
}

func TestVanePreflightFiltersFailedCandidates(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	group.racing.budgetBytesHour = 64 * 1024 * 1024
	var calls atomic.Int64
	group.racing.preflight = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vanePreflightResult {
		calls.Add(1)
		if proxy.Name() == "beta" {
			return vanePreflightResult{reason: "slow-start", bytes: 16 * 1024}
		}
		return vanePreflightResult{ok: true, reason: "range", bytes: vaneRacingPreflightRangeBytes}
	}

	passed := group.preflightRaceCandidates(t.Context(), newVanePreflightTestCandidates(alpha, beta))
	require.Len(t, passed, 1)
	require.Equal(t, "alpha", passed[0].proxy.Name())
	require.EqualValues(t, 2, calls.Load())
	require.EqualValues(t, vaneRacingPreflightRangeBytes+16*1024, group.racingRuntime.budget.used)
	require.Zero(t, group.racingRuntime.budget.reserved)
}

func TestVanePreflightFallsBackWhenBudgetExhausted(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	group.racing.budgetBytesHour = vaneRacingMinimumReservation - 1
	group.racing.preflight = func(context.Context, C.Proxy, *url.URL, int64) vanePreflightResult {
		t.Error("preflight must not run without budget")
		return vanePreflightResult{}
	}

	candidates := newVanePreflightTestCandidates(alpha, beta)
	require.Len(t, group.preflightRaceCandidates(t.Context(), candidates), len(candidates))
}

func TestVanePreflightSkipsWhenNotConfigured(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	group.racing.preflight = nil

	candidates := newVanePreflightTestCandidates(alpha)
	require.Len(t, group.preflightRaceCandidates(t.Context(), candidates), len(candidates))
}
