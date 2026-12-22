package outboundgroup

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// Compatibility entry points keep existing focused tests on the production helpers.
func (a *Vane) selectRaceProbeCandidates(target vaneTargetKey, candidates []vaneRaceCandidate, now time.Time) []vaneRaceCandidate {
	return firstRaceProbeCandidates(a.rotateRaceCandidates(target, candidates, now))
}

func (a *Vane) preflightRaceCandidates(ctx context.Context, candidates []vaneRaceCandidate) []vaneRaceCandidate {
	passed, _ := a.preflightRaceCandidatesWithCursor(ctx, candidates)
	return passed
}

type vaneAuditCountingConn struct {
	net.Conn
	bytes *atomic.Int64
}

func (c *vaneAuditCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

type vaneAuditCountingProxy struct {
	*vaneTestProxy
	addr  string
	bytes atomic.Int64
}

func (p *vaneAuditCountingProxy) Adapter() C.ProxyAdapter { return p }
func (p *vaneAuditCountingProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(&vaneAuditCountingConn{Conn: c, bytes: &p.bytes}, p), nil
}

func TestVaneAuditProbeDoesNotDrainBody(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				w.(http.Flusher).Flush() // Force chunked framing, including Connection: close responses.
				payload := make([]byte, 32*1024)
				for i := 0; i < 64; i++ {
					if _, err := w.Write(payload); err != nil {
						return
					}
				}
			}))
			proxy := &vaneAuditCountingProxy{vaneTestProxy: newVaneTestProxy("counted", true, true), addr: server.Listener.Addr().String()}
			result := probeVaneCapabilityWithTLSConfig(t.Context(), proxy, endpoint, 64*1024, tlsConfig)
			if status == http.StatusOK {
				// P2-8: a 64KiB window is below the identifiable tier, so it
				// no longer resolves to a capability even at success status.
				require.Equal(t, "insufficient-window", result.reason)
				require.False(t, result.capHit)
				require.EqualValues(t, 64*1024, result.bytes)
			}
			// TLS/header/record read-ahead is allowed, but cleanup must not read the 2 MiB response.
			require.Less(t, proxy.bytes.Load(), int64(256*1024), "cleanup downloaded unaccounted body bytes")
		})
	}
}

func TestVaneAuditPreflightRotationReachesNinthCandidate(t *testing.T) {
	for _, preflightPass := range []bool{false, true} {
		t.Run(fmt.Sprint(preflightPass), func(t *testing.T) {
			clock := newVaneConnTestClock()
			proxies := []C.Proxy{newVaneTestProxy("alpha", true, true)}
			for i := 0; i < 9; i++ {
				proxies = append(proxies, newVaneTestProxy(fmt.Sprintf("node-%02d", i), true, true))
			}
			group, _ := newVaneGroupForTest(clock, 16, time.Hour, proxies...)
			t.Cleanup(func() { _ = group.Close() })
			configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
			configureVaneSwitchForTest(t, group, vaneSwitchLive)
			request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
			var ninth atomic.Bool
			group.racing.preflight = func(_ context.Context, p C.Proxy, _ *url.URL, _ int64) vanePreflightResult {
				if p.Name() == "node-08" {
					ninth.Store(true)
					return vanePreflightResult{ok: true, bytes: 1024}
				}
				return vanePreflightResult{ok: preflightPass, bytes: 1024}
			}
			group.racing.probe = func(_ context.Context, p C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
				if p.Name() == "node-08" {
					return vaneProbeResult{valid: true, bytes: 8192, duration: time.Second, lowerBoundBPS: 30_000_000}
				}
				return vaneProbeResult{reason: "response-error", bytes: 1024}
			}
			var winner string
			for round := 0; round < 5; round++ {
				result := runVaneRacingFixRound(t, group, request)
				winner = result.winner.name
				if winner != "" {
					break
				}
				clock.Advance(vaneRacingNoWinnerCooldown + time.Second)
			}
			require.True(t, ninth.Load(), "preflight must reach candidates beyond its first eight slots")
			require.Equal(t, "node-08", winner)
		})
	}
}

func TestVaneAuditBudgetRolloverPreservesOutstandingReservations(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	const mib = int64(1 << 20)
	group.racing.budgetBytesHour = 64 * mib
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now(), used: 48 * mib}
	old := group.reserveRaceBudget(2, clock.Now())
	require.Len(t, old, 2)
	clock.Advance(time.Hour)
	fresh := group.reserveRaceBudget(8, clock.Now())
	require.Len(t, fresh, 6, "the two outstanding probes still reserve 16 MiB")
	for _, limit := range old {
		group.settleRaceBudget(limit, limit.bytes)
	}
	require.Empty(t, group.reserveRaceBudget(1, clock.Now()))
	for _, limit := range fresh {
		group.settleRaceBudget(limit, limit.bytes)
	}
	require.EqualValues(t, 64*mib, group.racingRuntime.budget.used)
	require.Zero(t, group.racingRuntime.budget.reserved)
	require.EqualValues(t, 1, group.racingRuntime.budgetResets)
}

func TestVaneAuditBudgetCarriesInFlightAcrossHour(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	const mib = int64(1 << 20)
	group.racing.budgetBytesHour = 64 * mib
	start := clock.Now()
	group.racingRuntime.budget = vaneRacingBudget{startedAt: start, used: 48 * mib}
	limits := group.reserveRaceBudget(2, start)
	require.Equal(t, []int64{8 * mib, 8 * mib}, vaneTicketBytes(limits))
	clock.Advance(time.Hour)
	group.settleRaceBudget(limits[0], 8*mib)
	// A second old reservation is still live. New reservations must retain it.
	group.racingRuntime.mu.Lock()
	budget := group.racingRuntime.budget
	group.racingRuntime.mu.Unlock()
	require.EqualValues(t, 8*mib, budget.reserved)
	require.EqualValues(t, 8*mib, budget.used)
	group.settleRaceBudget(limits[1], 8*mib)
	remaining := group.reserveRaceBudget(8, clock.Now())
	var sum int64
	for _, limit := range remaining {
		sum += limit.bytes
	}
	require.EqualValues(t, 48*mib, sum, "carry-in must consume this hour's allowance")
	require.EqualValues(t, 1, group.racingRuntime.budgetResets)
}
