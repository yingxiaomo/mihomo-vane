package outboundgroup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func newVaneProbeTLSServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *tls.Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = false
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server, &tls.Config{RootCAs: pool}
}

// P2-8: a probe that can only read a tail smaller than one identifiable window
// (64/256/512KiB here) is measured entirely inside the 100ms floor, so the
// 8*bytes/100ms formula would inflate it to ~5/20/41Mbps and, as a cap-hit,
// decide the race and write a capability at once. The window must be
// all-or-nothing: no capability, no instant win, no rate.
func TestVaneProbeTruncatedWindowNeverCaps(t *testing.T) {
	for _, size := range []int64{64 << 10, 256 << 10, 512 << 10} {
		t.Run(strconv.FormatInt(size, 10), func(t *testing.T) {
			server, tlsConfig := newVaneProbeTLSServer(t, func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(make([]byte, size))
			})
			endpoint, err := url.Parse(server.URL + "/__down?bytes=" + strconv.FormatInt(size, 10))
			require.NoError(t, err)
			result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, vaneProbeLimitFor(endpoint), tlsConfig)
			require.False(t, result.valid, "a sub-window tail must never be a valid capability: %s", result.reason)
			require.Equal(t, "insufficient-window", result.reason)
			require.False(t, result.capHit)
			require.Equal(t, size, result.bytes)
			require.Zero(t, result.lowerBoundBPS)
		})
	}
}

// P2-8: the same all-or-nothing rule applies when a small ContentLength caps
// the probe below the identifiable window even though the URL advertised a
// much larger body. Clamping the read limit must not turn a 200KiB burst into a
// multi-megabit capability.
func TestVaneProbeSmallContentLengthNeverCaps(t *testing.T) {
	const payload = 200 << 10
	server, tlsConfig := newVaneProbeTLSServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Length", strconv.Itoa(payload))
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(make([]byte, payload))
	})
	endpoint, err := url.Parse(server.URL + "/__down?bytes=33554432")
	require.NoError(t, err)
	result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, vaneProbeLimitFor(endpoint), tlsConfig)
	require.False(t, result.valid, result.reason)
	require.Equal(t, "insufficient-window", result.reason)
	require.False(t, result.capHit)
	require.Equal(t, int64(payload), result.bytes)
	require.Zero(t, result.lowerBoundBPS)
}

// P2-8: end to end, a truncated probe must not decide the race and must not
// pollute the capability cache with the floor-derived rate.
func TestVaneRaceTruncatedProbeNeverDecides(t *testing.T) {
	group, _, _, _, _ := newVaneRacingEvidenceGroup(t)
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	var probes atomic.Int32
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		probes.Add(1)
		return vaneProbeResult{reason: "insufficient-window", bytes: limit}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	decided := make(chan vaneRaceResult, 1)
	scheduled, reason := group.scheduleReconnectRace(request, func(result vaneRaceResult) { decided <- result })
	require.True(t, scheduled, reason)
	select {
	case result := <-decided:
		t.Fatalf("a truncated probe won the race instantly: %+v", result)
	case <-time.After(500 * time.Millisecond):
	}
	waitVaneRaceIdle(t, group)
	require.Positive(t, probes.Load(), "the race did probe its candidates")
	group.racingRuntime.mu.Lock()
	defer group.racingRuntime.mu.Unlock()
	require.Empty(t, group.racingRuntime.capabilities, "an insufficient window must not write a capability")
}

// P2-9: an abandoned reservation is released immediately, and a probe that
// finishes afterwards books its used bytes without a second reserved deduction
// (which would steal from another live reservation).
func TestVaneAbandonReservationsReleasesAndBlocksDoubleCharge(t *testing.T) {
	group, clock, _, _, _ := newVaneRacingEvidenceGroup(t)
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	tickets := group.reserveRaceBudget(2, clock.Now())
	require.Len(t, tickets, 2)
	per := tickets[0].bytes
	runtime := &group.racingRuntime
	runtime.mu.Lock()
	require.Equal(t, 2*per, runtime.budget.reserved)
	require.Len(t, runtime.reservations, 2)
	runtime.mu.Unlock()

	group.abandonReservations(tickets)
	runtime.mu.Lock()
	require.Zero(t, runtime.budget.reserved, "abandon refunds the reserved bytes")
	require.Empty(t, runtime.reservations, "abandon clears the ledger entries")
	runtime.mu.Unlock()

	group.settleRaceBudget(tickets[0], per)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	require.Zero(t, runtime.budget.reserved, "a late settle must not deduct reserved a second time")
	require.Equal(t, per, runtime.budget.used, "the bytes were really read, so used still grows")
}

// P2-9: reservation bytes must not be pinned forever by a leaked entry that
// carried over every rollover. A wall-clock-stale orphan is reaped, while a
// genuine in-flight reservation (seconds old) survives the business-hour
// rollover intact - preserving the intended cross-hour carry-over.
func TestVaneReapStaleReservationsAcrossRollover(t *testing.T) {
	group, clock, _, _, _ := newVaneRacingEvidenceGroup(t)
	group.racing.budgetBytesHour = 64 << 20
	live := group.reserveRaceBudget(1, clock.Now())
	require.Len(t, live, 1)
	stale := group.reserveRaceBudget(1, clock.Now())
	require.Len(t, stale, 1)

	runtime := &group.racingRuntime
	runtime.mu.Lock()
	aged, ok := runtime.reservations[stale[0].id]
	require.True(t, ok)
	aged.at = time.Now().Add(-(vaneRacingReservationMaxAge + time.Minute))
	runtime.reservations[stale[0].id] = aged
	runtime.mu.Unlock()

	fresh := group.reserveRaceBudget(1, clock.Now().Add(time.Hour))
	require.Len(t, fresh, 1)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	_, staleGone := runtime.reservations[stale[0].id]
	_, liveKept := runtime.reservations[live[0].id]
	require.False(t, staleGone, "a wall-clock-stale orphan is reaped across rollover")
	require.True(t, liveKept, "a genuine in-flight reservation survives the business-hour rollover")
	require.Equal(t, live[0].bytes+fresh[0].bytes, runtime.budget.reserved)
}

// P2-9(a): the batch-level deadline must clear reprobeRunning even when a probe
// ignores its context entirely, so a single stuck probe cannot leave re-probe
// permanently disabled (previously only a group Close helped).
func TestVaneReprobeBatchDeadlineClearsRunning(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	group.racingRuntime.mu.Lock()
	group.racingRuntime.reprobeBatchTimeout = 80 * time.Millisecond
	group.racingRuntime.mu.Unlock()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	started := make(chan struct{}, 1)
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		started <- struct{}{}
		<-release // ignores ctx entirely
		return vaneProbeResult{reason: "canceled", bytes: limit}
	}
	clock.Advance(vaneReprobeInitialDelay)
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("re-probe never started")
	}

	runtime := &group.racingRuntime
	runtime.mu.Lock()
	done := runtime.reprobeDone
	runtime.mu.Unlock()
	require.NotNil(t, done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the batch deadline did not end the batch while a probe was stuck")
	}
	runtime.mu.Lock()
	require.False(t, runtime.reprobeRunning, "a stuck probe must not leave re-probe permanently disabled")
	runtime.mu.Unlock()
}

// P2-9(b): the capacity goroutine's deferred collector must clear
// f.verifying on every exit path, including a probe that exits on context
// cancellation instead of returning a verdict.
func TestVaneCapacityVerifyingClearedOnContextCancel(t *testing.T) {
	group, _, flow := newVaneObservationRig(t, vaneSwitchLive)
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.capacity = func(ctx context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		<-ctx.Done()
		return vaneProbeResult{reason: "canceled"}
	}

	require.Nil(t, flow.observe(vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}))
	require.Eventually(t, func() bool {
		flow.mu.Lock()
		defer flow.mu.Unlock()
		return flow.verifying
	}, time.Second, time.Millisecond, "the low window starts a capacity check")

	group.racingRuntime.cancel()
	require.Eventually(t, func() bool {
		flow.mu.Lock()
		defer flow.mu.Unlock()
		return !flow.verifying
	}, 2*time.Second, time.Millisecond, "the deferred collector clears verifying when the probe goroutine exits")
}

// P2-9(c): a synchronous 5s liveness handshake must not pin the watchdog tick.
// The worker waits only vaneLivenessSyncWait; a hanging peer is reported
// unverified and the tick proceeds without a switch.
func TestVaneLivenessHandshakeDoesNotPinTick(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	rig.deliver(rig.idle, 40_000_000)
	rig.group.racing.liveness = func(ctx context.Context, _ C.Proxy, _ string, _ uint16) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
			return false
		}
	}
	rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
	start := time.Now()
	rig.idle.observeSyntheticStall(rig.clock.Now())
	elapsed := time.Since(start)
	require.Less(t, elapsed, 2*time.Second,
		"a hanging handshake must not hold the worker for the full liveness timeout")
	require.Empty(t, rig.actions, "an unverified handshake must not switch the flow")
}
