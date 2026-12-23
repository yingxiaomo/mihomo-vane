package outboundgroup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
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
	t.Cleanup(func() {
		close(release)
		// Let the probe goroutine finish its post-probe path (settle, ownership
		// check, diagnostic) before the rig's Close cleanup runs.
		require.Eventually(t, func() bool {
			return countVaneEvents(group, "reprobe-probe-canceled", "canceled") > 0
		}, 2*time.Second, time.Millisecond, "the released probe must finish before Close")
	})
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

// P2-9(b): the capacity goroutine's deferred collector is the only owner of
// clearing f.verifying (applyCapacityVerdict no longer touches it), so this
// test fails if the defer is removed even though the probe returns an ordinary
// unmeasured outcome.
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
// unverified and the tick proceeds without a switch. The bound is generous
// (4s for a 1s sync wait) so slow CI does not flake, yet still catches a
// regression that waits for the full 5s handshake timeout.
func TestVaneLivenessHandshakeDoesNotPinTick(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	rig.deliver(rig.idle, 40_000_000)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	entered := make(chan struct{}, 1)
	rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return false
	}
	t.Cleanup(func() {
		unblock()
		// The background handshake records its verdict and clears its pending
		// mark after the stub returns; let it finish before the rig's Close
		// cleanup runs.
		require.Eventually(t, func() bool {
			rig.group.racingRuntime.mu.Lock()
			defer rig.group.racingRuntime.mu.Unlock()
			return len(rig.group.racingRuntime.livenessPending) == 0
		}, 2*time.Second, time.Millisecond, "the released handshake must finish before Close")
	})
	rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
	returned := make(chan struct{})
	go func() {
		rig.idle.observeSyntheticStall(rig.clock.Now())
		close(returned)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the watchdog never started its liveness handshake")
	}
	select {
	case <-returned:
	case <-time.After(4 * time.Second):
		unblock()
		t.Fatal("a hanging handshake held the worker for the full liveness timeout")
	}
	require.Empty(t, rig.actions, "an unverified handshake must not switch the flow")
}

// BLOCKER: after abandon/reap the freed reservation can be re-issued, so a
// probe that returns late must not book its full actual on top of the new
// reservations. The late charge is clamped to the unreserved headroom of both
// the hourly pool and the auxiliary sub-quota slice.
func TestVaneLateSettleAfterAbandonRespectsHardCap(t *testing.T) {
	const limit = int64(64 << 20)
	const per = int64(2 << 20)

	t.Run("race pool", func(t *testing.T) {
		group, clock, _, _, _ := newVaneRacingEvidenceGroup(t)
		group.racing.budgetBytesHour = limit
		now := clock.Now()
		old := group.reserveRaceBudgetBytes(1, 8<<20, now)
		require.Len(t, old, 1)
		group.abandonReservations(old)
		fresh := group.reserveRaceBudgetBytes(8, 8<<20, now)
		require.Len(t, fresh, 8, "the abandoned reservation is fully reclaimable")
		rt := &group.racingRuntime

		group.settleRaceBudget(old[0], 8<<20)
		rt.mu.Lock()
		require.LessOrEqual(t, rt.budget.used+rt.budget.reserved, limit,
			"a late settle must not breach the hourly hard cap")
		require.Zero(t, rt.budget.used, "fresh reservations hold the whole pool")
		rt.mu.Unlock()

		for _, ticket := range fresh {
			group.settleRaceBudget(ticket, ticket.bytes)
		}
		rt.mu.Lock()
		defer rt.mu.Unlock()
		require.LessOrEqual(t, rt.budget.used, limit)
		require.Equal(t, limit, rt.budget.used)
	})

	for _, tc := range []struct {
		name    string
		divisor int64
		reserve func(group *Vane, count int, per int64, now time.Time) []vaneBudgetTicket
		settle  func(group *Vane, ticket vaneBudgetTicket, actual int64)
		usedOf  func(budget *vaneRacingBudget) int64
		resvOf  func(budget *vaneRacingBudget) int64
	}{
		{
			name: "capacity slice", divisor: vaneRacingCapacityBudgetDivisor,
			reserve: (*Vane).reserveCapacityBudgetBytes, settle: (*Vane).settleCapacityBudget,
			usedOf: func(b *vaneRacingBudget) int64 { return b.capacityUsed },
			resvOf: func(b *vaneRacingBudget) int64 { return b.capacityReserved },
		},
		{
			name: "reprobe slice", divisor: vaneReprobeBudgetDivisor,
			reserve: (*Vane).reserveReprobeBudgetBytes, settle: (*Vane).settleReprobeBudget,
			usedOf: func(b *vaneRacingBudget) int64 { return b.reprobeUsed },
			resvOf: func(b *vaneRacingBudget) int64 { return b.reprobeReserved },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, clock, _, _, _ := newVaneRacingEvidenceGroup(t)
			group.racing.budgetBytesHour = limit
			now := clock.Now()
			quota := limit / tc.divisor
			count := int(quota / per)
			old := tc.reserve(group, 1, per, now)
			require.Len(t, old, 1)
			group.abandonReservations(old)
			fresh := tc.reserve(group, count, per, now)
			require.Len(t, fresh, count, "the abandoned auxiliary reservation is fully reclaimable")
			rt := &group.racingRuntime

			tc.settle(group, old[0], per)
			rt.mu.Lock()
			require.LessOrEqual(t, tc.usedOf(&rt.budget)+tc.resvOf(&rt.budget), quota,
				"a late settle must not breach the auxiliary sub-quota")
			require.Zero(t, tc.usedOf(&rt.budget), "fresh reservations hold the whole slice")
			rt.mu.Unlock()

			for _, ticket := range fresh {
				tc.settle(group, ticket, ticket.bytes)
			}
			rt.mu.Lock()
			defer rt.mu.Unlock()
			require.Equal(t, quota, tc.usedOf(&rt.budget))
			require.LessOrEqual(t, tc.usedOf(&rt.budget), quota)
			require.LessOrEqual(t, rt.budget.used, limit)
		})
	}
}

// SHOULD-FIX: a probe that outlives its batch deadline must not delete the
// next batch's in-flight mark, overwrite its capability evidence, or deduct
// its reservation a second time when it finally returns.
func TestVaneReprobeTimeoutLateProbeDropsResult(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	group, clock := newVaneReprobeGroup(t, alpha)
	rt := &group.racingRuntime
	rt.mu.Lock()
	rt.reprobeBatchTimeout = 80 * time.Millisecond
	rt.mu.Unlock()

	releaseFirst := make(chan struct{})
	releaseSecond := make(chan struct{})
	var releaseFirstOnce, releaseSecondOnce sync.Once
	unblockFirst := func() { releaseFirstOnce.Do(func() { close(releaseFirst) }) }
	unblockSecond := func() { releaseSecondOnce.Do(func() { close(releaseSecond) }) }
	started := make(chan int, 2)
	var calls atomic.Int32
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		call := calls.Add(1)
		started <- int(call)
		if call == 1 {
			<-releaseFirst
			return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 99_000_000, capHit: true}
		}
		<-releaseSecond
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 20_000_000, capHit: true}
	}
	t.Cleanup(func() {
		unblockFirst()
		unblockSecond()
		rt.mu.Lock()
		done := rt.reprobeDone
		rt.mu.Unlock()
		if done != nil {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	})
	inFlightToken := func() (uint64, bool) {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		for member, token := range rt.reprobeInFlight {
			if member.name == "alpha" {
				return token, true
			}
		}
		return 0, false
	}
	waitStarted := func(want int) {
		t.Helper()
		select {
		case call := <-started:
			require.Equal(t, want, call)
		case <-time.After(2 * time.Second):
			t.Fatalf("probe call %d never started", want)
		}
	}
	waitBatchDone := func() {
		t.Helper()
		rt.mu.Lock()
		done := rt.reprobeDone
		rt.mu.Unlock()
		require.NotNil(t, done)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("batch did not finish")
		}
	}

	clock.Advance(vaneReprobeInitialDelay)
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	waitStarted(1)
	waitBatchDone() // the 80ms batch deadline fires while call 1 ignores ctx
	rt.mu.Lock()
	require.False(t, rt.reprobeRunning)
	require.Empty(t, rt.reprobeInFlight)
	rt.mu.Unlock()

	// Next interval: the timed-out member is due again (attempt cooldown elapsed).
	rt.mu.Lock()
	rt.reprobeBatchTimeout = 5 * time.Second
	rt.mu.Unlock()
	clock.Advance(vaneReprobeAttemptCooldown + time.Minute)
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	waitStarted(2)
	newToken, ok := inFlightToken()
	require.True(t, ok, "the second batch owns a fresh in-flight token")
	require.NotZero(t, newToken)

	// Let the abandoned probe return its old (fast) measurement.
	unblockFirst()
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "reprobe-probe-canceled", "") > 0 ||
			countVaneEvents(group, "reprobe-probe-success", "") > 0
	}, 2*time.Second, time.Millisecond, "the late probe must finish its post-probe path")

	gotToken, stillInFlight := inFlightToken()
	require.True(t, stillInFlight, "the late probe must not delete the newer batch's in-flight mark")
	require.Equal(t, newToken, gotToken)
	_, hasCapability := vaneReprobeCapability(group, "alpha")
	require.False(t, hasCapability, "the late probe must not publish capability evidence")

	rt.mu.Lock()
	require.Equal(t, vaneVerifyProbeBytes, rt.budget.reprobeReserved, "the late settle must not deduct the newer reservation")
	require.Equal(t, vaneVerifyProbeBytes, rt.budget.reserved)
	require.LessOrEqual(t, rt.budget.reprobeUsed+rt.budget.reprobeReserved, int64(64<<20)/vaneReprobeBudgetDivisor)
	require.LessOrEqual(t, rt.budget.used, int64(64<<20))
	rt.mu.Unlock()

	// The newer probe lands normally and publishes its own (slower) evidence.
	unblockSecond()
	waitBatchDone()
	record, hasCapability := vaneReprobeCapability(group, "alpha")
	require.True(t, hasCapability, "the owning probe publishes its capability")
	require.Equal(t, 20_000_000.0, record.lowerBoundBPS)
	_, stillInFlight = inFlightToken()
	require.False(t, stillInFlight)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	require.False(t, rt.reprobeRunning)
	require.Zero(t, rt.budget.reprobeReserved)
	require.Equal(t, int64(4<<20), rt.budget.reprobeUsed, "each probe's read bytes are booked once")
	require.LessOrEqual(t, rt.budget.reprobeUsed, int64(64<<20)/vaneReprobeBudgetDivisor)
}

// P2-8 (review #310): the elapsed guard is not a license on the cap-hit branch.
// A truncated window paced out to 150-200ms takes longer than the 100ms floor,
// so the old "bytes AND short elapsed" test called it valid and the floor rate
// (~20Mbps for 512KiB/189ms) became a capability and an instant win. The
// cap-hit gate is byte-only: any body below the identifiable window is
// insufficient no matter how long the trickle took.
func TestVaneProbePacedTruncatedWindowNeverCaps(t *testing.T) {
	cases := []struct {
		size   int64
		chunks int
		period time.Duration
	}{
		{size: 256 << 10, chunks: 8, period: 22 * time.Millisecond},
		{size: 512 << 10, chunks: 16, period: 11 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(strconv.FormatInt(tc.size, 10), func(t *testing.T) {
			chunk := tc.size / int64(tc.chunks)
			server, tlsConfig := newVaneProbeTLSServer(t, func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Length", strconv.FormatInt(tc.size, 10))
				writer.WriteHeader(http.StatusOK)
				payload := make([]byte, chunk)
				for index := 0; index < tc.chunks; index++ {
					if _, err := writer.Write(payload); err != nil {
						return
					}
					if flusher, ok := writer.(http.Flusher); ok {
						flusher.Flush()
					}
					if index+1 < tc.chunks {
						time.Sleep(tc.period)
					}
				}
			})
			endpoint, err := url.Parse(server.URL + "/__down?bytes=" + strconv.FormatInt(tc.size, 10))
			require.NoError(t, err)
			result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, vaneProbeLimitFor(endpoint), tlsConfig)
			require.False(t, result.valid, "a paced sub-window body must never be a valid capability: %s", result.reason)
			require.Equal(t, "insufficient-window", result.reason)
			require.False(t, result.capHit)
			require.Equal(t, tc.size, result.bytes)
			require.Zero(t, result.lowerBoundBPS)
			// Prove this is exactly the case the elapsed exemption used to let
			// through: the read took at least the measurement floor.
			require.GreaterOrEqual(t, result.duration, vaneRacingProbeMinDuration)
			require.False(t, vaneProbeEvidenceInsufficient(tc.size, result.duration),
				"the old bytes-AND-elapsed gate would have accepted this window")
			require.True(t, vaneProbeCapEvidenceInsufficient(tc.size))
		})
	}
}

// P2-8 boundary: the byte-only cap gate rejects a sub-window body regardless of
// elapsed, while the 2s time-hit gate keeps a small slow body as conservative
// evidence (the rate is divided by the whole read, so it understates).
func TestVaneProbeEvidenceGateBoundary(t *testing.T) {
	twoMiB := int64(2 << 20)
	require.True(t, vaneProbeCapEvidenceInsufficient(vaneRacingProbeMinEvidenceBytes-1))
	require.False(t, vaneProbeCapEvidenceInsufficient(vaneRacingProbeMinEvidenceBytes))
	require.True(t, vaneProbeCapEvidenceInsufficient(512<<10),
		"512KiB is below the identifiable window even after 189ms of pacing")
	require.False(t, vaneProbeCapEvidenceInsufficient(twoMiB))
	// A time-hit necessarily runs the probe window, so its small-byte case is
	// conservative evidence, not a floor artifact.
	require.False(t, vaneProbeEvidenceInsufficient(twoMiB, vaneRacingProbeDuration))
	require.True(t, vaneProbeEvidenceInsufficient(1<<20, 10*time.Millisecond),
		"a degenerate early window still fails the time-hit gate")
}

// Nit (review #310): a capacity probe that ignores its context entirely must
// not pin f.verifying forever. The collector gives up after
// timeout+grace, abandons the reservation so it is reclaimable, and reports an
// unmeasured outcome; the deferred collector clears the flag.
func TestVaneCapacityProbeHangClearsVerifying(t *testing.T) {
	group, _, flow := newVaneObservationRig(t, vaneSwitchLive)
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capacityProbeTimeout = 50 * time.Millisecond
	group.racingRuntime.capacityAbandonGrace = 50 * time.Millisecond
	group.racingRuntime.mu.Unlock()

	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	started := make(chan struct{}, 1)
	group.racing.capacity = func(_ context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release // ignores ctx entirely
		return vaneProbeResult{reason: "canceled"}
	}

	require.Nil(t, flow.observe(vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}))
	require.Eventually(t, func() bool {
		flow.mu.Lock()
		defer flow.mu.Unlock()
		return flow.verifying
	}, time.Second, time.Millisecond, "the low window starts a capacity check")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("capacity probe never started")
	}

	require.Eventually(t, func() bool {
		flow.mu.Lock()
		defer flow.mu.Unlock()
		return !flow.verifying
	}, 2*time.Second, time.Millisecond, "a hung capacity probe must not pin verifying")
	group.racingRuntime.mu.Lock()
	require.Zero(t, group.racingRuntime.budget.reserved, "the abandon releases the hung probe's reservation")
	require.Empty(t, group.racingRuntime.reservations)
	group.racingRuntime.mu.Unlock()
}

// Nit (review #310): liveness dedupe must run before a tick slot is claimed, and
// a pending mark must expire, so a wedged key cannot starve later ticks.
func TestVaneLivenessPendingDedupeBeforeSlotAndExpiry(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "alpha")
	flow := vaneP2FlowOnAlpha(t, rig, "a.example", 443)
	key := vaneLivenessKey{name: "alpha", identity: rig.idle.identity, target: "a.example", port: 443}

	t.Run("fresh_mark_dedupes_before_slot", func(t *testing.T) {
		var calls atomic.Int32
		rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
			calls.Add(1)
			return true
		}
		rig.group.racingRuntime.mu.Lock()
		rig.group.racingRuntime.livenessPending = map[vaneLivenessKey]vaneLivenessClaim{
			key: {token: 1, claimedAt: rig.clock.Now()},
		}
		rig.group.racingRuntime.mu.Unlock()
		rig.group.livenessThisTick.Store(0)

		dead, verified := rig.group.nodePathDead(flow, rig.clock.Now())
		require.False(t, dead)
		require.False(t, verified)
		require.Zero(t, calls.Load(), "a duplicate key must not start a handshake")
		require.Zero(t, rig.group.livenessThisTick.Load(),
			"a duplicate key must not consume a tick slot")
	})

	t.Run("expired_mark_retries", func(t *testing.T) {
		var calls atomic.Int32
		rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
			calls.Add(1)
			return true
		}
		rig.group.racingRuntime.mu.Lock()
		rig.group.racingRuntime.livenessPending = map[vaneLivenessKey]vaneLivenessClaim{
			key: {token: 1, claimedAt: rig.clock.Now().Add(-(vaneLivenessPendingTTL + time.Second))},
		}
		rig.group.racingRuntime.mu.Unlock()
		rig.group.livenessThisTick.Store(0)

		dead, verified := rig.group.nodePathDead(flow, rig.clock.Now())
		require.False(t, dead)
		require.True(t, verified, "a stale pending mark must not block the retry")
		require.EqualValues(t, 1, calls.Load())
		require.Eventually(t, func() bool {
			rig.group.racingRuntime.mu.Lock()
			defer rig.group.racingRuntime.mu.Unlock()
			_, pending := rig.group.racingRuntime.livenessPending[key]
			return !pending
		}, 2*time.Second, time.Millisecond, "the handshake clears its pending mark")
	})
}
