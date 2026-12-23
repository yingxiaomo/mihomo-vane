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

// TestVanePreflightAbandonsOnRoundCancel pins #299 item 12: the preflight
// collection loop must honour ctx. A preflight that ignores cancellation
// (stuck in DialContext or a blocking Read) used to park runReconnectRace
// forever, so finishRaceTask never ran and the target's in-flight slot plus
// its active task leaked permanently — that target stayed "race-in-flight"
// and one of the three concurrency slots never came back.
func TestVanePreflightAbandonsOnRoundCancel(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.budgetBytesHour = 64 << 20

	release := make(chan struct{})
	started := make(chan struct{}, 1)
	group.racing.preflight = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vanePreflightResult {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release // ignores ctx entirely: the collection must not wait on it
		return vanePreflightResult{ok: true, reason: "range", bytes: limit}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-preflight.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	done := make(chan struct{})
	scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {
		t.Error("an abandoned preflight round must not produce a winner")
	}, func() { close(done) })
	require.True(t, scheduled, reason)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("preflight never started")
	}

	// Cancel the round without closing the group, so finishRaceTask still books
	// the same no-winner cooldown it would book for a real preflight-failed.
	group.racingRuntime.mu.Lock()
	taskID := group.racingRuntime.inFlightTargets[request.targetKey]
	cancel := group.racingRuntime.activeTasks[taskID]
	group.racingRuntime.mu.Unlock()
	require.NotNil(t, cancel)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("preflight collection held the race slot past round cancel")
	}

	group.racingRuntime.mu.Lock()
	require.Empty(t, group.racingRuntime.inFlightTargets, "the target slot is released")
	require.Empty(t, group.racingRuntime.activeTasks, "the task registration is released")
	_, cooldown := group.racingRuntime.noWinnerUntil[request.targetKey]
	_, cursor := group.racingRuntime.probeCursors[request.targetKey]
	group.racingRuntime.mu.Unlock()
	require.True(t, cooldown, "noWinner stays true, so the round books its cooldown")
	require.False(t, cursor, "an abandoned round does not advance the probe cursor")
	require.Equal(t, 1, countVaneEvents(group, "race-no-winner", "preflight-failed"))

	// The abandoned preflight still settles its reservation and its late send
	// lands in the buffered outcomes channel: neither may block or leak.
	close(release)
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return group.racingRuntime.budget.reserved == 0 &&
			group.racingRuntime.budget.used == vaneRacingPreflightRangeBytes
	}, 2*time.Second, time.Millisecond, "the late preflight settles without blocking")
}

// TestVanePreflightAbandonsWhenOutcomesAreReady pins the second half of #299
// item 12: select picks at random when ctx.Done() and a ready outcome are both
// available, so an already-cancelled round can still drain every outcome and
// return passing candidates. The caller would then reserve a full probe round
// for a race that is already over. The post-collection ctx.Err() check must
// turn that into the same empty result as the ctx.Done() branch.
func TestVanePreflightAbandonsWhenOutcomesAreReady(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	group.racing.budgetBytesHour = 64 << 20
	group.racing.preflight = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vanePreflightResult {
		return vanePreflightResult{ok: true, reason: "range", bytes: limit}
	}

	candidates := newVanePreflightTestCandidates(alpha, beta)
	for i := range candidates {
		candidates[i].member = vaneMemberLease{
			name:     candidates[i].proxy.Name(),
			identity: vaneProxyPersistentIdentity(candidates[i].proxy),
			epoch:    1,
		}
	}
	passed, lease := group.preflightRaceCandidatesWithCursor(
		vaneOutcomesWinContext{Context: t.Context()},
		candidates,
	)
	require.Empty(t, passed, "a cancelled round must not hand candidates to the full probe")
	require.Equal(t, vaneMemberLease{}, lease, "an abandoned round funds no member")
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return group.racingRuntime.budget.reserved == 0
	}, 2*time.Second, time.Millisecond, "the abandoned preflights still settle their reservations")
}

// vaneOutcomesWinContext is a cancelled context whose Done channel is never
// closed. It models the select having taken the outcomes branch: the
// collection deterministically drains every outcome while ctx.Err() already
// reports cancellation, which is exactly the state the post-collection check
// must catch (with a real cancelled ctx, select would pick either case).
type vaneOutcomesWinContext struct{ context.Context }

func (vaneOutcomesWinContext) Done() <-chan struct{} { return nil }
func (vaneOutcomesWinContext) Err() error            { return context.Canceled }

// TestVaneReprobeBatchAbandonsOnGroupCancel pins the same gap in the
// background re-probe batch: wg.Wait used to block on a probe that ignored
// cancellation, so reprobeRunning (and the in-flight marks of its members)
// never reset.
func TestVaneReprobeBatchAbandonsOnGroupCancel(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, clock := newVaneReprobeGroup(t, alpha, beta)
	release := make(chan struct{})
	started := make(chan struct{}, vaneReprobeMaxConcurrent)
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		started <- struct{}{}
		<-release // ignores ctx entirely
		return vaneProbeResult{reason: "canceled", bytes: limit}
	}
	clock.Advance(vaneReprobeInitialDelay) // past the post-construction delay
	require.True(t, group.maybeScheduleReprobe(clock.Now()))
	for i := 0; i < vaneReprobeMaxConcurrent; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("re-probe never started")
		}
	}

	group.stopRacing()
	group.racingRuntime.mu.Lock()
	done := group.racingRuntime.reprobeDone
	group.racingRuntime.mu.Unlock()
	require.NotNil(t, done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("re-probe batch held reprobeRunning past group cancel")
	}
	group.racingRuntime.mu.Lock()
	require.False(t, group.racingRuntime.reprobeRunning)
	require.Empty(t, group.racingRuntime.reprobeInFlight, "abandoned probes release their in-flight marks")
	group.racingRuntime.mu.Unlock()

	// Late completions settle and send into the buffered channel without
	// blocking the abandoned goroutines.
	close(release)
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return group.racingRuntime.budget.reserved == 0 &&
			group.racingRuntime.budget.used == vaneReprobeMaxConcurrent*vaneVerifyProbeBytes
	}, 2*time.Second, time.Millisecond, "late re-probe completions settle without blocking")
}

// TestVaneAuxiliaryReservationIsAllOrNothing pins #299 item 13 at the
// reservation layer: the auxiliary sub-quota funds a whole per-probe window or
// nothing. The old 64KiB floor returned a truncated [1.9MiB] slice for a 2MiB
// request, and a 512KiB burst timed against the 100ms floor reads as a
// sustainable ~41.9Mbps.
func TestVaneAuxiliaryReservationIsAllOrNothing(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
	const mib = int64(1 << 20)
	group.racing.budgetBytesHour = 64 * mib // capacity sub-quota: 16 MiB
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now()}

	// per = 2MiB, sub-quota tail = 1.9MiB.
	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget.capacityUsed = 16*mib - (2*mib - 100*1024)
	group.racingRuntime.mu.Unlock()
	require.Empty(t, group.reserveCapacityBudgetBytes(1, 2*mib, clock.Now()),
		"a tail shorter than the full window funds nothing")
	group.racingRuntime.mu.Lock()
	require.Zero(t, group.racingRuntime.budget.capacityReserved)
	require.Zero(t, group.racingRuntime.budget.reserved)
	group.racingRuntime.mu.Unlock()

	// per < the old 64KiB floor is already the endpoint's whole window.
	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget.capacityUsed = 16*mib - 32*1024
	group.racingRuntime.mu.Unlock()
	require.Equal(t, []int64{32 * 1024}, vaneTicketBytes(group.reserveCapacityBudgetBytes(1, 32*1024, clock.Now())),
		"a small endpoint still gets its full window")
}

// TestVaneCapacityCheckSkipsTruncatedTailReservation pins the capacity
// consumer: with only ~512KiB left in its sub-quota the probe is not called at
// all (budget-denied) instead of returning a truncated reading that would be
// booked as measured/paced.
func TestVaneCapacityCheckSkipsTruncatedTailReservation(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
	require.NoError(t, err)
	group.racing.url = endpoint
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	var calls atomic.Int32
	group.racing.capacity = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		calls.Add(1)
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: vaneVerifyProbeBytes, duration: 2 * time.Second, lowerBoundBPS: 40_000_000}
	}
	const mib = int64(1 << 20)
	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now(), capacityUsed: 16*mib - 512*1024}
	group.racingRuntime.mu.Unlock()

	slowWindow := vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	require.Nil(t, flow.observe(slowWindow))
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "capacity-check", "budget-denied") == 1
	}, time.Second, time.Millisecond)
	require.Zero(t, calls.Load(), "a truncated tail is not a capacity measurement")
	require.Zero(t, group.VaneDiagnostics().Counters.CapacityPaced, "a truncated reading must never read as paced")
	require.Zero(t, countVaneEvents(group, "low-window-graced", "verified-paced"))
}

// TestVaneReprobeSkipsTruncatedTailReservation pins the re-probe consumer:
// with less than one full window left, no attempt is marked (so the 30-minute
// cooldown is not burned) and no capability record is written.
func TestVaneReprobeSkipsTruncatedTailReservation(t *testing.T) {
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, clock := newVaneReprobeGroup(t, alpha, beta)
	var probes atomic.Int32
	group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		probes.Add(1)
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 50_000_000, capHit: true}
	}
	const mib = int64(1 << 20)
	group.racingRuntime.mu.Lock()
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now(), reprobeUsed: 16*mib - mib}
	group.racingRuntime.mu.Unlock()

	runVaneReprobeBatch(group)

	require.Zero(t, probes.Load(), "a truncated tail funds no probe")
	require.Equal(t, 1, countVaneEvents(group, "reprobe-budget-denied", "budget-denied"))
	group.racingRuntime.mu.Lock()
	require.Empty(t, group.racingRuntime.reprobeLastAttempt, "no attempt cooldown is burned")
	require.Empty(t, group.racingRuntime.capabilities, "no capability record is written")
	group.racingRuntime.mu.Unlock()
	require.Zero(t, group.VaneDiagnostics().Counters.ReprobeCount)
}
