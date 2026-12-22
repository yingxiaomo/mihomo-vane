package outboundgroup

import (
	"context"
	"net/url"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// TestVaneObservationWritersShareAcrossRetirement pins the #270 item 13
// disposition: pure observation writers intentionally carry no reload fence.
// Reload closes the old group (executor ApplyConfig) while its connections
// keep carrying real traffic, and those measurements feed the canonical
// node archive the successor reads — the sharing
// TestVaneLearningReloadSharesMetricsButRejectsStalePruning pins for the
// supersede half. Control state, pruning, and dial bookkeeping are fenced
// (#292); observations are not, by design. Fencing them would discard real
// measurements after every reload, so item 13 closes as designed behavior,
// not a defect.
func TestVaneObservationWritersShareAcrossRetirement(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 100, time.Hour, newVaneTestProxy("alpha", true, true))
	require.NoError(t, group.Close())

	now := clock.Now()
	group.observeConnectEpochIdentity("alpha", "test:alpha", 0, vaneTransportTCP, now, 50*time.Millisecond)
	group.observeResponseEpochIdentity("alpha", "test:alpha", 0, vaneTransportTCP, now, 80*time.Millisecond)
	group.observeThroughputEpochIdentity("alpha", "test:alpha", 0, vaneTransportTCP, now, 50_000_000)
	group.recordLatencyIdentity("alpha", "test:alpha", 0, 60*time.Millisecond)
	group.recordCumulativeLossIdentity("alpha", "test:alpha", 0, vaneConnectionCloseObservation{
		LossSupported: true, SegsOut: 1000, RetransSegs: 10,
	})
	group.recordCloseProfileIdentity("alpha", "test:alpha", 0, vaneConnectionCloseObservation{
		Age: 30 * time.Second, TotalReadBytes: 8 << 20,
	})

	group.mu.Lock()
	state := group.nodes["alpha"]
	require.NotNil(t, state)
	require.True(t, state.tcp.connect.fast.valid, "connect observation books from a retired group")
	require.True(t, state.tcp.response.fast.valid, "response observation books from a retired group")
	require.True(t, state.tcp.throughput.fast.valid, "throughput observation books from a retired group")
	require.Equal(t, 50_000_000.0, state.maxDownloadRate)
	require.Equal(t, uint64(1), state.latencySamples)
	require.Equal(t, uint64(1000), state.cumulSent)
	require.Equal(t, uint64(8<<20), state.downloadTotal)
	group.mu.Unlock()
}

// TestVaneRaceDrainAbandonsOnGroupCancel pins #270 item 9: after a winner
// commits, the surplus-outcome drain must not hold the race slot on a probe
// that ignores cancellation. Group cancel (or the round deadline) abandons
// the drain; budget settlement lives in the probe goroutine, so nothing
// leaks.
func TestVaneRaceDrainAbandonsOnGroupCancel(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
	defer func() { _ = group.Close() }()
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.budgetBytesHour = 64 << 20

	release := make(chan struct{})
	stuckStarted := make(chan struct{})
	group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		if proxy.Name() == "gamma" {
			close(stuckStarted)
			<-release // ignores ctx entirely: the drain must not wait on it
			return vaneProbeResult{reason: "canceled"}
		}
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 30_000_000, capHit: true}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-drain.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	won := make(chan string, 1)
	done := make(chan struct{})
	scheduled, reason := group.scheduleReconnectRace(request,
		func(r vaneRaceResult) { won <- r.winner.name },
		func() { close(done) })
	require.True(t, scheduled, reason)

	select {
	case winner := <-won:
		require.Equal(t, "beta", winner)
	case <-time.After(2 * time.Second):
		t.Fatal("winner never committed")
	}
	select {
	case <-stuckStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stuck probe never started")
	}

	// The winner is committed and the drain is parked on gamma. Canceling
	// the group must release the race slot promptly.
	group.stopRacing()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drain held the race slot past group cancel")
	}
	close(release)
}

// TestVaneCapacityBudgetCarriesReservationAcrossHour pins #270 item 9: a
// capacity reservation outstanding across the hour rollover still counts
// against the new hour's sub-quota, exactly like a race reservation. Zeroing
// capacityReserved at rollover let the cross-hour settlement subtract from
// the new hour's reservations and over-allocate the sub-quota.
func TestVaneCapacityBudgetCarriesReservationAcrossHour(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	const mib = int64(1 << 20)
	group.racing.budgetBytesHour = 64 * mib // capacity sub-quota: 16 MiB
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now()}

	old := group.reserveCapacityBudgetBytes(2, 8*mib, clock.Now())
	require.Equal(t, []int64{8 * mib, 8 * mib}, vaneTicketBytes(old), "the sub-quota funds two 8 MiB checks")

	clock.Advance(time.Hour)
	require.Empty(t, group.reserveCapacityBudgetBytes(1, 8*mib, clock.Now()),
		"outstanding capacity reservations still count after rollover")

	group.settleCapacityBudget(old[0], 8*mib)
	group.racingRuntime.mu.Lock()
	budget := group.racingRuntime.budget
	group.racingRuntime.mu.Unlock()
	require.EqualValues(t, 8*mib, budget.capacityReserved, "one carry-in reservation remains")
	require.EqualValues(t, 8*mib, budget.capacityUsed, "settlement charges the settlement hour")
	require.EqualValues(t, 8*mib, budget.reserved, "shared reservation accounting is untouched")
	require.EqualValues(t, 8*mib, budget.used)
	require.Empty(t, group.reserveCapacityBudgetBytes(1, 8*mib, clock.Now()),
		"used plus outstanding still fills the sub-quota")

	group.settleCapacityBudget(old[1], 8*mib)
	clock.Advance(time.Hour)
	require.Equal(t, []int64{8 * mib}, vaneTicketBytes(group.reserveCapacityBudgetBytes(1, 8*mib, clock.Now())),
		"a clean hour funds capacity checks again")
}
