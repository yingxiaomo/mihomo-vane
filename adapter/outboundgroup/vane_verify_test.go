package outboundgroup

import (
	"context"
	"net"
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

// VERIFY-STALL-02: the production handshake answers "alive" for a TLS endpoint
// reachable through the node, "dead" for an endpoint that never answers, and
// "dead" once nothing listens there.
func TestVaneLivenessHandshake(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)
	proxy := newVaneNetworkTestProxy("probe")

	conn, err := dialVaneTarget(t.Context(), proxy, host, uint16(port))
	require.NoError(t, err)
	require.True(t, vaneTLSHandshake(t.Context(), conn, host), "a TLS endpoint that answers is alive")
	require.NoError(t, conn.Close())

	// An endpoint that accepts and then stays silent must not read as alive.
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = blackhole.Close() }()
	go func() {
		for {
			silent, err := blackhole.Accept()
			if err != nil {
				return
			}
			defer func() { _ = silent.Close() }()
		}
	}()
	silentHost, silentPortText, _ := net.SplitHostPort(blackhole.Addr().String())
	silentPort, _ := strconv.Atoi(silentPortText)
	silentConn, err := dialVaneTarget(t.Context(), proxy, silentHost, uint16(silentPort))
	require.NoError(t, err)
	shortCtx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	require.False(t, vaneTLSHandshake(shortCtx, silentConn, silentHost), "a silent endpoint is not alive")
	cancel()
	_ = silentConn.Close()

	_, err = dialVaneTarget(t.Context(), proxy, "", uint16(port))
	require.Error(t, err, "a flow without a host cannot be checked")
	server.Close()
	_, err = dialVaneTarget(t.Context(), proxy, host, uint16(port))
	require.Error(t, err, "a closed endpoint is dead")
}

// VERIFY-STALL-01: silence is acted on only once the node's path to the flow's
// own target is verified dead. An alive path is an idle client, and its verdict
// is reused so an idle player costs a few handshakes instead of a switch.
func TestVaneSilentFlowWaitsForAVerifiedDeadPath(t *testing.T) {
	t.Run("alive path is an idle client", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		var handshakes atomic.Int32
		rig.group.racing.liveness = func(_ context.Context, proxy C.Proxy, host string, port uint16) bool {
			require.Equal(t, "alpha", proxy.Name(), "the node that carries the flow is asked")
			require.Equal(t, "rr-idle.googlevideo.com", host, "about the flow's own host")
			require.Equal(t, uint16(443), port)
			handshakes.Add(1)
			return true
		}
		rig.clock.Advance(stallToleranceForTest(t, rig.idle))
		for i := 0; i < 7; i++ {
			rig.clock.Advance(20 * time.Second)
			rig.idle.observeSyntheticStall(rig.clock.Now())
		}
		require.Empty(t, rig.actions, "a flow on a live path is never switched")
		// Trust doubles with each success: 60s then 120s covers the 140s of ticks.
		require.Equal(t, int32(2), handshakes.Load(), "an alive verdict is reused, not re-asked every tick")
		require.Equal(t, uint64(2), rig.group.VaneDiagnostics().Counters.LivenessAlive)
		require.Zero(t, rig.group.VaneDiagnostics().Counters.LivenessDead)
	})

	t.Run("dead path is charged in full", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		rig.deliver(rig.idle, 40_000_000)
		rig.group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return false }
		rig.clock.Advance(stallToleranceForTest(t, rig.idle) + 10*time.Second)
		rig.idle.observeSyntheticStall(rig.clock.Now())
		require.Len(t, rig.actions, 1)
		require.True(t, rig.actions[0]())
		rest, debt := rig.alphaRest()
		require.Equal(t, vaneSwitchAwayCooldown, rest, "a verified dead path is not a weak trigger")
		require.Equal(t, 1, debt)
		require.Equal(t, uint64(1), rig.group.VaneDiagnostics().Counters.LivenessDead)
	})
}

// VERIFY-PACED-01: a low window is charged to the node only once the node is
// measured at its limit. With headroom the client is pacing itself: the
// streak is dropped and no switch is prepared.
func TestVaneLowWindowWaitsForACapacityVerdict(t *testing.T) {
	newRig := func(t *testing.T, nodeBPS float64) (*Vane, *vaneConnTestClock, *vaneFlow, *atomic.Int32) {
		t.Helper()
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		endpoint, err := url.Parse("https://speed.example/__down?bytes=33554432")
		require.NoError(t, err)
		group.racing.url = endpoint
		group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
		calls := &atomic.Int32{}
		group.racing.capacity = func(_ context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
			calls.Add(1)
			require.Equal(t, "alpha", proxy.Name(), "the node that carries the flow is measured")
			require.Equal(t, int64(vaneVerifyProbeBytes), limit, "the check is capped at vaneVerifyProbeBytes")
			return vaneProbeResult{valid: true, reason: "time-hit", bytes: limit, duration: 2 * time.Second, lowerBoundBPS: nodeBPS}
		}
		return group, clock, flow, calls
	}
	// Low against the rig's 3Mbps line, well under the 40Mbps node.
	slowWindow := vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}

	t.Run("node has headroom", func(t *testing.T) {
		group, clock, flow, calls := newRig(t, 40_000_000)
		require.Nil(t, flow.observe(slowWindow))
		require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
		require.Eventually(t, func() bool { return vaneFlowLowWindows(flow) == 0 }, time.Second, time.Millisecond,
			"a paced window says nothing about the node")
		for i := 0; i < 6; i++ {
			clock.Advance(5 * time.Second)
			require.Nil(t, flow.observe(slowWindow))
		}
		require.Equal(t, int32(1), calls.Load(), "the verdict is reused while the flow stays low")
		require.Equal(t, 6, countVaneEvents(group, "low-window-graced", "verified-paced"))
		require.Zero(t, countVaneEvents(group, "reconnect-prepared", ""))
		require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.CapacityPaced)
	})

	t.Run("node is the limit", func(t *testing.T) {
		// Three megabits is under twice the 2Mbps window: no headroom.
		group, clock, flow, calls := newRig(t, 3_000_000)
		require.Nil(t, flow.observe(slowWindow))
		require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
		require.Eventually(t, func() bool { return countVaneEvents(group, "capacity-check", "limited") == 1 }, time.Second, time.Millisecond)
		for i := 0; i < vaneDefaultLowWindows; i++ {
			clock.Advance(5 * time.Second)
			require.Nil(t, flow.observe(slowWindow))
		}
		require.Equal(t, int32(1), calls.Load(), "a limited verdict is not re-asked within the low episode")
		require.Zero(t, countVaneEvents(group, "low-window-graced", "verified-paced"))
		require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""), "a starved flow still reaches the trigger")
	})

	t.Run("small flow pays for no probe", func(t *testing.T) {
		_, _, flow, calls := newRig(t, 40_000_000)
		small := slowWindow
		small.TotalBytes = 64 * 1024
		require.Nil(t, flow.observe(small))
		require.Never(t, func() bool { return calls.Load() > 0 }, 50*time.Millisecond, 5*time.Millisecond,
			"a keep-alive-sized flow is never switched, so it is never measured")
	})

	t.Run("short racing-url clamps the reservation", func(t *testing.T) {
		group, _, flow := newVaneObservationRig(t, vaneSwitchLive)
		per := int64(vaneVerifyProbeBytes) - 256*1024
		endpoint, err := url.Parse("https://speed.example/__down?bytes=" + strconv.FormatInt(per, 10))
		require.NoError(t, err)
		group.racing.url = endpoint
		group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
		group.racing.capacity = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
			return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 40_000_000, capHit: true}
		}
		require.Nil(t, flow.observe(slowWindow))
		require.Eventually(t, func() bool {
			group.racingRuntime.mu.Lock()
			defer group.racingRuntime.mu.Unlock()
			return group.racingRuntime.budget.used == per && group.racingRuntime.budget.reserved == 0
		}, time.Second, time.Millisecond, "the check reserves and spends exactly what the endpoint can serve")
	})
}
