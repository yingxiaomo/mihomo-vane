package outboundgroup

// #299 P2 regressions.
//
// (7) A liveness verdict is a statement about one target, not about the node:
// nodePathDead handshakes the flow's own f.target:f.port, so the cache key must
// carry that target. Keyed by node name+identity only, one host's alive verdict
// vouched for every other host on the node for up to vaneLivenessTrustMax
// (2 min) and one host's failure convicted all of them, charging a full switch
// and a landing penalty for targets that were never checked.
//
// (11) The §E valve judges a sub-gate window's trickle by RATE. The conn's
// window can be far longer than the nominal 5 s (a slow flow's segment
// accumulates across gaps up to vaneSegmentMaxAge), so an absolute 1 KiB floor
// excused 600 B/30 s (~160 bps) and 1 KiB/60 s (~136 bps) as "delivery",
// resetting the valve streak while a trickle kept refreshing last-read and kept
// long-stall from firing too.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// vaneP2FlowOnAlpha builds a second flow on the same node and identity as the
// idle rig's flow, with its own target. Identity and epoch are copied from the
// committed pick, the way DialContext binds them.
func vaneP2FlowOnAlpha(t *testing.T, rig *vaneIdleSocketRig, host string, port uint16) *vaneFlow {
	t.Helper()
	metadata := &C.Metadata{Host: host, DstPort: port, NetWork: C.TCP}
	flow := newVaneFlow(rig.group, "alpha", metadata)
	require.NotNil(t, flow)
	flow.identity, flow.nodeEpoch = rig.idle.identity, rig.idle.nodeEpoch
	t.Cleanup(flow.releaseActiveFlowCount)
	return flow
}

func vaneP2PathDeadAt(flow *vaneFlow) time.Time {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.pathDeadAt
}

// vaneP2AdvancePastSilence moves the clock past both the flow's stall tolerance
// and the sibling liveness window, so neither flow's recent delivery excuses
// the other and the watchdog judges the silence.
func vaneP2AdvancePastSilence(t *testing.T, rig *vaneIdleSocketRig, flow *vaneFlow) {
	t.Helper()
	advance := stallToleranceForTest(t, flow)
	if advance < vaneSiblingLiveness+time.Second {
		advance = vaneSiblingLiveness + time.Second
	}
	rig.clock.Advance(advance + 10*time.Second)
}

// #299(7): two flows on the SAME node and identity but different hosts. The
// host that answers is alive; the host that does not is dead. Each target gets
// its own handshake, and only the dead one records pathDeadAt.
func TestVaneP2LivenessVerdictsAreTargetScoped(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	aliveHost := rig.metadata.Host
	deadFlow := vaneP2FlowOnAlpha(t, rig, "rr-dead.googlevideo.com", 443)

	var handshakes atomic.Int32
	rig.group.racing.liveness = func(_ context.Context, proxy C.Proxy, host string, port uint16) bool {
		require.Equal(t, "alpha", proxy.Name(), "the node that carries the flow is asked")
		require.Equal(t, uint16(443), port)
		handshakes.Add(1)
		return host == aliveHost
	}

	rig.deliver(rig.idle, 40_000_000)
	rig.deliver(deadFlow, 40_000_000)
	vaneP2AdvancePastSilence(t, rig, deadFlow)

	rig.idle.observeSyntheticStall(rig.clock.Now())
	deadFlow.observeSyntheticStall(rig.clock.Now())

	require.Equal(t, int32(2), handshakes.Load(),
		"each target must be handshaked once: one target's verdict must not be reused for another")
	require.True(t, vaneP2PathDeadAt(rig.idle).IsZero(),
		"the alive target must not be convicted by another target's dead verdict")
	require.False(t, vaneP2PathDeadAt(deadFlow).IsZero(),
		"the dead target must be convicted on its own handshake")
}

// #299(7): a non-443 check is dial-only — a weaker conclusion than a 443 TLS
// handshake. Its "alive" must not be reused by a 443 flow on the same node and
// host: the port is part of what was verified.
func TestVaneP2LivenessWeakNonTLSVerdictIsNotReusedBy443(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	plain := vaneP2FlowOnAlpha(t, rig, "rr-port.googlevideo.com", 8443)
	tlsFlow := vaneP2FlowOnAlpha(t, rig, "rr-port.googlevideo.com", 443)

	var handshakes atomic.Int32
	// Mirrors livenessVanePath: a completed dial is "alive" for non-443, while
	// 443 has to survive a TLS handshake (which this fake never grants).
	rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, port uint16) bool {
		handshakes.Add(1)
		return port != 443
	}

	rig.deliver(plain, 40_000_000)
	rig.deliver(tlsFlow, 40_000_000)
	vaneP2AdvancePastSilence(t, rig, tlsFlow)

	plain.observeSyntheticStall(rig.clock.Now())
	tlsFlow.observeSyntheticStall(rig.clock.Now())

	require.Equal(t, int32(2), handshakes.Load(),
		"the dial-only verdict for 8443 must not answer for the 443 flow")
	require.True(t, vaneP2PathDeadAt(plain).IsZero(), "the dial-only path completed: alive")
	require.False(t, vaneP2PathDeadAt(tlsFlow).IsZero(),
		"the 443 flow must be judged on its own TLS handshake, not the 8443 dial")
}

func vaneP2ValveStreak(flow *vaneFlow) int {
	flow.mu.Lock()
	defer flow.mu.Unlock()
	return flow.valveEmptyWindows
}

// #299(11): the valve's trickle decision is a rate. Windows whose delivery
// rate is below vaneValveMinWindowBPS count as empty no matter how many bytes
// they carried in total; a genuine trickle clears the streak.
func TestVaneP2EmptyWindowRateNormalized(t *testing.T) {
	newValveFlow := func(t *testing.T) (*Vane, *vaneFlow) {
		t.Helper()
		group, _, _, _, _, flow, _, _, _, _ := newValveRig(t, 2_000_000)
		return group, flow
	}

	t.Run("1200B over 30s counts as empty", func(t *testing.T) {
		group, flow := newValveFlow(t)
		flow.noteEmptyWindow(1200, 30*time.Second)
		require.Equal(t, 1, vaneP2ValveStreak(flow),
			"1200B/30s is ~320bps: the old absolute floor wrongly cleared the streak")
		flow.noteEmptyWindow(1200, 30*time.Second)
		require.Equal(t, 0, vaneP2ValveStreak(flow))
		require.Equal(t, 1, valveEventCount(t, group), "two normalized-empty windows fire the valve")
	})

	t.Run("600B over 30s counts as empty", func(t *testing.T) {
		_, flow := newValveFlow(t)
		flow.noteEmptyWindow(600, 30*time.Second)
		require.Equal(t, 1, vaneP2ValveStreak(flow))
	})

	t.Run("1KiB over 60s counts as empty", func(t *testing.T) {
		_, flow := newValveFlow(t)
		flow.noteEmptyWindow(vaneValveMinWindowBytes, time.Minute)
		require.Equal(t, 1, vaneP2ValveStreak(flow),
			"the byte floor alone is not delivery: 1KiB/60s is ~136bps")
	})

	t.Run("6KiB over 6s clears the streak", func(t *testing.T) {
		group, flow := newValveFlow(t)
		flow.noteEmptyWindow(0, vaneThroughputWindow)
		require.Equal(t, 1, vaneP2ValveStreak(flow))
		flow.noteEmptyWindow(6*1024, 6*time.Second)
		require.Equal(t, 0, vaneP2ValveStreak(flow), "~8kbps is a real trickle, not an empty window")
		require.Zero(t, valveEventCount(t, group))
	})

	t.Run("1KiB over 5s clears the streak", func(t *testing.T) {
		group, flow := newValveFlow(t)
		flow.noteEmptyWindow(0, vaneThroughputWindow)
		flow.noteEmptyWindow(vaneValveMinWindowBytes, vaneThroughputWindow)
		require.Equal(t, 0, vaneP2ValveStreak(flow),
			"the nominal 1KiB/5s window sits exactly on the rate floor and still counts as delivery")
		require.Zero(t, valveEventCount(t, group),
			"the exact-boundary window must not trip the valve: a threshold a hair above it must fail here")
	})
}

// #299(11): the hook must report the window's own length, captured before the
// segment is cleared. A slow flow settles a window far longer than the nominal
// 5 s, and passing the constant instead would make every long slow window look
// like a 5-second trickle.
func TestVaneP2ConnSlowWindowReportsItsLength(t *testing.T) {
	type window struct {
		bytes int64
		age   time.Duration
	}
	clock := newVaneConnTestClock()
	var got []window
	reads := []vaneConnTestRead{
		{payload: make([]byte, 600)},
		{payload: make([]byte, 600)},
	}
	observed := newVaneObservedConn(&vaneConnTestConn{reads: reads}, clock, nil, nil).(*vaneObservedConn)
	observed.setOnEmptyWindow(func(bytes int64, age time.Duration) {
		got = append(got, window{bytes, age})
	})

	_, err := observed.Read(make([]byte, 600))
	require.NoError(t, err)
	clock.Advance(30 * time.Second)
	_, err = observed.Read(make([]byte, 600))
	require.NoError(t, err)

	require.Equal(t, []window{{1200, 30 * time.Second}}, got,
		"the hook reports the settled window's own duration, not vaneThroughputWindow")
}
