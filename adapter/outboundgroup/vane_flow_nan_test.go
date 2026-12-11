package outboundgroup

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneUpdateSteadyLockedRejectsNonFinite pins #258 item 2 (same class as
// the target-evidence NaN leak): updateSteadyLocked used to accept a NaN/Inf
// sample (NaN <= 0 is false). The first window seeds steadyBPS directly, so
// one NaN sample poisoned the EMA forever — every later window folded NaN
// into NaN with no recovery path. Non-finite rates must be dropped.
func TestVaneUpdateSteadyLockedRejectsNonFinite(t *testing.T) {
	f := &vaneFlow{}
	f.mu.Lock()
	defer f.mu.Unlock()

	f.updateSteadyLocked(math.NaN())
	require.Zero(t, f.steadyBPS, "NaN must not seed the steady rate")
	require.Zero(t, f.steadyWindows)

	f.updateSteadyLocked(math.Inf(1))
	require.Zero(t, f.steadyBPS, "+Inf must not seed the steady rate")
	require.Zero(t, f.steadyWindows)

	// Positive control: a finite rate seeds.
	f.updateSteadyLocked(8_000_000)
	require.Equal(t, 8_000_000.0, f.steadyBPS)
	require.Equal(t, 1, f.steadyWindows)

	// A NaN window after seeding must not poison the EMA.
	f.updateSteadyLocked(math.NaN())
	require.Equal(t, 8_000_000.0, f.steadyBPS, "NaN must not poison the seeded steady rate")
	require.Equal(t, 1, f.steadyWindows)
}

// TestVaneObserveRejectsNonFiniteRate pins the observe() entry guard: a NaN
// sample used to pass the `<= 0` check and be treated as a healthy window —
// it decayed the low streak, cleared the in-flight race token and refreshed
// lastNonLowAt, i.e. garbage masquerading as recovery. A non-finite sample
// is not a window at all and must change no flow state.
func TestVaneObserveRejectsNonFiniteRate(t *testing.T) {
	_, _, flow := newVaneObservationRig(t, vaneSwitchLive)

	// Seed a low streak so a false "healthy" window is observable.
	flow.mu.Lock()
	flow.lowWindows = 2
	flow.mu.Unlock()

	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: math.NaN(),
		TotalBytes:    8 * 1024 * 1024,
		Age:           20 * time.Second,
	}))

	flow.mu.Lock()
	defer flow.mu.Unlock()
	require.Equal(t, 2, flow.lowWindows, "a NaN window must not decay the low streak")
	require.Zero(t, flow.steadyWindows, "a NaN window must not seed the steady rate")
	require.True(t, flow.lastNonLowAt.IsZero(), "a NaN window must not mark the flow recently-fast")
}
