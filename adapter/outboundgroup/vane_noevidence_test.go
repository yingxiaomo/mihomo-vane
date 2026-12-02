package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// NO-EVIDENCE-01: a silent window that follows a fast burst is a paused
// player, not a slow node; the first one must not spend the probe budget.
func TestVaneNoEvidenceProbeSkipsBufferedBurst(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 20_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second,
	}))
	tol := stallToleranceForTest(t, flow)
	clock.Advance(tol + time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""),
		"one silent window after a fast burst is not a stall")
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.ProbeSkippedNoEvidence)
}

// NO-EVIDENCE-02: a second consecutive silent window is a real stall and may
// fund the probe that looks for a challenger.
func TestVaneNoEvidenceProbeAfterTwoSilentWindows(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 20_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second,
	}))
	tol := stallToleranceForTest(t, flow)
	clock.Advance(tol + time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
	clock.Advance(11 * time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""),
		"the second silent window funds the probe")
}

// NO-EVIDENCE-03: a silent window after a low sample is a stall even on the
// first tick; only the fast-burst case waits for a second window.
func TestVaneNoEvidenceProbeAfterLowSample(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 2_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second,
	}))
	tol := stallToleranceForTest(t, flow)
	clock.Advance(tol + time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""),
		"a low sample followed by silence is a real stall")
}
