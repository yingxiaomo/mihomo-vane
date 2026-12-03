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

// NO-EVIDENCE-04: the observe path shares the same skip. It only reports, so
// a wired-up regression that let it schedule a probe would burn the budget
// while proving nothing — the exact case the live tests cannot catch.
func TestVaneNoEvidenceProbeSkipsBufferedBurstObserve(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchObserve)
	require.Nil(t, flow.observe(vaneThroughputObservation{
		BitsPerSecond: 20_000_000, TotalBytes: 8 << 20, Age: 20 * time.Second,
	}))
	tol := stallToleranceForTest(t, flow)
	clock.Advance(tol + time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""),
		"observe mode must not schedule a probe for a paused player's first silent window")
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

func TestVaneLiveRaceScheduleFailureRecordsOneSuppression(t *testing.T) {
	for _, hasChallenger := range []bool{false, true} {
		name, wantReason := "without-challenger", "group-closed"
		if hasChallenger {
			name, wantReason = "without-evidence", "no-evidence-candidate"
		}
		t.Run(name, func(t *testing.T) {
			group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
			if !hasChallenger {
				alternate := "beta"
				if flow.candidate == alternate {
					alternate = "alpha"
				}
				group.mu.Lock()
				group.coolNodeLocked(alternate, clock.Now().Add(time.Hour), false)
				group.mu.Unlock()
			}
			group.stopRacing() // Make scheduling fail without closing the flow or selector.
			for i := 0; i < 3; i++ {
				clock.Advance(5 * time.Second)
				require.Nil(t, flow.observe(vaneObservationLowSample()))
			}
			require.Equal(t, 1, countVaneEvents(group, "reconnect-suppressed", ""))
			require.Equal(t, 1, countVaneEvents(group, "reconnect-suppressed", wantReason))
		})
	}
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
