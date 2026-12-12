package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// CALENDAR-HOUR BUDGET WINDOW: the racing budget covers one calendar hour, not
// the first hour after process start. 2026-12-03 evening verification showed
// idle-day exploration draining a process-start window before the 4K peak, so
// demand raced with a spent budget for ~58 minutes. A window whose calendar
// hour lapsed resets even with budget spent (nothing still reserved), while
// the 64MB/h cap itself is unchanged — within any single calendar hour at most
// one window is live.
func TestVaneBudgetHourElapsed(t *testing.T) {
	base := time.Date(2026, 12, 3, 19, 45, 0, 0, time.Local)
	require.False(t, vaneBudgetHourElapsed(time.Time{}, base), "zero start is never elapsed")
	require.False(t, vaneBudgetHourElapsed(base, base), "same instant is not elapsed")
	require.False(t, vaneBudgetHourElapsed(base, base.Add(time.Minute)), "same calendar hour is not elapsed")
	require.False(t, vaneBudgetHourElapsed(base, base.Add(14*time.Minute)), "still inside the opening hour")
	require.True(t, vaneBudgetHourElapsed(base, base.Add(15*time.Minute)), "crossing the hour boundary lapses the window")
	require.True(t, vaneBudgetHourElapsed(base, base.Add(90*time.Minute)), "a later hour also lapses the window")
	require.False(t, vaneBudgetHourElapsed(base.Add(time.Hour), base), "clock moving backwards never lapses")
}

// PROBE-EVIDENCE-FADE: probe evidence holds full weight through the fresh TTL
// and then fades linearly to zero across one more TTL. The 2026-12-03 evening
// oscillation lost a p10=35M node within five minutes of its probe because the
// TTL edge switched the evidence off instantly.
func TestVaneProbeEvidenceFreshness(t *testing.T) {
	observed := time.Date(2026, 12, 3, 20, 0, 0, 0, time.Local)
	require.Equal(t, 1.0, vaneProbeEvidenceFreshness(observed.Add(time.Minute), observed))
	require.Equal(t, 1.0, vaneProbeEvidenceFreshness(observed.Add(vaneRacingCapabilityTTL), observed), "full weight through the fresh TTL")
	require.InDelta(t, 0.5, vaneProbeEvidenceFreshness(observed.Add(vaneRacingCapabilityTTL+vaneRacingCapabilityTTL/2), observed), 0.001, "mid-fade halves the weight")
	require.InDelta(t, 0.1, vaneProbeEvidenceFreshness(observed.Add(vaneRacingCapabilityTTL+9*time.Minute), observed), 0.001, "fade tail")
	require.Equal(t, 0.0, vaneProbeEvidenceFreshness(observed.Add(2*vaneRacingCapabilityTTL), observed), "fade window ends at zero")
	require.Equal(t, 0.0, vaneProbeEvidenceFreshness(observed.Add(3*vaneRacingCapabilityTTL), observed), "beyond the fade window is zero")
}

// The admission snapshot (prepare/commit) must stay at the fresh TTL — an aged
// record may soften a score but never skip a probe — while the scoring
// snapshot returns fade-window records for PROBE-EVIDENCE-PICK.
func TestVaneCapabilitySnapshotsWindowSplit(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	t.Cleanup(func() { _ = group.Close() })

	lease := vaneMemberLease{name: "fading", identity: "fading-id", epoch: 1}
	now := clock.Now()
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
		lowerBoundBPS: 1_000_000, bytes: 1000,
		observedAt: now.Add(-vaneRacingCapabilityTTL - time.Minute),
	}
	group.racingRuntime.mu.Unlock()

	fade := now.Add(-vaneRacingCapabilityTTL - time.Minute)
	_, admitted := group.snapshotFreshCapabilities(now)[lease]
	require.False(t, admitted, "an 11-minute-old record must not admit a challenger")
	_, scored := group.snapshotCapabilitiesForScoring(now)[vaneCapNameIdentity{name: lease.name, identity: lease.identity}]
	require.True(t, scored, "an 11-minute-old record must still fade the score")

	past := now.Add(-2*vaneRacingCapabilityTTL - time.Minute)
	group.racingRuntime.mu.Lock()
	group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
		lowerBoundBPS: 1_000_000, bytes: 1000, observedAt: past,
	}
	group.racingRuntime.mu.Unlock()
	_, scored = group.snapshotCapabilitiesForScoring(now)[vaneCapNameIdentity{name: lease.name, identity: lease.identity}]
	require.False(t, scored, "a record past the fade window must leave the scoring snapshot too")
	require.True(t, fade.Before(now))
}
