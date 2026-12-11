package outboundgroup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneCloseWaitsForWatchdog pins #268: Close must wait (bounded) for the
// stall ticker to exit, so a closed group leaves no residual tick goroutine
// behind for a goleak check to catch.
func TestVaneCloseWaitsForWatchdog(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 100, time.Hour)
	group.trackFlow(&vaneFlow{})
	require.NoError(t, group.Close())

	group.watchdogMu.Lock()
	done := group.watchdogDone
	group.watchdogMu.Unlock()
	require.NotNil(t, done, "a tracked flow starts the watchdog")

	select {
	case <-done:
	default:
		t.Fatal("Close returned before the watchdog tick exited")
	}
}

// TestVaneCloseWithoutFlowsDoesNotBlock guards the no-flow case: Close must not
// wait on a watchdog that never started.
func TestVaneCloseWithoutFlowsDoesNotBlock(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 100, time.Hour)
	start := time.Now()
	require.NoError(t, group.Close())
	require.Less(t, time.Since(start), time.Second, "Close with no flows must not wait for a watchdog")
}
