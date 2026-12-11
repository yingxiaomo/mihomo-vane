package outboundgroup

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestVaneRequestAbortPanicStillFinalizes pins #256 P1-4: a policy action that
// panics must not stop the connection from finalizing -- onClose has to fire so
// the flow's active count is released. The panic must not escape either.
func TestVaneRequestAbortPanicStillFinalizes(t *testing.T) {
	clock := newVaneConnTestClock()
	var closes atomic.Int32
	controlled := newVaneControlledConnWithClose(&vaneConnTestConn{}, clock, nil, nil, nil,
		func(vaneConnectionCloseObservation) { closes.Add(1) })
	c, ok := controlled.(*vaneObservedConn)
	require.True(t, ok)

	require.NotPanics(t, func() {
		c.requestAbort(func() bool { panic("boom") })
	})
	require.Equal(t, int32(1), closes.Load(), "panicking action still finalizes; onClose fires exactly once")
}

// TestVaneRequestAbortNormalNotClosed guards the non-panic path: an action that
// returns false leaves the connection open, so the panic handling must not
// introduce a spurious close.
func TestVaneRequestAbortNormalNotClosed(t *testing.T) {
	clock := newVaneConnTestClock()
	var closes atomic.Int32
	controlled := newVaneControlledConnWithClose(&vaneConnTestConn{}, clock, nil, nil, nil,
		func(vaneConnectionCloseObservation) { closes.Add(1) })
	c := controlled.(*vaneObservedConn)

	c.requestAbort(func() bool { return false })
	require.Equal(t, int32(0), closes.Load(), "an action that does not close leaves onClose unfired")
	require.Equal(t, vaneConnectionOpen, c.lifecycle)
}
