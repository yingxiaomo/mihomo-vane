package outboundgroup

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// TestVaneLivenessSlotAtomicCap pins #256: concurrent watchdog pool workers
// claim the per-tick liveness slots with an add-then-check, so the cap can
// never be over-spent the way a load-then-add race allowed.
func TestVaneLivenessSlotAtomicCap(t *testing.T) {
	var a Vane
	a.livenessThisTick.Store(0)

	var wg sync.WaitGroup
	var granted atomic.Int32
	const workers = 200
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.claimLivenessSlot() {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()

	require.LessOrEqual(t, granted.Load(), int32(vaneLivenessPerTick),
		"the tick must never grant more than vaneLivenessPerTick handshakes")
	require.Equal(t, int32(vaneLivenessPerTick), granted.Load(),
		"exactly the cap is granted when the pool is contended")
	require.Equal(t, int32(vaneLivenessPerTick), a.livenessThisTick.Load(),
		"the tally matches the granted slots after all losers roll back")
}

// TestVaneDialAfterCloseRejected pins #256: a stale group reference must not
// open a fresh connection through a group that has already been closed.
func TestVaneDialAfterCloseRejected(t *testing.T) {
	clock := newVaneConnTestClock()
	a := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)
	require.NoError(t, group.Close())

	_, err := group.DialContext(context.Background(),
		&C.Metadata{NetWork: C.TCP, Host: "closed.example", DstPort: 443})
	require.ErrorIs(t, err, errVaneClosed)
}
