package outboundgroup

import (
	"context"
	"errors"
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

// TestVaneListenPacketAfterCloseRejected pins #256: UDP listen after Close is
// rejected the same way TCP dial is — ListenPacketContext had no closed check.
func TestVaneListenPacketAfterCloseRejected(t *testing.T) {
	clock := newVaneConnTestClock()
	a := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)
	require.NoError(t, group.Close())

	_, err := group.ListenPacketContext(context.Background(),
		&C.Metadata{NetWork: C.UDP, Host: "closed.example", DstPort: 443})
	require.ErrorIs(t, err, errVaneClosed)
}

// TestVaneDialRacingCloseDiscardsConn pins the #256 DialContext TOCTOU: a dial
// that is in flight when Close lands must not hand out a live connection.
// Deterministic: the proxy dial blocks until the test closes the group, so the
// Close is guaranteed to land mid-dial — no timing loop.
func TestVaneDialRacingCloseDiscardsConn(t *testing.T) {
	clock := newVaneConnTestClock()
	a := newVaneTestProxy("alpha", true, true)
	conn := &vaneConnTestConn{}
	a.dialConn = conn
	entered := make(chan struct{})
	release := make(chan struct{})
	a.dialHook = func() {
		close(entered)
		<-release
	}
	group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)

	type dialResult struct {
		conn C.Conn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		gotConn, err := group.DialContext(context.Background(),
			&C.Metadata{NetWork: C.TCP, Host: "race.example", DstPort: 443})
		result <- dialResult{conn: gotConn, err: err}
	}()

	// The dial is blocked inside the proxy: close the group, then let it go.
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not reach the proxy")
	}
	require.NoError(t, group.Close())
	close(release)

	select {
	case r := <-result:
		require.ErrorIs(t, r.err, errVaneClosed)
		require.Nil(t, r.conn, "no connection may escape through a closed group")
	case <-time.After(5 * time.Second):
		t.Fatal("DialContext did not return after the proxy dial finished")
	}
	require.Equal(t, 1, conn.closeCalls, "the discarded connection must be closed")
}

// TestVaneListenPacketRacingCloseDiscardsConn pins the same #256 TOCTOU on the
// UDP path: a listen in flight when Close lands must not hand out a live
// packet conn. Same deterministic blocking-hook shape as the TCP test.
func TestVaneListenPacketRacingCloseDiscardsConn(t *testing.T) {
	clock := newVaneConnTestClock()
	a := newVaneTestProxy("alpha", true, true)
	packetConn := &vanePacketConnTestFake{}
	a.packetConn = packetConn
	entered := make(chan struct{})
	release := make(chan struct{})
	a.packetHook = func() {
		close(entered)
		<-release
	}
	group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)

	type listenResult struct {
		conn C.PacketConn
		err  error
	}
	result := make(chan listenResult, 1)
	go func() {
		gotConn, err := group.ListenPacketContext(context.Background(),
			&C.Metadata{NetWork: C.UDP, Host: "race.example", DstPort: 443})
		result <- listenResult{conn: gotConn, err: err}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("listen did not reach the proxy")
	}
	require.NoError(t, group.Close())
	close(release)

	select {
	case r := <-result:
		require.ErrorIs(t, r.err, errVaneClosed)
		require.Nil(t, r.conn, "no packet conn may escape through a closed group")
	case <-time.After(5 * time.Second):
		t.Fatal("ListenPacketContext did not return after the proxy listen finished")
	}
	require.Equal(t, 1, packetConn.closeCalls, "the discarded packet conn must be closed")
}

// TestVaneDialFailureRacingCloseBooksNothing pins the #256 adjacent gap: a
// dial that FAILS while the group closes mid-dial must return the dial error
// but book no shared state — no failure sample, no cooldown — from the
// retired group. Same deterministic blocking-hook shape as the TOCTOU tests.
// The positive control proves the same failure is booked when the group is
// alive, so the assertions cannot pass vacuously.
func TestVaneDialFailureRacingCloseBooksNothing(t *testing.T) {
	dialErr := errors.New("dial refused")

	t.Run("close mid-dial failure books nothing", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := newVaneTestProxy("alpha", true, true)
		a.dialErr = dialErr
		entered := make(chan struct{})
		release := make(chan struct{})
		a.dialHook = func() {
			close(entered)
			<-release
		}
		group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)

		result := make(chan error, 1)
		go func() {
			_, err := group.DialContext(context.Background(),
				&C.Metadata{NetWork: C.TCP, Host: "race.example", DstPort: 443})
			result <- err
		}()

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("dial did not reach the proxy")
		}
		require.NoError(t, group.Close())
		close(release)

		select {
		case err := <-result:
			require.ErrorIs(t, err, dialErr, "the caller still gets the dial error")
		case <-time.After(5 * time.Second):
			t.Fatal("DialContext did not return after the proxy dial failed")
		}

		group.mu.Lock()
		cooldowns := len(group.cooldowns)
		var failures uint64
		if state := group.nodes["alpha"]; state != nil {
			failures = state.failureCount
		}
		group.mu.Unlock()
		require.Zero(t, cooldowns, "a retired group must not write a cooldown")
		require.Zero(t, failures, "a retired group must not book a failure sample")
	})

	t.Run("live group failure is booked", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := newVaneTestProxy("alpha", true, true)
		a.dialErr = dialErr
		group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)
		defer func() { _ = group.Close() }()

		_, err := group.DialContext(context.Background(),
			&C.Metadata{NetWork: C.TCP, Host: "race.example", DstPort: 443})
		require.ErrorIs(t, err, dialErr)

		group.mu.Lock()
		cooldowns := len(group.cooldowns)
		var failures uint64
		if state := group.nodes["alpha"]; state != nil {
			failures = state.failureCount
		}
		group.mu.Unlock()
		require.Equal(t, 1, cooldowns, "a live group cools the failed target")
		require.Equal(t, uint64(1), failures, "a live group books the failure sample")
	})
}
