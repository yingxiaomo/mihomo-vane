package outboundgroup

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// BLOCKER (review #310): a pending mark that outlived vaneLivenessPendingTTL is
// replaced by a newer claim. The old handshake can still return late: without
// an ownership token it would overwrite the newer "alive" verdict with its
// stale "dead" one and delete the new owner's mark, letting a third handshake
// start early. Only the handshake that still holds the token may record its
// verdict and clear the mark.
func TestVaneLivenessStaleHandshakeCannotStealReplacedClaim(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	flow := vaneP2FlowOnAlpha(t, rig, "a.example", 443)
	key := vaneLivenessKey{name: "alpha", identity: rig.idle.identity, target: "a.example", port: 443}

	firstEntered := make(chan struct{}, 1)
	secondEntered := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	releaseSecond := make(chan struct{})
	var firstOnce, secondOnce sync.Once
	unblockFirst := func() { firstOnce.Do(func() { close(releaseFirst) }) }
	unblockSecond := func() { secondOnce.Do(func() { close(releaseSecond) }) }
	var calls atomic.Int32
	rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
		switch calls.Add(1) {
		case 1:
			firstEntered <- struct{}{}
			<-releaseFirst
			return false
		case 2:
			secondEntered <- struct{}{}
			<-releaseSecond
			return true
		default:
			return true
		}
	}
	t.Cleanup(func() {
		unblockFirst()
		unblockSecond()
		require.Eventually(t, func() bool {
			rig.group.racingRuntime.mu.Lock()
			defer rig.group.racingRuntime.mu.Unlock()
			return len(rig.group.racingRuntime.livenessPending) == 0
		}, 2*time.Second, time.Millisecond, "the blocked handshakes finish before Close")
	})

	rig.group.livenessThisTick.Store(0)
	firstDone := make(chan struct{})
	go func() {
		rig.group.nodePathDead(flow, rig.clock.Now())
		close(firstDone)
	}()
	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first liveness handshake never started")
	}
	rig.group.racingRuntime.mu.Lock()
	firstClaim, ok := rig.group.racingRuntime.livenessPending[key]
	rig.group.racingRuntime.mu.Unlock()
	require.True(t, ok, "the first handshake owns a pending mark")
	require.NotZero(t, firstClaim.token)

	select {
	case <-firstDone:
	case <-time.After(4 * time.Second):
		t.Fatal("nodePathDead blocked past vaneLivenessSyncWait")
	}

	// The mark outlives vaneLivenessPendingTTL: the next tick replaces it.
	rig.group.livenessThisTick.Store(0)
	replacementNow := rig.clock.Now().Add(vaneLivenessPendingTTL + time.Second)
	secondDone := make(chan struct{})
	go func() {
		rig.group.nodePathDead(flow, replacementNow)
		close(secondDone)
	}()
	select {
	case <-secondEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("the replacement liveness handshake never started")
	}
	rig.group.racingRuntime.mu.Lock()
	secondClaim := rig.group.racingRuntime.livenessPending[key]
	rig.group.racingRuntime.mu.Unlock()
	require.NotEqual(t, firstClaim.token, secondClaim.token, "the expired mark is replaced by a new token")

	// The old handshake returns late with a dead verdict: it must neither
	// record over the newer claim nor delete the new owner's mark.
	unblockFirst()
	// BOUNDED WINDOW: the old goroutine gets a full, observable interval to
	// run (it is unblocked and will acquire racingRuntime.mu on its own
	// schedule). The invariant is checked continuously for the whole window,
	// so a mutant that unconditionally deletes the mark or writes the verdict
	// cannot slip past a condition that was already true before it ran.
	require.Never(t, func() bool {
		rig.group.racingRuntime.mu.Lock()
		defer rig.group.racingRuntime.mu.Unlock()
		claim, owned := rig.group.racingRuntime.livenessPending[key]
		_, recorded := rig.group.racingRuntime.liveness[key]
		return !owned || claim.token != secondClaim.token || recorded
	}, 250*time.Millisecond, 5*time.Millisecond,
		"a stale handshake must not record a verdict or delete the new pending mark")

	// The replacing handshake's alive verdict stands.
	unblockSecond()
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the replacement handshake did not complete")
	}
	rig.group.racingRuntime.mu.Lock()
	state := rig.group.racingRuntime.liveness[key]
	rig.group.racingRuntime.mu.Unlock()
	require.True(t, state.ok, "the newer alive verdict is kept")
	require.Equal(t, 1, state.successes, "the stale dead verdict did not overwrite the newer alive one")
}

// vaneLivenessBlockingClock wraps a vaneClock and blocks exactly the first
// Now() call made after arm(). It lets a test pause the owner handshake at the
// point where it takes its verdict timestamp, without touching production code.
type vaneLivenessBlockingClock struct {
	vaneClock
	armed   atomic.Bool
	blocked atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *vaneLivenessBlockingClock) arm() { c.armed.Store(true) }

func (c *vaneLivenessBlockingClock) Now() time.Time {
	if c.armed.Load() && c.blocked.CompareAndSwap(false, true) {
		close(c.entered)
		<-c.release
	}
	return c.vaneClock.Now()
}

func (c *vaneLivenessBlockingClock) unblock() {
	c.once.Do(func() { close(c.release) })
}

// BLOCKER (review #310): clearing the pending mark and writing the verdict
// must happen in one critical section. The owner handshake takes its verdict
// timestamp under racingRuntime.mu; pausing it at that Now() call holds the
// lock exactly between "mark deleted" and "verdict stored". A same-key flow
// arriving in that window must wait on the lock and reuse the owner's verdict,
// never claim a second handshake and let the owner overwrite its result.
// Splitting the delete and the recordLiveness call (the old shape) lets the
// second flow finish inside the window and fails here deterministically.
func TestVaneLivenessPendingDeleteAndVerdictAreOneCriticalSection(t *testing.T) {
	rig := newVaneIdleSocketRig(t, "beta")
	flow := vaneP2FlowOnAlpha(t, rig, "a.example", 443)
	key := vaneLivenessKey{name: "alpha", identity: rig.idle.identity, target: "a.example", port: 443}

	clock := &vaneLivenessBlockingClock{
		vaneClock: rig.clock,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	originalClock := rig.group.clock
	rig.group.clock = clock
	t.Cleanup(func() {
		clock.unblock()
		rig.group.clock = originalClock
	})

	var calls atomic.Int32
	rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
		return calls.Add(1) > 1
	}

	now := rig.clock.Now()
	rig.group.livenessThisTick.Store(0)
	clock.arm()
	firstDone := make(chan struct{})
	go func() {
		rig.group.nodePathDead(flow, now)
		close(firstDone)
	}()
	select {
	case <-clock.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first handshake never reached its verdict write")
	}

	secondDone := make(chan struct{})
	var secondDead, secondVerified bool
	go func() {
		secondDead, secondVerified = rig.group.nodePathDead(flow, now)
		close(secondDone)
	}()
	select {
	case <-secondDone:
		t.Fatal("a second flow entered the verdict window while the first handshake still held racingRuntime.mu")
	case <-time.After(150 * time.Millisecond):
	}

	clock.unblock()
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the second flow did not finish after the first handshake released the lock")
	}
	select {
	case <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the first flow did not return")
	}

	require.True(t, secondDead, "the second flow sees the owner handshake's dead verdict")
	require.True(t, secondVerified, "the verdict written under the ownership lock is reusable")
	require.EqualValues(t, 1, calls.Load(), "no second handshake was started inside the verdict window")
	rig.group.racingRuntime.mu.Lock()
	_, pending := rig.group.racingRuntime.livenessPending[key]
	state := rig.group.racingRuntime.liveness[key]
	rig.group.racingRuntime.mu.Unlock()
	require.False(t, pending, "the owner's pending mark is cleared")
	require.False(t, state.ok, "the first handshake's dead verdict stands")
	require.Zero(t, state.successes, "the second flow's alive verdict did not overwrite the owner's verdict")
}

// Nit (review #310): the pending-handshake table is bounded like the verdict
// table: past vaneLivenessPendingLimit expired marks are swept, and if every
// claim is still fresh the oldest is evicted, so a flood of keys cannot grow
// the map without bound.
func TestVaneLivenessPendingTableBounded(t *testing.T) {
	t.Run("expired marks are swept", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		now := rig.clock.Now()
		rig.group.racingRuntime.mu.Lock()
		for i := 0; i < vaneLivenessPendingLimit+8; i++ {
			key := vaneLivenessKey{name: "alpha", identity: "identity", target: "h" + strconv.Itoa(i) + ".example", port: 443}
			rig.group.racingRuntime.livenessPending[key] = vaneLivenessClaim{token: uint64(i + 1), claimedAt: now.Add(-(vaneLivenessPendingTTL + time.Second))}
		}
		rig.group.sweepLivenessPendingLocked(now, 0)
		got := len(rig.group.racingRuntime.livenessPending)
		rig.group.racingRuntime.mu.Unlock()
		require.Zero(t, got, "expired pending marks are swept once the table is over the limit")
	})

	t.Run("oldest claim evicted when all fresh", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		now := rig.clock.Now()
		rig.group.racingRuntime.mu.Lock()
		for i := 0; i < vaneLivenessPendingLimit+8; i++ {
			key := vaneLivenessKey{name: "alpha", identity: "identity", target: "h" + strconv.Itoa(i) + ".example", port: 443}
			rig.group.racingRuntime.livenessPending[key] = vaneLivenessClaim{token: uint64(i + 1), claimedAt: now}
		}
		rig.group.sweepLivenessPendingLocked(now, 0)
		got := len(rig.group.racingRuntime.livenessPending)
		rig.group.racingRuntime.mu.Unlock()
		require.Equal(t, vaneLivenessPendingLimit, got, "the pending table is bounded")
	})

	// Nit (review #310): a claim that wins a tick slot sweeps the table from
	// inside nodePathDead. Its own mark is fresh and may sort first among ties
	// on claimedAt; the sweep must still keep it, or the handshake would lose
	// the ownership proof it needs to clear the mark and record its verdict.
	t.Run("nodePathDead sweep keeps its own fresh claim", func(t *testing.T) {
		rig := newVaneIdleSocketRig(t, "beta")
		flow := vaneP2FlowOnAlpha(t, rig, "a.example", 443)
		key := vaneLivenessKey{name: "alpha", identity: rig.idle.identity, target: "a.example", port: 443}

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)
		rig.group.racing.liveness = func(_ context.Context, _ C.Proxy, _ string, _ uint16) bool {
			entered <- struct{}{}
			<-release
			return true
		}

		now := rig.clock.Now()
		rig.group.racingRuntime.mu.Lock()
		for i := 0; i < vaneLivenessPendingLimit+8; i++ {
			// Same claimedAt as the triggering claim, and a key that sorts
			// after it: without protecting the triggering token it would be
			// the first entry evicted.
			k := vaneLivenessKey{name: "alpha", identity: rig.idle.identity + "-z", target: "z" + strconv.Itoa(i) + ".example", port: 443}
			rig.group.racingRuntime.livenessPending[k] = vaneLivenessClaim{token: uint64(i + 1), claimedAt: now}
		}
		rig.group.racingRuntime.mu.Unlock()
		rig.group.livenessThisTick.Store(0)

		done := make(chan struct{})
		go func() {
			rig.group.nodePathDead(flow, now)
			close(done)
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("the liveness handshake never started")
		}
		rig.group.racingRuntime.mu.Lock()
		claim, ok := rig.group.racingRuntime.livenessPending[key]
		got := len(rig.group.racingRuntime.livenessPending)
		rig.group.racingRuntime.mu.Unlock()
		require.True(t, ok, "the claim that triggered the sweep survives it")
		require.NotZero(t, claim.token)
		require.LessOrEqual(t, got, vaneLivenessPendingLimit, "the sweep bounds the pending table")
		require.Equal(t, vaneLivenessPendingLimit, got)
		unblock()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("nodePathDead did not return after the handshake completed")
		}
	})
}
