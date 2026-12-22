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
	require.Eventually(t, func() bool {
		rig.group.racingRuntime.mu.Lock()
		defer rig.group.racingRuntime.mu.Unlock()
		claim, owned := rig.group.racingRuntime.livenessPending[key]
		_, recorded := rig.group.racingRuntime.liveness[key]
		return owned && claim.token == secondClaim.token && !recorded
	}, 2*time.Second, time.Millisecond,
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
		rig.group.sweepLivenessPendingLocked(now)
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
		rig.group.sweepLivenessPendingLocked(now)
		got := len(rig.group.racingRuntime.livenessPending)
		rig.group.racingRuntime.mu.Unlock()
		require.Equal(t, vaneLivenessPendingLimit, got, "the pending table is bounded")
	})
}
