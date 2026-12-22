package outboundgroup

import (
	"context"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// #312 review blocking (race regression): the !sharedStateWritableLocked
// branch used to unlock a.learning.mu and a.mu before calling
// pickFenceLocked() in the return literal. pickFenceLocked reads a.closed and
// a.learning.generation, which only those locks synchronize, so a concurrent
// Close was a data race. The fence must be captured while the locks are held.
func TestVanePickFenceBranchConcurrentCloseRace(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	t.Cleanup(func() { dropVaneRecordedEvents(group) })
	_ = group.Close()
	metadata := &C.Metadata{Host: "race-close.example", DstPort: 443, NetWork: C.TCP}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			group.mu.Lock()
			group.closed = true
			group.mu.Unlock()
		}
	}()
	for i := 0; i < 500; i++ {
		decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, false)
		require.Equal(t, vanePickClosedFence, decision.fence)
	}
	close(stop)
	wg.Wait()
}

// #312 review blocking (race regression): same unlocked read, racing the
// other field — a reload's generation bump (activateVaneLearningState writes
// a.learning.generation under a.learning.mu).
func TestVanePickFenceBranchConcurrentGenerationRace(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	group.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	// One bump supersedes the group without closing it.
	activateVaneLearningState(owner, time.Hour, 16)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				activateVaneLearningState(owner, time.Hour, 16)
			}
		}
	}()
	metadata := &C.Metadata{Host: "race-generation.example", DstPort: 443, NetWork: C.TCP}
	for i := 0; i < 500; i++ {
		decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, false)
		require.Equal(t, vanePickStaleFence, decision.fence)
	}
	close(stop)
	wg.Wait()
}

// Nit2: the len(proxies)==0 early return had no direct assertion. A live
// group yields a fence-free empty decision; after the shared owner advances
// its generation the same early return must be tagged stale.
func TestVanePickEmptyMemberListFence(t *testing.T) {
	clock := newVaneConnTestClock()
	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	group, provider := newVaneGroupForTest(clock, 16, time.Hour)
	group.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	forceVaneEmptyProxyCache(t, group, provider)
	metadata := &C.Metadata{Host: "empty.example", DstPort: 443, NetWork: C.TCP}

	decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, false)
	require.Equal(t, vanePickNoFence, decision.fence)
	require.Equal(t, group.EmptyFallback().Name(), decision.proxy.Name())

	activateVaneLearningState(owner, time.Hour, 16)
	decision = group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, false)
	require.Equal(t, vanePickStaleFence, decision.fence,
		"the len(proxies)==0 early return must carry the stale fence")
	require.Equal(t, group.EmptyFallback().Name(), decision.proxy.Name())
}

// Nit2: closed and stale both true must report (and dial) closed; the
// ListenPacketContext closed branch had no test.
func TestVanePickFenceClosedWinsOverStale(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	group.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() { dropVaneRecordedEvents(group) })

	activateVaneLearningState(owner, time.Hour, 16) // supersede -> stale, not closed
	require.Equal(t, vanePickStaleFence, group.pickFence())

	_ = group.Close() // closed AND stale: closed must win
	require.Equal(t, vanePickClosedFence, group.pickFence(), "closed must win over a stale generation")
	metaTCP := &C.Metadata{Host: "closed.example", DstPort: 443, NetWork: C.TCP}
	require.Equal(t, vanePickClosedFence,
		group.pickDecision(context.Background(), metaTCP, vaneTransportTCP, false, false).fence)

	_, err := group.DialContext(context.Background(), metaTCP)
	require.ErrorIs(t, err, errVaneClosed)
	require.NotErrorIs(t, err, errVaneStaleGroup)

	metaUDP := &C.Metadata{Host: "closed-udp.example", DstPort: 443, NetWork: C.UDP}
	_, err = group.ListenPacketContext(context.Background(), metaUDP)
	require.ErrorIs(t, err, errVaneClosed, "ListenPacketContext closed branch must return errVaneClosed")
	require.NotErrorIs(t, err, errVaneStaleGroup)
}

// Nit1: an empty (EmptyFallback) decision can be built after the pick lock is
// released, so a reload flip in that window is not in decision.fence. The dial
// path re-reads pickFence for an empty decision; a live group's empty
// decision stays dialable.
func TestVaneDialEmptyDecisionRechecksFence(t *testing.T) {
	clock := newVaneConnTestClock()
	owner := newVaneLearningState("vane-test", clock, nil, time.Hour, 16)
	group, provider := newVaneGroupForTest(clock, 16, time.Hour)
	group.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	t.Cleanup(func() {
		_ = group.Close()
		dropVaneRecordedEvents(group)
	})
	forceVaneEmptyProxyCache(t, group, provider)
	metadata := &C.Metadata{Host: "empty-dial.example", DstPort: 443, NetWork: C.TCP}

	decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, false)
	require.Equal(t, vanePickNoFence, decision.fence)
	require.Equal(t, group.EmptyFallback().Name(), decision.proxy.Name())
	require.NoError(t, group.dialDecisionFence(decision), "a live group's empty decision stays dialable")

	// The reload flip lands after the pick decision was built.
	activateVaneLearningState(owner, time.Hour, 16)
	require.ErrorIs(t, group.dialDecisionFence(decision), errVaneStaleGroup,
		"an empty decision must re-read pickFence on the dial side")

	_ = group.Close()
	require.ErrorIs(t, group.dialDecisionFence(decision), errVaneClosed)
}

// forceVaneEmptyProxyCache makes GroupBase.GetProxies return an empty slice:
// its final fallback guard replaces a truly empty result with the EmptyFallback
// member, so the only way to reach pickInternalDecision's len(proxies)==0
// early return is to seed the version-matched cache with an empty slice.
func forceVaneEmptyProxyCache(t *testing.T, group *Vane, provider *vaneTestProvider) {
	t.Helper()
	group.getProxiesMutex.Lock()
	group.providerVersions = []uint32{provider.Version()}
	group.providerProxies = []C.Proxy{}
	group.getProxiesMutex.Unlock()
}
