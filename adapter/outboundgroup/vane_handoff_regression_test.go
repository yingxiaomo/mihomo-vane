package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func newVaneHandoffConnection(t *testing.T, rescue bool) (*Vane, *vaneConnTestClock, *vaneTestProxy, *C.Metadata, *vaneObservedConn, *atomic.Int32) {
	t.Helper()
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	probes := &atomic.Int32{}
	group.racing.liveness = func(context.Context, C.Proxy, string, uint16) bool { return true }
	group.racing.capacity = nil
	group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		probes.Add(1)
		return vaneProbeResult{reason: "offline-test"}
	}
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	if rescue {
		gamma := newVaneTestProxy("gamma", true, true)
		provider := group.providers[0].(*vaneTestProvider)
		provider.mu.Lock()
		provider.proxies = append(provider.proxies, gamma)
		provider.version++
		provider.mu.Unlock()
		group.refreshNodeIdentities(group.GetProxies(false))
		seedChain01Traffic(t, group, gamma.Name(), clock.Now(), 40_000_000)
	}
	beta.dialConn = &vaneConnTestConn{}
	conn, err := group.DialContext(context.Background(), metadata)
	require.NoError(t, err)
	observed := conn.(*vaneObservedConn)
	t.Cleanup(func() { _ = observed.Close() })
	_, err = observed.Write([]byte("request"))
	require.NoError(t, err)
	return group, clock, beta, metadata, observed, probes
}

// Drive the real DialContext/close callbacks: a tiny response is inconclusive,
// and the next connection must still be able to report the switch's benefit.
func TestVaneHandoffClosedOwnerTransfersMeasurement(t *testing.T) {
	group, clock, beta, metadata, first, _ := newVaneHandoffConnection(t, false)
	first.observeRead(clock.Now(), 128, true)
	clock.Advance(65 * time.Second)
	require.NoError(t, first.Close())
	require.NoError(t, first.Close())
	beta.dialConn = &vaneConnTestConn{}
	conn, err := group.DialContext(context.Background(), metadata)
	require.NoError(t, err)
	second := conn.(*vaneObservedConn)
	t.Cleanup(func() { _ = second.Close() })
	_, err = second.Write([]byte("next request"))
	require.NoError(t, err)
	// 5 MiB/s for five seconds produces a qualified real landing window.
	for i := 0; i < 6; i++ {
		second.observeRead(clock.Now(), 5<<20, true)
		clock.Advance(time.Second)
	}
	counters := group.VaneDiagnostics().Counters
	require.Equal(t, uint64(1), counters.HandoffMeasured)
	require.Equal(t, uint64(1), counters.HandoffImproved)
	require.Zero(t, counters.HandoffFailed)
}

func vaneHandoffTerminalCount(group *Vane) uint64 {
	c := group.VaneDiagnostics().Counters
	return c.HandoffImproved + c.HandoffNoGain + c.HandoffFailed + c.HandoffCancelled + c.HandoffExpired + c.HandoffDiscarded + c.HandoffInsufficient
}

func TestVaneHandoffExpiryWithoutFurtherTraffic(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		name := "unclaimed"
		if claimed {
			name = "claimed-open"
		}
		t.Run(name, func(t *testing.T) {
			group, clock, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close() })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.Empty(t, group.commitTargetHandoff(plan))
			if claimed {
				beta.dialConn = &vaneConnTestConn{}
				conn, err := group.DialContext(context.Background(), metadata)
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
			}
			clock.Advance(vaneHandoffTTL)
			group.runFlowWatchdogTick(clock.Now())
			group.runFlowWatchdogTick(clock.Now())
			require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
			c := group.VaneDiagnostics().Counters
			if claimed {
				require.Equal(t, uint64(1), c.HandoffInsufficient)
			} else {
				require.Equal(t, uint64(1), c.HandoffExpired)
			}
		})
	}
}

func TestVaneHandoffRejectsCopiesLateAndDuplicateOutcomes(t *testing.T) {
	for _, tc := range []string{"copy", "late", "unclaimed", "duplicate", "member-replaced"} {
		t.Run(tc, func(t *testing.T) {
			group, clock, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close() })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.Empty(t, group.commitTargetHandoff(plan))
			group.mu.Lock()
			token := group.targetHandoffs[plan.targetStateKey].token
			group.mu.Unlock()
			if tc != "unclaimed" {
				require.Same(t, token, group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true).handoff)
			}
			sample := vaneThroughputObservation{BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Duration: 5 * time.Second, Age: 5 * time.Second, Delivered: true}
			switch tc {
			case "copy":
				copyToken := *token
				require.False(t, group.settleTargetHandoff(&copyToken, token.toLease, sample))
				require.False(t, group.failTargetHandoff(&copyToken, "copy", true))
				group.discardTargetHandoff(&copyToken)
				require.Zero(t, vaneHandoffTerminalCount(group))
				require.True(t, group.settleTargetHandoff(token, token.toLease, sample))
			case "late":
				clock.Advance(vaneHandoffTTL)
				require.False(t, group.settleTargetHandoff(token, token.toLease, sample))
				require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffInsufficient)
			case "unclaimed":
				require.False(t, group.settleTargetHandoff(token, token.toLease, sample))
				require.Zero(t, vaneHandoffTerminalCount(group))
			case "duplicate":
				require.True(t, group.settleTargetHandoff(token, token.toLease, sample))
				require.False(t, group.settleTargetHandoff(token, token.toLease, sample))
				require.False(t, group.failTargetHandoff(token, "late-failure", true))
				group.settleHandoffOnClose(token, vaneConnectionCloseObservation{WrotePayload: true})
				require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
			case "member-replaced":
				beta.identity += ":replacement"
				group.refreshNodeIdentities(group.GetProxies(false))
				require.False(t, group.settleTargetHandoff(token, token.toLease, sample))
				require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffDiscarded)
			}
		})
	}
}

func TestVaneHandoffConcurrentOutcomeExactlyOnce(t *testing.T) {
	group, clock, _, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	plan := prepareTargetHandoffForTest(t, group, metadata, beta)
	require.Empty(t, group.commitTargetHandoff(plan))
	token := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true).handoff
	require.NotNil(t, token)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		operation := i % 3
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch operation {
			case 0:
				group.settleTargetHandoff(token, token.toLease, vaneThroughputObservation{BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Duration: 5 * time.Second})
			case 1:
				group.settleHandoffOnClose(token, vaneConnectionCloseObservation{PolicyClosed: true})
			case 2:
				group.expireHandoffs(clock.Now().Add(vaneHandoffTTL))
			}
		}()
	}
	close(start)
	wg.Wait()
	require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
}

func TestVaneHandoffNeutralDialAndGroupClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "neutral", err: context.Canceled}, {name: "failed", err: errors.New("dial failed")}, {name: "group-close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, _, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close() })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.Empty(t, group.commitTargetHandoff(plan))
			if tc.err != nil {
				beta.dialErr = tc.err
				_, err := group.DialContext(context.Background(), metadata)
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, group.Close())
				require.NoError(t, group.Close())
			}
			require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
			c := group.VaneDiagnostics().Counters
			if tc.name == "failed" {
				require.Equal(t, uint64(1), c.HandoffFailed)
			} else {
				require.Equal(t, uint64(1), c.HandoffCancelled)
				require.Zero(t, c.HandoffFailed)
			}
		})
	}
}

func TestVaneHandoffFirstWriteAndEmptyClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "neutral-write", err: context.Canceled},
		{name: "failed-write", err: errVaneTestWrite},
		{name: "close-before-write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, _, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close() })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.Empty(t, group.commitTargetHandoff(plan))
			beta.dialConn = &vaneEarlyTestConn{vaneConnTestConn: &vaneConnTestConn{
				writeFunc: func([]byte) (int, error) { return 0, tc.err },
			}}
			conn, err := group.DialContext(context.Background(), metadata)
			require.NoError(t, err)
			if tc.err != nil {
				_, err = conn.Write([]byte("request"))
				require.ErrorIs(t, err, tc.err)
			}
			require.NoError(t, conn.Close())
			require.NoError(t, conn.Close())
			require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
			c := group.VaneDiagnostics().Counters
			if tc.name == "failed-write" {
				require.Equal(t, uint64(1), c.HandoffFailed)
			} else {
				require.Equal(t, uint64(1), c.HandoffCancelled)
				require.Zero(t, c.HandoffFailed)
			}
		})
	}
}

func TestVaneHandoffStateEvictionSettlesOnce(t *testing.T) {
	for _, state := range []string{"lease", "pending"} {
		t.Run(state, func(t *testing.T) {
			group, clock, _, beta, metadata := newTargetGroupForTest(t)
			t.Cleanup(func() { _ = group.Close() })
			plan := prepareTargetHandoffForTest(t, group, metadata, beta)
			require.Empty(t, group.commitTargetHandoff(plan))
			group.mu.Lock()
			original := group.targetHandoffs[plan.targetStateKey]
			original.updatedAt = clock.Now().Add(-time.Second)
			group.targetHandoffs[plan.targetStateKey] = original
			for i := 0; i < vaneTargetStateLimit; i++ {
				key := vaneTargetKey{transport: vaneTransportTCP, targetScope: fmt.Sprintf("evict-%04d.example", i), port: 443}
				lease := vaneHandoffLease{key: key, from: original.from, to: original.to, expiresAt: clock.Now().Add(vaneHandoffTTL + time.Second), updatedAt: clock.Now()}
				if state == "pending" {
					lease.token = &vaneHandoffToken{id: uint64(i + 1), target: key.targetScope, bucket: key.targetScope, port: key.port, from: original.from.name, to: original.to.name, targetKey: key, fromLease: original.from, toLease: original.to}
					group.registerHandoffLocked(lease.token, lease.expiresAt, false)
				}
				group.targetHandoffs[key] = lease
			}
			forcePruneTargetState(group, clock.Now())
			_, retained := group.pendingHandoffs[original.token.id]
			pendingCount, leaseCount := len(group.pendingHandoffs), len(group.targetHandoffs)
			group.mu.Unlock()
			require.False(t, retained)
			require.LessOrEqual(t, pendingCount, vaneTargetStateLimit)
			require.LessOrEqual(t, leaseCount, vaneTargetStateLimit)
			require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffDiscarded)
			require.False(t, group.settleTargetHandoff(original.token, original.to, vaneThroughputObservation{BitsPerSecond: 40_000_000, Duration: 5 * time.Second}))
			group.settleHandoffOnClose(original.token, vaneConnectionCloseObservation{WrotePayload: true})
			require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
		})
	}
}

func TestVaneHandoffSilentLandingProtectionAndBudget(t *testing.T) {
	for _, tc := range []string{"ordinary", "verified", "backlog", "sibling", "no-candidate", "budget"} {
		t.Run(tc, func(t *testing.T) {
			group, clock, _, metadata, conn, probes := newVaneHandoffConnection(t, tc != "no-candidate")
			var flow *vaneFlow
			group.flowsMu.Lock()
			for f := range group.flowSet {
				flow = f
			}
			group.flowsMu.Unlock()
			require.NotNil(t, flow)
			switch tc {
			case "ordinary":
				flow.discardHandoff()
			case "verified":
				flow.observe(vaneThroughputObservation{BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Duration: 5 * time.Second, Age: 5 * time.Second, Delivered: true})
			case "backlog":
				flow.setBacklogFunc(func() int64 { return 4096 })
			case "sibling":
				sibling := newVaneFlow(group, flow.candidate, metadata)
				t.Cleanup(sibling.releaseActiveFlowCount)
				sibling.identity, sibling.nodeEpoch = flow.identity, flow.nodeEpoch
				sibling.mu.Lock()
				sibling.lastNonLowAt = clock.Now().Add(90 * time.Second)
				sibling.mu.Unlock()
			case "budget":
				group.flow.budgetMax = 0
			}
			clock.Advance(90 * time.Second)
			group.runFlowWatchdogTick(clock.Now())
			require.Zero(t, vaneFlowFixCloseCount(conn.Conn.(*vaneConnTestConn)))
			require.Zero(t, probes.Load())
			clock.Advance(vaneHandoffTTL)
			group.runFlowWatchdogTick(clock.Now())
			require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
			require.Zero(t, probes.Load())
		})
	}
}

func TestVaneHandoffBaselineHintOwnership(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	t.Cleanup(func() { _ = group.Close() })
	seedChain01Traffic(t, group, beta.Name(), clock.Now(), 12_000_000)
	plan, reason := chain01Prepare(t, group, metadata, alpha, 1_000_000)
	require.Empty(t, reason)
	require.Empty(t, group.commitReconnectDetailed(plan))
	first := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
	require.NotNil(t, first.handoff)
	require.True(t, first.handoff.baseline)
	flow := newVaneFlow(group, first.proxy.Name(), metadata, first.handoff)
	flow.identity, flow.nodeEpoch = first.identity, first.nodeEpoch
	t.Cleanup(flow.releaseActiveFlowCount)
	flow.settleHandoffOnClose(vaneConnectionCloseObservation{WrotePayload: true})
	second := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
	require.Same(t, first.handoff, second.handoff)
	// Old callbacks have no token after returning it, and cannot cancel the new owner.
	flow.settleHandoffOnClose(vaneConnectionCloseObservation{PolicyClosed: true})
	require.True(t, group.handoffPending(second.handoff))
	// Replace the hint with a real commit for another host in the same bucket.
	other := *metadata
	other.Host = "rr-next.googlevideo.com"
	plan.target = other.Host
	plan.current = beta.Name()
	plan.identity, plan.nodeEpoch = second.identity, second.nodeEpoch
	plan.challenger = alpha.Name()
	plan.challengerIdentity = alpha.identity
	plan.challengerEpoch = first.handoff.fromLease.epoch
	plan.skipReconnectCooldown = true
	plan.preparedAt = clock.Now()
	group.mu.Lock()
	group.learning.mu.Lock()
	group.nodes[alpha.Name()].cooldown = time.Time{}
	group.nodeControls[alpha.Name()].recentTCPThroughput = vaneRecentThroughput{bitsPerSecond: 40_000_000, observedAt: clock.Now()}
	group.learning.mu.Unlock()
	group.mu.Unlock()
	require.Empty(t, group.commitReconnectDetailed(plan))
	flow.group.settleHandoffOnClose(first.handoff, vaneConnectionCloseObservation{WrotePayload: true})
	require.False(t, group.settleTargetHandoff(first.handoff, first.handoff.toLease, vaneThroughputObservation{BitsPerSecond: 40_000_000, Duration: 5 * time.Second}))
	next := group.pickDecision(context.Background(), &other, vaneTransportTCP, false, true)
	require.NotNil(t, next.handoff)
	require.NotSame(t, first.handoff, next.handoff)
	require.Equal(t, alpha.Name(), next.proxy.Name())
	require.True(t, group.settleTargetHandoff(next.handoff, next.handoff.toLease, vaneThroughputObservation{BitsPerSecond: 40_000_000, TotalBytes: 8 << 20, Duration: 5 * time.Second}))
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffDiscarded)
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffImproved)
}

func TestVaneHandoffRecoveryCommitRechecksOwner(t *testing.T) {
	group, _, _, _, conn, _ := newVaneHandoffConnection(t, true)
	group.flowsMu.Lock()
	var flow *vaneFlow
	for candidate := range group.flowSet {
		flow = candidate
	}
	group.flowsMu.Unlock()
	require.NotNil(t, flow)
	token := flow.handoff
	var queued vanePolicyAction
	flow.setPolicySubmitter(func(action vanePolicyAction, _ bool) { queued = action })
	flow.reconnectValve(true)
	require.NotNil(t, queued)
	for _, proxy := range group.GetProxies(false) {
		if proxy.Name() == "gamma" {
			var once sync.Once
			proxy.(*vaneTestProxy).aliveHook = func() {
				once.Do(func() {
					require.True(t, group.settleTargetHandoff(token, token.toLease, vaneThroughputObservation{BitsPerSecond: 40_000_000, Duration: 5 * time.Second}))
				})
			}
		}
	}
	// A real sample wins between the queued action's check and its commit lock.
	before := group.VaneDiagnostics().Counters.ReconnectCommitted
	require.False(t, queued(), "a settled owner cannot commit a recovery switch")
	require.Equal(t, before, group.VaneDiagnostics().Counters.ReconnectCommitted)
	require.Zero(t, vaneFlowFixCloseCount(conn.Conn.(*vaneConnTestConn)))
	require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
}

func TestVaneHandoffLateClaimRecoversBeforeDeadline(t *testing.T) {
	group, clock, beta, metadata, first, _ := newVaneHandoffConnection(t, true)
	first.observeRead(clock.Now(), 128, true)
	require.NoError(t, first.Close())
	clock.Advance(90 * time.Second)
	beta.dialConn = &vaneConnTestConn{}
	conn, err := group.DialContext(context.Background(), metadata)
	require.NoError(t, err)
	observed := conn.(*vaneObservedConn)
	t.Cleanup(func() { _ = observed.Close() })
	_, err = observed.Write([]byte("late request"))
	require.NoError(t, err)
	clock.Advance(20 * time.Second)
	group.runFlowWatchdogTick(clock.Now())
	require.Equal(t, 1, vaneFlowFixCloseCount(observed.Conn.(*vaneConnTestConn)))
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.StallAliveEscalated)
}

func TestVaneHandoffBoundedReclaims(t *testing.T) {
	group, _, beta, metadata, conn, _ := newVaneHandoffConnection(t, false)
	for i := 0; i < vaneHandoffMaxClaims; i++ {
		require.NoError(t, conn.Close())
		if i+1 < vaneHandoffMaxClaims {
			beta.dialConn = &vaneConnTestConn{}
			next, err := group.DialContext(context.Background(), metadata)
			require.NoError(t, err)
			conn = next.(*vaneObservedConn)
			_, err = conn.Write([]byte("request"))
			require.NoError(t, err)
		}
	}
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.HandoffInsufficient)
	require.Equal(t, uint64(1), vaneHandoffTerminalCount(group))
}

func TestVaneHandoffTLSAliveSilentLandingRecovers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes int64
		wait  time.Duration
	}{
		{name: "no-response", wait: vaneZeroSampleSilence},
		{name: "tiny-response", bytes: 128, wait: vanePartialSilence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group, clock, _, metadata, conn, probes := newVaneHandoffConnection(t, true)
			if tc.bytes > 0 {
				conn.observeRead(clock.Now(), tc.bytes, true)
			}
			clock.Advance(tc.wait)
			group.runFlowWatchdogTick(clock.Now())
			require.Equal(t, 1, vaneFlowFixCloseCount(conn.Conn.(*vaneConnTestConn)), "TLS reachability does not verify the old body's progress")
			decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, "gamma", decision.proxy.Name())
			require.NotNil(t, decision.handoff)
			require.Zero(t, probes.Load(), "recovery uses existing evidence only")
		})
	}
}
