package outboundgroup

import (
	"context"
	"fmt"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// Performance benchmarks for the three Vane hot paths: pick on dial, flow
// window observation, and close settlement. Setup mirrors production: a
// measured node pool (all eleven scoring dimensions populated), the system
// clock, switch-margin 2.0, demand/low 10M, reconnect on, and no diagnostics
// sink (the test recorder newVaneGroupForTest installs is not production).

func newVaneBenchGroup(b *testing.B, nodes int) (*Vane, *C.Metadata) {
	b.Helper()
	proxies := make([]C.Proxy, nodes)
	for i := range proxies {
		proxies[i] = newVaneTestProxy(fmt.Sprintf("node-%02d", i), true, true)
	}
	group, _ := newVaneGroupForTest(vaneSystemClock{}, 1024, 24*time.Hour, proxies...)
	group.diagnostics.sink = nil
	group.switchMargin = 2_000_000
	group.flow.enabled = true
	group.flow.demandBPS = 10_000_000
	group.flow.lowThroughputBPS = 10_000_000

	now := time.Now()
	for i, proxy := range proxies {
		group.mu.Lock()
		group.learning.mu.Lock()
		state := group.ensureProxyNodeLocked(proxy, now)
		identity, epoch := state.identity, state.epoch
		state.cumulSent = 100_000
		state.cumulRetrans = uint64(100 + i*37%900)
		state.cumulAt = now
		state.latencyMs = 60 + float64(i*29%240)
		state.latencySamples = 20
		state.latencyAt = now
		state.successCount = 90
		state.failureCount = uint64(i % 5)
		state.countersAt = now
		state.maxDownloadRate = float64(20+i*13%70) * 1_000_000
		state.maxRateAt = now
		state.totalDuration = 3 * time.Hour
		state.durationCount = 50
		state.downloadTotal = 2 << 30
		state.totalsAt = now
		metrics := state.metrics(vaneTransportTCP)
		for k := 0; k < 5; k++ {
			metrics.observeFailure(now, k == 0 && i%4 == 0)
		}
		group.learning.mu.Unlock()
		group.mu.Unlock()

		bps := float64(15+i*13%75) * 1_000_000
		// Probe capability evidence, as racing/exploration leave behind in
		// production: pick reads this table on every decision.
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[vaneMemberLease{name: proxy.Name(), identity: identity, epoch: epoch}] = vaneCapabilityRecord{
			lowerBoundBPS: bps, bytes: vaneRacingProbeByteCap, capHit: true, observedAt: now,
		}
		group.racingRuntime.mu.Unlock()
		for k := 0; k < 5; k++ {
			group.observeConnectEpochIdentity(proxy.Name(), identity, epoch, vaneTransportTCP, now,
				time.Duration(80+i*17%300)*time.Millisecond)
			group.observeResponseEpochIdentity(proxy.Name(), identity, epoch, vaneTransportTCP, now,
				time.Duration(150+i*23%500)*time.Millisecond)
			group.observeThroughputEpochIdentity(proxy.Name(), identity, epoch, vaneTransportTCP, now, bps)
			group.recordLatencyIdentity(proxy.Name(), identity, epoch,
				time.Duration(60+i*29%240)*time.Millisecond)
		}
	}
	metadata := &C.Metadata{Host: "video.example.com", DstPort: 443, NetWork: C.TCP}
	return group, metadata
}

func BenchmarkVanePickMeasured(b *testing.B) {
	for _, nodes := range []int{8, 32, 64} {
		b.Run(fmt.Sprintf("nodes=%d", nodes), func(b *testing.B) {
			group, metadata := newVaneBenchGroup(b, nodes)
			ctx := context.Background()
			group.pickDecision(ctx, metadata, vaneTransportTCP, true, true)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				group.pickDecision(ctx, metadata, vaneTransportTCP, true, true)
			}
		})
	}
}

func newVaneBenchFlow(b *testing.B, group *Vane, metadata *C.Metadata) *vaneFlow {
	b.Helper()
	decision := group.pickDecision(context.Background(), metadata, vaneTransportTCP, true, true)
	flow := newVaneFlow(group, decision.proxy.Name(), metadata)
	if flow == nil {
		b.Fatal("flow tracking disabled in bench group")
	}
	flow.identity = decision.identity
	flow.nodeEpoch = decision.nodeEpoch
	return flow
}

func BenchmarkVaneFlowObserveHealthy(b *testing.B) {
	group, metadata := newVaneBenchGroup(b, 32)
	flow := newVaneBenchFlow(b, group, metadata)
	sample := vaneThroughputObservation{
		BitsPerSecond:    50_000_000,
		Bytes:            31_250_000,
		Duration:         5 * time.Second,
		TotalBytes:       200_000_000,
		Age:              time.Minute,
		Delivered:        true,
		LossRate:         0.001,
		LossSupported:    true,
		Latency:          120 * time.Millisecond,
		LatencySupported: true,
	}
	flow.observe(sample)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		flow.observe(sample)
	}
}

// Repeated low windows on one flow: the streak saturates and every window
// walks the trigger path (capacity verify is unarmed in this setup, as on a
// group whose racing URL is unset). This is the degraded-flow cost, not the
// common case.
func BenchmarkVaneFlowObserveLow(b *testing.B) {
	group, metadata := newVaneBenchGroup(b, 32)
	flow := newVaneBenchFlow(b, group, metadata)
	sample := vaneThroughputObservation{
		BitsPerSecond:    2_000_000,
		Bytes:            1_250_000,
		Duration:         5 * time.Second,
		TotalBytes:       50_000_000,
		Age:              time.Minute,
		Delivered:        true,
		LossRate:         0.01,
		LossSupported:    true,
		Latency:          300 * time.Millisecond,
		LatencySupported: true,
	}
	flow.observe(sample)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		flow.observe(sample)
	}
}

// Close settlement mirrors the two callbacks DialContext wires into the
// observed conn (churn/gray onClose, cumulative-loss/profile/handoff/loss/
// stall settlement onNativeClose), minus the collector's attempt.end, which
// PR #287 deletes. Fresh flows per batch: settlement is once-only per flow.
func BenchmarkVaneCloseSettlement(b *testing.B) {
	group, metadata := newVaneBenchGroup(b, 32)
	observation := vaneConnectionCloseObservation{
		WrotePayload:     true,
		TotalReadBytes:   50_000_000,
		Age:              2 * time.Minute,
		LossRate:         0.002,
		LossSupported:    true,
		SegsOut:          40_000,
		RetransSegs:      80,
		ResponseRecorded: true,
		ResponseBytes:    50_000_000,
		ResponseAt:       time.Now().Add(-time.Minute),
	}
	const batch = 256
	flows := make([]*vaneFlow, batch)
	b.ReportAllocs()
	b.ResetTimer()
	for done := 0; done < b.N; {
		b.StopTimer()
		for i := range flows {
			flows[i] = newVaneBenchFlow(b, group, metadata)
		}
		b.StartTimer()
		for _, flow := range flows {
			now := group.clock.Now()
			group.observeChurnClose(flow.candidate, flow.identity, metadata, observation)
			group.gray.recordClose(vaneGraySelection{
				candidate:             flow.candidate,
				identity:              flow.identity,
				transport:             vaneTransportTCP,
				reportedAliveAtSelect: true,
			}, metadata, observation)
			group.recordCumulativeLossIdentity(flow.candidate, flow.identity, flow.nodeEpoch, observation)
			group.recordCloseProfileIdentity(flow.candidate, flow.identity, flow.nodeEpoch, observation)
			flow.settleHandoffOnClose(observation)
			group.recordLoss(flow, observation, now)
			group.recordStall(flow, observation, now)
			flow.releaseActiveFlowCount()
		}
		done += batch
	}
}

// BenchmarkVanePruneTargetState measures the settlement-path prune over the
// four target tables (#257): recordLoss/recordStall/settle call it under a.mu
// on every close settlement. Two sizes: a realistic family-scoped table and
// all four tables at the 1024-entry cap. Entries are fresh with current
// leases. The scan itself measured ~29µs at 64 entries/table and ~419µs at
// the cap before the time gate; repeated calls at one instant now pin the
// gate's amortized cost, so removing the gate regresses this benchmark.
func BenchmarkVanePruneTargetState(b *testing.B) {
	for _, entries := range []int{64, vaneTargetStateLimit} {
		b.Run(fmt.Sprintf("entries=%d", entries), func(b *testing.B) {
			group, metadata := newVaneBenchGroup(b, 32)
			group.pickDecision(context.Background(), metadata, vaneTransportTCP, true, true)
			now := time.Now()
			group.mu.Lock()
			leases := make([]vaneMemberLease, 0, len(group.nodeIdentities))
			for name, identity := range group.nodeIdentities {
				leases = append(leases, group.memberLeaseLocked(name, identity))
			}
			if len(leases) == 0 {
				b.Fatal("bench group has no node identities")
			}
			for i := 0; i < entries; i++ {
				key := vaneTargetKey{transport: vaneTransportTCP, targetScope: fmt.Sprintf("scope-%d", i), port: 443}
				lease := leases[i%len(leases)]
				group.targetHandoffs[key] = vaneHandoffLease{key: key, from: lease, to: lease, expiresAt: now.Add(time.Hour), updatedAt: now}
				group.targetPreferences[key] = vaneTargetPreference{to: lease, expiresAt: now.Add(time.Hour), updatedAt: now}
				group.targetEvidence[vaneTargetEvidenceKey{target: key, member: lease}] = vaneTargetEvidence{bitsPerSecond: 50_000_000, observedAt: now}
				group.targetFailures[vaneTargetFailureKey{target: key, member: lease}] = vaneTargetFailureState{lastObservedAt: now}
			}
			group.pruneTargetStateLocked(now)
			if len(group.targetHandoffs) != entries || len(group.targetPreferences) != entries ||
				len(group.targetEvidence) != entries || len(group.targetFailures) != entries {
				b.Fatalf("steady-state setup pruned entries: handoffs=%d preferences=%d evidence=%d failures=%d, want %d each",
					len(group.targetHandoffs), len(group.targetPreferences), len(group.targetEvidence), len(group.targetFailures), entries)
			}
			group.mu.Unlock()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				group.mu.Lock()
				// Re-arm the time gate so each iteration measures the scan,
				// not the gate check.
				group.targetPrunedAt = time.Time{}
				group.pruneTargetStateLocked(now)
				group.mu.Unlock()
			}
		})
	}
}
