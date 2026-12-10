package outboundgroup

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/stretchr/testify/require"
)

// #233: the [vane] emitter must never block the caller on log I/O. One
// stalled log subscriber used to wedge every record() — and the a.mu the
// caller held with it — because log.Infoln sends on an unbuffered channel
// and the log process goroutine stalls emitting to a full subscriber
// buffer. record() now enqueues to a background writer and returns at once;
// the line still lands once the subscriber drains.
//
// The subscriber buffer is process-global and shared: earlier tests' async
// [vane] lines can still be draining into it when this test subscribes, so
// the test quiesces first and never assumes it owns the buffer exactly —
// whether the wedge line or a stray line fills the last slot, the pipeline
// is wedged either way, and the assertion is on record(), not on the wedge.
func TestVaneP3B_RecordDoesNotBlockOnStalledLog(t *testing.T) {
	clock := newVaneConnTestClock()
	sub := log.Subscribe()
	// Drain before unsubscribing: while the pipeline is wedged on this
	// subscriber's full buffer, UnSubscribe blocks on the observable mutex
	// (the log process goroutine holds it through Emit), so a bare
	// `defer log.UnSubscribe(sub)` would deadlock the test binary on any
	// early failure. Bounded so cleanup can never hang.
	defer func() {
		drainDeadline := time.After(200 * time.Millisecond)
		for {
			select {
			case _, ok := <-sub:
				if !ok {
					log.UnSubscribe(sub)
					return
				}
			case <-drainDeadline:
				log.UnSubscribe(sub)
				return
			}
		}
	}()
	// Quiesce: consume earlier tests' async [vane] lines until none arrive
	// for a beat, so the 200 fillers below own the buffer.
	quiesceDeadline := time.After(2 * time.Second)
quiesce:
	for {
		select {
		case <-sub:
		case <-time.After(200 * time.Millisecond):
			break quiesce
		case <-quiesceDeadline:
			break quiesce
		}
	}
	// Fill the subscriber's 200-slot buffer, then wedge the pipeline: the
	// next line the log process goroutine receives sticks in Emit. A send
	// on logCh completes on receipt, not on Emit, so the wedge alone does
	// not prove the pipeline is stuck — the probe below does: once the
	// probe is received the process goroutine is in Emit (or it never
	// returns at all, which proves the same thing about a stray line that
	// filled the last slot first).
	for i := 0; i < 200; i++ {
		log.Debugln("p3b stall filler %d", i)
	}
	// Best effort only: if a stray line already took the last slot, the
	// pipeline is wedged on that line instead and this send waits behind
	// it — either way the probe below proves the pipeline is stuck.
	go log.Infoln("p3b stall wedge")
	probed := make(chan struct{})
	go func() {
		log.Debugln("p3b stall probe")
		close(probed)
	}()
	select {
	case <-probed:
		// Received: the process goroutine is now in Emit on a full
		// buffer. Give it a beat to settle there before record() runs,
		// so the test cannot pass on old code by racing the Emit.
		time.Sleep(50 * time.Millisecond)
	case <-time.After(2 * time.Second):
		// Never received: the process goroutine is already stuck in
		// Emit on the wedge or a stray line. Either way it is wedged.
	}

	diagnostics := newVaneDiagnostics("p3b-test", clock)
	returned := make(chan struct{})
	go func() {
		diagnostics.record(vaneDiagnosticRecord{
			kind: "handoff-committed", target: "rr-p3b.googlevideo.com",
			bucket: "googlevideo.com", port: 443, from: "alpha", to: "beta",
		})
		close(returned)
	}()
	blocked := false
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		blocked = true
	}
	// Unwedge by draining the subscriber, so the log pipeline and the
	// deferred UnSubscribe are safe regardless of the outcome: on the old
	// code this also lets the blocked record() finish (late).
	found := false
	drained := 0
	drainDeadline := time.After(5 * time.Second)
drain:
	for drained < 250 {
		select {
		case event, ok := <-sub:
			if !ok {
				break drain
			}
			drained++
			if strings.Contains(event.Payload, "[vane]") &&
				strings.Contains(event.Payload, "kind=handoff-committed") {
				found = true
				break drain
			}
		case <-drainDeadline:
			break drain
		}
	}
	require.False(t, blocked, "record() must not block on the stalled log pipeline")
	require.Equal(t, uint64(1), diagnostics.snapshot().Counters.HandoffCommitted)
	require.True(t, found, "the [vane] line must arrive once the subscriber drains")
}

// #243: an explicit 0 is a meaningful setting, not an absent key — but the
// option struct read every numeric as a plain value, so 0 silently became
// the default. The knobs are pointers now: only an absent key defaults.
func TestVaneP3B_ExplicitZeroIsNotTheDefault(t *testing.T) {
	t.Run("parser keeps explicit zeros", func(t *testing.T) {
		decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})
		var opt VaneOption
		require.NoError(t, decoder.Decode(map[string]any{
			"switch-margin": 0, "target-cooldown": 0, "state-ttl": 0, "max-states": 0,
			"demand-bps": 0, "low-throughput-bps": "0",
			"collector-queue-size": 0, "collector-max-file-size": 0,
			"collector-max-file-age": 0, "collector-flush-interval": 0,
		}, &opt))
		for _, field := range []struct {
			name string
			got  any
		}{
			{"switch-margin", opt.SwitchMargin}, {"target-cooldown", opt.TargetCooldown},
			{"state-ttl", opt.StateTTL}, {"max-states", opt.MaxStates},
			{"demand-bps", opt.DemandBPS}, {"low-throughput-bps", opt.LowThroughputBPS},
			{"collector-queue-size", opt.CollectorQueueSize},
			{"collector-max-file-size", opt.CollectorMaxFileSize},
			{"collector-max-file-age", opt.CollectorMaxFileAge},
			{"collector-flush-interval", opt.CollectorFlushInterval},
		} {
			require.NotNil(t, field.got, "%s: an explicit 0 must decode to a non-nil pointer", field.name)
		}
		require.Zero(t, *opt.SwitchMargin)
		require.Zero(t, *opt.TargetCooldown)
		require.Zero(t, *opt.StateTTL)
		require.Zero(t, *opt.MaxStates)
		require.Zero(t, int64(*opt.DemandBPS))
		require.Zero(t, int64(*opt.LowThroughputBPS))
		require.Zero(t, *opt.CollectorQueueSize)
		require.Zero(t, *opt.CollectorMaxFileSize)
		require.Zero(t, *opt.CollectorMaxFileAge)
		require.Zero(t, *opt.CollectorFlushInterval)

		// Absent keys stay nil — the default applies.
		var absent VaneOption
		require.NoError(t, decoder.Decode(map[string]any{}, &absent))
		require.Nil(t, absent.SwitchMargin)
		require.Nil(t, absent.TargetCooldown)
		require.Nil(t, absent.StateTTL)
		require.Nil(t, absent.MaxStates)
		require.Nil(t, absent.DemandBPS)
		require.Nil(t, absent.LowThroughputBPS)
		require.Nil(t, absent.CollectorQueueSize)
		require.Nil(t, absent.CollectorMaxFileSize)
		require.Nil(t, absent.CollectorMaxFileAge)
		require.Nil(t, absent.CollectorFlushInterval)

		// The suffixed bandwidth form still decodes through the pointer.
		var suffixed VaneOption
		require.NoError(t, decoder.Decode(map[string]any{"demand-bps": "10M"}, &suffixed))
		require.NotNil(t, suffixed.DemandBPS)
		require.Equal(t, vaneBandwidth(10_000_000), *suffixed.DemandBPS)
	})

	t.Run("explicit zeros reach the group", func(t *testing.T) {
		fallback := newVaneTestProxy("fallback", true, false)
		group, err := NewVane(GroupCommonOption{Name: "vane"}, VaneOption{
			SwitchMargin:     vanePtr(0.0),
			TargetCooldown:   vanePtr(0),
			StateTTL:         vanePtr(0),
			MaxStates:        vanePtr(0),
			DemandBPS:        vanePtr(vaneBandwidth(0)),
			LowThroughputBPS: vanePtr(vaneBandwidth(0)),
		}, fallback, nil)
		require.NoError(t, err)
		require.Zero(t, group.switchMargin, "switch-margin 0 means switch on any improvement")
		require.Zero(t, group.targetCooldown, "target-cooldown 0 means no cooldown")
		require.Zero(t, group.stateTTL, "state-ttl 0 means no retention")
		require.Zero(t, group.maxStates, "max-states 0 means retain nothing")
		require.Zero(t, group.flow.demandBPS, "demand-bps 0 means no demand floor")
		require.Zero(t, group.flow.lowThroughputBPS, "low-throughput-bps 0 means the throughput trigger is off")
	})

	t.Run("max-states zero retains nothing", func(t *testing.T) {
		clock := newVaneConnTestClock()
		now := clock.Now()
		state := newVaneLearningState("maxstates-test", clock, nil, time.Hour, 0)
		state.mu.Lock()
		state.nodes[vaneLearningNodeKey("alpha", "test:alpha")] = &vaneNodeState{
			name: "alpha", identity: "test:alpha",
			successCount: 5, countersAt: now, lastObservedAt: now,
		}
		snapshot := state.snapshotLocked(now)
		state.mu.Unlock()
		require.Empty(t, snapshot.Nodes, "max-states 0 must persist no nodes")
	})

	t.Run("collector zeros are range errors", func(t *testing.T) {
		_, err := newVaneNativeCollectorSpec(true, "", vanePtr(0), nil, nil, nil)
		require.ErrorContains(t, err, "collector-queue-size")
		_, err = newVaneNativeCollectorSpec(true, "", nil, vanePtr[int64](0), nil, nil)
		require.ErrorContains(t, err, "collector-max-file-size")
		_, err = newVaneNativeCollectorSpec(true, "", nil, nil, vanePtr(0), nil)
		require.ErrorContains(t, err, "collector-max-file-age")
		_, err = newVaneNativeCollectorSpec(true, "", nil, nil, nil, vanePtr(0))
		require.ErrorContains(t, err, "collector-flush-interval")
		// Absent keys still take the defaults.
		spec, err := newVaneNativeCollectorSpec(true, "", nil, nil, nil, nil)
		require.NoError(t, err)
		require.Equal(t, vaneNativeDefaultQueueSize, spec.queueSize)
		require.Equal(t, vaneNativeDefaultMaxFileSize, spec.maxFileSize)
		require.Equal(t, vaneNativeDefaultMaxFileAge, spec.maxFileAge)
		require.Equal(t, vaneNativeDefaultFlush, spec.flushInterval)
	})
}

// #242: churn observation is keyed by node name only, so a provider
// rebinding "alpha" to a new backend let the new backend inherit the old
// backend's churn streak — and a healthy rebound could trip the suspicion
// the old backend earned. The key carries the backend identity now, like
// the gray-failure series key.
func TestVaneP3B_ChurnKeyedByIdentity(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	metadata := &C.Metadata{Host: "api.example.com", DstPort: 443, NetWork: C.TCP}
	tiny := vaneConnectionCloseObservation{WrotePayload: true, TotalReadBytes: 1, Age: time.Second}

	// Three tiny closes from the old backend, then one from the rebound
	// backend: the rebound must not complete the old backend's streak.
	for i := 0; i < vaneChurnLimit-1; i++ {
		group.observeChurnClose("alpha", "test:alpha-old", metadata, tiny)
	}
	group.observeChurnClose("alpha", "test:alpha-new", metadata, tiny)
	require.Zero(t, group.VaneDiagnostics().Counters.ChurnSuspected,
		"a rebound backend must not inherit the old backend's churn streak")
	require.Len(t, group.churn, 2, "the two backends are separate churn series")

	// Three more tiny closes from the new backend complete ITS streak.
	for i := 0; i < vaneChurnLimit-1; i++ {
		group.observeChurnClose("alpha", "test:alpha-new", metadata, tiny)
	}
	require.Equal(t, uint64(1), group.VaneDiagnostics().Counters.ChurnSuspected)
}

// #241: the switch-away debt is pick tie-break reputation, and a restart
// silently dropped it — the persisted node had no SwitchAway field. The debt
// now survives a restart with the counters it was earned against, a stale
// debt is dropped with them, a corrupt negative debt is invalid, and a debt
// alone never keeps a node valid.
func TestVaneP3B_SwitchAwaySurvivesRestart(t *testing.T) {
	now := time.Now().UTC()

	t.Run("snapshot keeps the debt", func(t *testing.T) {
		clock := newVaneConnTestClock()
		state := newVaneLearningState("switchaway-test", clock, nil, time.Hour, vaneDefaultMaxStates)
		state.mu.Lock()
		state.nodes[vaneLearningNodeKey("alpha", "test:alpha")] = &vaneNodeState{
			name: "alpha", identity: "test:alpha",
			successCount: 5, failureCount: 1, countersAt: now,
			switchAway: 3, lastObservedAt: now,
		}
		snapshot := state.snapshotLocked(now)
		state.mu.Unlock()
		require.Len(t, snapshot.Nodes, 1)
		require.Equal(t, 3, snapshot.Nodes[0].SwitchAway, "the snapshot must carry the debt")
	})

	t.Run("restore keeps a fresh debt", func(t *testing.T) {
		restored, valid, invalid := restoreVaneNode(vanePersistedNode{
			Name: "alpha", Identity: "test:alpha",
			SuccessCount: 5, FailureCount: 1, CountersAt: now.Add(-time.Hour),
			SwitchAway: 3,
		}, now)
		require.False(t, invalid)
		require.True(t, valid)
		require.NotNil(t, restored)
		require.Equal(t, 3, restored.switchAway)
	})

	t.Run("stale debt is dropped with its counters", func(t *testing.T) {
		state := &vaneNodeState{}
		valid, invalid := restoreVaneProfile(state, vanePersistedNode{
			Name: "alpha", Identity: "test:alpha",
			SuccessCount: 5, FailureCount: 1, CountersAt: now.Add(-8 * 24 * time.Hour),
			SwitchAway: 3,
		}, now)
		require.False(t, invalid)
		require.False(t, valid, "stale counters are no evidence at all")
		require.Zero(t, state.switchAway, "a debt older than the profile window must not come back")
	})

	t.Run("negative debt is invalid", func(t *testing.T) {
		state := &vaneNodeState{}
		_, invalid := restoreVaneProfile(state, vanePersistedNode{
			Name: "alpha", Identity: "test:alpha",
			SuccessCount: 5, FailureCount: 1, CountersAt: now.Add(-time.Hour),
			SwitchAway: -1,
		}, now)
		require.True(t, invalid, "the store never writes a negative debt")
		require.Zero(t, state.switchAway)
	})

	t.Run("debt alone confers no validity", func(t *testing.T) {
		restored, valid, _ := restoreVaneNode(vanePersistedNode{
			Name: "alpha", Identity: "test:alpha", SwitchAway: 3,
		}, now)
		require.False(t, valid, "reputation alone must not keep a node")
		require.Nil(t, restored)
	})
}

// #235: recordLoss/recordStall write the shared learning store, so a
// retired group's late close observation must not pollute the reload
// successor. The group-local record still updates — only the shared push
// is fenced.
func TestVaneP3B_SupersededGroupDoesNotPushToLearning(t *testing.T) {
	seedKey := func(flow *vaneFlow) (vaneTransport, string, uint16, string, string) {
		return flow.targetStateKey.transport, flow.targetStateKey.targetScope,
			flow.targetStateKey.port, flow.candidate, flow.identity
	}

	t.Run("superseded", func(t *testing.T) {
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		// Live control: the record reaches the shared store.
		group.recordStall(flow, vaneConnectionCloseObservation{TotalReadBytes: 4 << 20}, clock.Now())
		transport, scope, port, candidate, identity := seedKey(flow)
		pushed, ok := group.learning.seedTarget(transport, scope, port, candidate, identity)
		require.True(t, ok, "a live group's record must reach the shared store")
		require.Equal(t, int64(1), pushed.AttemptCount)
		require.Zero(t, pushed.LossSamples)

		// The reload advances the shared state's generation past this
		// group's own generation: the group is retired now.
		activateVaneLearningState(group.learning, group.stateTTL, group.maxStates)

		// Late observations still update the retired group's own record...
		group.recordLoss(flow, vaneConnectionCloseObservation{
			TotalReadBytes: 8 << 20, LossSupported: true, LossRate: 0.5,
		}, clock.Now())
		group.mu.Lock()
		state := group.targetFailures[vaneTargetFailureKey{
			target: flow.targetStateKey,
			member: vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch},
		}]
		group.mu.Unlock()
		require.Equal(t, int64(1), state.lossSamples, "the local record still updates")
		// ...but must not reach the shared store.
		pushed, ok = group.learning.seedTarget(transport, scope, port, candidate, identity)
		require.True(t, ok)
		require.Zero(t, pushed.LossSamples, "the retired group's loss must not reach the successor's store")
		require.InDelta(t, 0, pushed.LossEMA, 1e-9)
	})

	t.Run("closed", func(t *testing.T) {
		group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
		require.NoError(t, group.Close())
		group.recordStall(flow, vaneConnectionCloseObservation{TotalReadBytes: 4 << 20}, clock.Now())
		transport, scope, port, candidate, identity := seedKey(flow)
		_, ok := group.learning.seedTarget(transport, scope, port, candidate, identity)
		require.False(t, ok, "a closed group's record must not reach the shared store")
	})
}

// #232: the liveness verdict map limit must hold even when every entry is
// fresh — the old staleness-only sweep deleted nothing then, so the map grew
// past vaneLivenessStateLimit without bound. Oldest-first eviction, with a
// key tie-break so the choice is deterministic.
func TestVaneP3B_LivenessMapLimitEnforcedWhenAllFresh(t *testing.T) {
	t.Run("oldest first", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := &Vane{clock: clock}
		a.racingRuntime = newVaneRacingRuntime()
		for i := 0; i <= vaneLivenessStateLimit; i++ {
			a.recordLiveness(fmt.Sprintf("node-%02d", i), "id", true)
			clock.Advance(time.Second)
		}
		require.Len(t, a.racingRuntime.liveness, vaneLivenessStateLimit)
		_, oldest := a.racingRuntime.liveness[vaneLivenessKey{name: "node-00", identity: "id"}]
		require.False(t, oldest, "the oldest fresh entry must be evicted first")
		_, newest := a.racingRuntime.liveness[vaneLivenessKey{
			name: fmt.Sprintf("node-%02d", vaneLivenessStateLimit), identity: "id",
		}]
		require.True(t, newest, "the newest entry must survive")
	})

	t.Run("same instant evicts smallest key", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := &Vane{clock: clock}
		a.racingRuntime = newVaneRacingRuntime()
		for i := 0; i <= vaneLivenessStateLimit; i++ {
			a.recordLiveness(fmt.Sprintf("node-%02d", i), "id", true)
		}
		require.Len(t, a.racingRuntime.liveness, vaneLivenessStateLimit)
		_, smallest := a.racingRuntime.liveness[vaneLivenessKey{name: "node-00", identity: "id"}]
		require.False(t, smallest, "same-instant ties must break on the key, deterministically")
	})
}

// UpdatedAt (last publish) while Runtime is judged at one read instant.
// A slow cooldown that was live at UpdatedAt but expired by the read instant
// must not be counted, and the payload must say which instant each half is
// as of.
func TestVaneP3B_DiagnosticsTwoInstants(t *testing.T) {
	group, clock, alpha, beta, metadata := newTargetGroupForTest(t)
	// Populate the node table and advance past any setup cooling.
	_ = prepareTargetHandoffForTest(t, group, metadata, beta)
	group.mu.Lock()
	require.NotNil(t, group.nodes[alpha.Name()])
	group.nodes[alpha.Name()].cooldown = clock.Now().Add(30 * time.Second)
	group.mu.Unlock()

	// No records since: counters stay as of the last publish.
	publishedAt := group.VaneDiagnostics().UpdatedAt
	clock.Advance(61 * time.Second)
	snapshot := group.VaneDiagnostics()
	require.True(t, snapshot.UpdatedAt.Equal(publishedAt),
		"counters must stay as of the last publish, got %v want %v", snapshot.UpdatedAt, publishedAt)
	require.True(t, snapshot.Runtime.RuntimeAt.Equal(clock.Now()),
		"runtime must be judged at the read instant, got %v want %v", snapshot.Runtime.RuntimeAt, clock.Now())
	require.True(t, snapshot.UpdatedAt.Before(snapshot.Runtime.RuntimeAt),
		"the two instants must be told apart: counters %v, runtime %v", snapshot.UpdatedAt, snapshot.Runtime.RuntimeAt)
	require.Zero(t, snapshot.Runtime.ActiveSlowCooldowns,
		"the cooldown was live at UpdatedAt but expired by the read instant")
}
