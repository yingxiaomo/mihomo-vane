package outboundgroup

// P2 BATCH (#221-#228): one acceptance test per Issue, each failing on the
// pre-fix code. The fixes live in vane.go, vane_flow.go, vane_target.go,
// vane_learning.go, vane_diagnostics.go, vane_conn.go and parser.go.

import (
	"encoding/json"
	"testing"
	"time"

	A "github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// #221: a hash pin that pick honors must also bind the flow-commit paths.
// With the pin in place the prepare and both commits refuse the switch;
// cooling the pinned node lets the same switch through (failover still works).
func TestVaneP2HashPinBindsFlowCommit(t *testing.T) {
	group, clock, byName := newVaneHashPinGroup(t, "a", "b", "c", "d")
	configureVaneFlowForTest(t, group, "DOMAIN,youtube.com")
	chain01ProductionValues(t, group, 2_000_000)
	configureVaneSwitchForTest(t, group, vaneSwitchLive)

	group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: "youtube.com"}}
	metadata := vaneHashMetadata("youtube.com")
	pinned := group.pick(metadata, vaneTransportTCP, true, true)
	require.NotNil(t, pinned, "the hash pin must pick a node")

	var challenger *vaneTestProxy
	for _, name := range []string{"a", "b", "c", "d"} {
		if name != pinned.Name() {
			challenger = byName[name]
			break
		}
	}
	require.NotNil(t, challenger)
	seedChain01Traffic(t, group, challenger.Name(), clock.Now(), 12_000_000)

	plan, reason := chain01Prepare(t, group, metadata, byName[pinned.Name()], 1_600_000)
	require.Equal(t, "hash-pinned", reason, "prepare must refuse to move a pinned flow")
	require.Empty(t, plan.challenger)

	// The race path commits without preparing: prepare with the pin lifted,
	// then commit with it set — both commit sites must refuse.
	group.hashRules = nil
	plan, reason = chain01Prepare(t, group, metadata, byName[pinned.Name()], 1_600_000)
	require.Empty(t, reason)
	require.Equal(t, challenger.Name(), plan.challenger)
	group.hashRules = []vaneFamilyRule{{kind: vaneRuleDomain, value: "youtube.com"}}
	require.Equal(t, "hash-pinned", group.commitTargetHandoff(plan))
	require.Equal(t, "hash-pinned", group.commitReconnectDetailed(plan))

	// Failover: cooling the pinned node makes the pin yield.
	group.mu.Lock()
	group.cooldowns[vaneCooldownKey{
		transport: vaneTransportTCP, target: "youtube.com", port: 443,
		candidate: pinned.Name(), identity: vaneProxyPersistentIdentity(byName[pinned.Name()]),
	}] = clock.Now().Add(time.Hour)
	group.mu.Unlock()
	plan, reason = chain01Prepare(t, group, metadata, byName[pinned.Name()], 1_600_000)
	require.Empty(t, reason, "a cooled pinned node must not block the switch")
	require.NotEmpty(t, plan.challenger)
}

// #222: a voice call at its own steady 100 kbps is not low. Only the opening
// verification runs; the paced vouch then holds while the flow keeps running
// at the vouched rate — no re-probe after the time-based vouch expires, no
// streak, nothing scheduled. A collapse below half the vouched rate breaks
// the vouch and still counts and still triggers.
func TestVaneP2SteadyVoiceFlowIsNotLow(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	calls := installVaneVideoCapacityChecker(t, group, 40_000_000)
	voice := vaneThroughputObservation{BitsPerSecond: 100_000, TotalBytes: 8 << 20, Age: 20 * time.Second, Delivered: true}
	clock.Advance(5 * time.Second)
	require.Nil(t, flow.observe(voice))
	// The opening verification is async: wait for it to land before the
	// remaining windows, so the steady rate is established by then.
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, 10*time.Millisecond, "the opening verification runs once")
	require.Eventually(t, func() bool { return countVaneEvents(group, "capacity-check", "paced") == 1 }, time.Second, 10*time.Millisecond, "the node vouches that it out-delivers the flow")

	// Step past the time-based vouch (1 min after the first check): the
	// rate-based hold must keep the flow graced with no re-probe.
	clock.Advance(2 * time.Minute)
	for i := 0; i < 5; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(voice))
	}
	require.Zero(t, vaneFlowLowWindows(flow))
	require.Equal(t, int32(1), calls.Load(), "a steady flow at the vouched rate is never re-probed")
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
	require.Zero(t, countVaneEvents(group, "reconnect-prepared", ""))
	require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
	require.Zero(t, countVaneEvents(group, "reconnect-prepared", ""))

	// The node is now limited for the collapse rate (50 kbps < 2 x 40 kbps),
	// and 40 kbps is below half the vouched 100 kbps, so the collapse breaks
	// the rate-based hold as well as the expired time-based vouch: the probe
	// confirms the node is the limit instead of vouching it paced.
	limitedCalls := installVaneVideoCapacityChecker(t, group, 50_000)
	for i := 0; i < vaneDefaultLowWindows; i++ {
		clock.Advance(5 * time.Second)
		require.Nil(t, flow.observe(vaneThroughputObservation{BitsPerSecond: 40_000, TotalBytes: 8 << 20, Age: 25 * time.Second, Delivered: true}))
	}
	// The collapse windows wait for the async capacity verdict: they hold
	// pendingSignalLows until a limited verdict settles them into lowWindows.
	// Wait for the verdict before asserting the streak, or the assertion races
	// the goroutine (flaky on windows-latest 1.25).
	require.Eventually(t, func() bool { return limitedCalls.Load() == 1 }, time.Second, 10*time.Millisecond, "the collapse is verified once")
	require.Eventually(t, func() bool {
		return countVaneEvents(group, "capacity-check", "limited") == 1
	}, time.Second, 10*time.Millisecond)
	require.Equal(t, vaneDefaultLowWindows, vaneFlowLowWindows(flow),
		"a collapse below the flow's own steady rate must still count")
}

// #223: a trickling flow is not a dead landing. Windows that delivered bytes
// above the valve floor must not arm the re-evaluation valve; two genuinely
// empty windows still fire it.
func TestVaneP2ValveIgnoresTricklingWindows(t *testing.T) {
	group, _, _, _, _, flow, observed, _, _, _ := newValveRig(t, 2_000_000)

	flow.noteEmptyWindow(6*1024, vaneThroughputWindow)
	flow.noteEmptyWindow(6*1024, vaneThroughputWindow)
	require.Zero(t, valveEventCount(t, group), "trickling windows must not arm the valve")
	require.False(t, observed.policyClosed)

	flow.noteEmptyWindow(0, vaneThroughputWindow)
	flow.noteEmptyWindow(0, vaneThroughputWindow)
	require.Equal(t, 1, valveEventCount(t, group), "two truly empty windows still fire the valve")
}

// #223: the valve's second opinion may only break a landing that produced no
// samples when the challenger is a knownGood — a capability-only candidate
// (a probe that never carried this flow) is not enough to move it.
func TestVaneP2ValveRequiresKnownGoodChallenger(t *testing.T) {
	group, clock, _, _, gamma, flow, observed, _, _, _ := newValveRig(t, 2_000_000)
	group.mu.Lock()
	gammaLease := group.memberLeaseLocked(gamma.Name(), gamma.identity)
	group.mu.Unlock()
	seedChain01Capability(t, group, gammaLease, 12_000_000, clock.Now())

	flow.noteEmptyWindow(0, vaneThroughputWindow)
	flow.noteEmptyWindow(0, vaneThroughputWindow)
	require.False(t, observed.policyClosed, "a capability-only challenger must not move a landing that produced no samples")
	require.Equal(t, 1, countVaneEvents(group, "reconnect-valve", "no-known-good-challenger"))
}

// #223: the conn hook reports the window's delivered bytes, not just that a
// window was empty. #299: it also reports the window's own length, because the
// valve judges trickle by rate and a slow flow's window can be much longer than
// the nominal 5 s.
func TestVaneP2ConnEmptyWindowReportsBytes(t *testing.T) {
	clock := newVaneConnTestClock()
	var got []int64
	var windows []time.Duration
	reads := make([]vaneConnTestRead, 12)
	for i := range reads {
		reads[i] = vaneConnTestRead{payload: make([]byte, 1024)}
	}
	observed := newVaneObservedConn(&vaneConnTestConn{reads: reads}, clock, nil, nil).(*vaneObservedConn)
	observed.setOnEmptyWindow(func(bytes int64, window time.Duration) {
		got = append(got, bytes)
		windows = append(windows, window)
	})
	for i := 0; i < 6; i++ {
		if i > 0 {
			clock.Advance(time.Second)
		}
		_, err := observed.Read(make([]byte, 1024))
		require.NoError(t, err)
	}
	require.Equal(t, []int64{6 * 1024}, got, "the hook reports the window's delivered bytes")
	require.Equal(t, []time.Duration{vaneThroughputWindow}, windows, "the hook reports the window's own length")
}

// #224: a restore decays the cumulative-loss counters once, and the decayed
// pair is stamped at now — so the first post-restart booking does not decay
// the same interval a second time.
func TestVaneP2RestoreDoesNotDoubleDecay(t *testing.T) {
	now := time.Now()
	node, valid, _ := restoreVaneNode(vanePersistedNode{
		Name: "beta", Identity: "test:beta", LastSeen: now,
		SuccessCount: 2, CountersAt: now,
		CumulSent: 10_000, CumulRetrans: 900,
		CumulObservedAt: now.Add(-3 * 24 * time.Hour),
	}, now)
	require.True(t, valid)
	require.Equal(t, uint64(6514), node.cumulSent)
	require.Equal(t, uint64(586), node.cumulRetrans)
	require.True(t, node.cumulAt.Equal(now), "the decayed counters pair with now, not with the old stamp")

	group, clock := cumulDecayGroup(t)
	group.mu.Lock()
	state := group.nodes["alpha"]
	state.cumulSent, state.cumulRetrans = node.cumulSent, node.cumulRetrans
	state.cumulAt = clock.Now()
	group.mu.Unlock()
	bookCumul(t, group, 500, 0)
	sent, retrans, _ := cumulState(group)
	require.Equal(t, uint64(7014), sent, "booking right after a restore must not decay the interval again")
	require.Equal(t, uint64(586), retrans)
}

// #225: a stale target record must not come back at restore — neither into
// the in-memory store nor into a live record seeded from it.
func TestVaneP2RestoreDropsStaleTargetEvidence(t *testing.T) {
	clock := newVaneConnTestClock()
	now := clock.Now()
	store := newVaneLearningTestStore()
	snapshot := vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion, Group: "vane-p2", UpdatedAt: now,
		Targets: []vanePersistedTarget{
			{
				Transport: vaneTransportTCP.String(), TargetScope: "youtube.com", Port: 443,
				Candidate: "alpha", Identity: "test:alpha",
				LossEMA: 0.1, LossSamples: 2, AttemptCount: 2,
				LastObservedAt: now.Add(-time.Hour),
			},
			{
				Transport: vaneTransportTCP.String(), TargetScope: "youtube.com", Port: 443,
				Candidate: "beta", Identity: "test:beta",
				LossEMA: 0.5, LossSamples: 20, AttemptCount: 20,
				LastObservedAt: now.Add(-8 * 24 * time.Hour),
			},
		},
	}
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)
	store.data[vaneLearningStorageKey("vane-p2")] = payload

	state := newVaneLearningState("vane-p2", clock, store, time.Hour, 16)
	_, ok := state.seedTarget(vaneTransportTCP, "youtube.com", 443, "alpha", "test:alpha")
	require.True(t, ok, "a fresh target record must seed")
	_, ok = state.seedTarget(vaneTransportTCP, "youtube.com", 443, "beta", "test:beta")
	require.False(t, ok, "a target record older than the 7-day bound must not seed")
}

// #225: pushing a stale record into the store must not resurrect it into a
// live record — a fresh loss sample starts from zero, not from the stale EMA.
func TestVaneP2StaleTargetSeedIsNotResurrected(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	group.learning.pushTarget(vanePersistedTarget{
		Transport: flow.targetStateKey.transport.String(), TargetScope: flow.targetStateKey.targetScope, Port: flow.targetStateKey.port,
		Candidate: flow.candidate, Identity: flow.identity,
		LossEMA: 0.5, LossSamples: 20, AttemptCount: 20, SuspectedStallCount: 0,
		LastObservedAt: clock.Now().Add(-8 * 24 * time.Hour),
	}, clock.Now())

	group.recordLoss(flow, vaneConnectionCloseObservation{TotalReadBytes: 8 << 20, LossSupported: true, LossRate: 0.01}, clock.Now())
	group.mu.Lock()
	state := group.targetFailures[vaneTargetFailureKey{target: flow.targetStateKey, member: vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch}}]
	group.mu.Unlock()
	require.Equal(t, int64(1), state.lossSamples, "the stale seed must not resurrect its sample count")
	require.InDelta(t, 0.01, state.lossEMA, 1e-9)
}

// #225: the prune sweeps stale per-target failure records; a fresh one
// survives.
func TestVaneP2PruneDropsStaleTargetEvidence(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	member := vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch}
	staleKey := vaneTargetFailureKey{target: flow.targetStateKey, member: member}
	freshKey := vaneTargetFailureKey{target: vaneTargetKey{transport: flow.targetStateKey.transport, targetScope: flow.targetStateKey.targetScope, port: 8443}, member: member}
	group.mu.Lock()
	group.targetFailures[staleKey] = vaneTargetFailureState{lossEMA: 0.5, lossSamples: 20, attemptCount: 20, lastObservedAt: clock.Now().Add(-8 * 24 * time.Hour)}
	group.targetFailures[freshKey] = vaneTargetFailureState{lossEMA: 0.1, lossSamples: 2, attemptCount: 2, lastObservedAt: clock.Now()}
	forcePruneTargetState(group, clock.Now())
	_, staleGone := group.targetFailures[staleKey]
	_, freshKept := group.targetFailures[freshKey]
	group.mu.Unlock()
	require.False(t, staleGone, "a stale per-target record must be pruned")
	require.True(t, freshKept, "a fresh per-target record must survive")
}

// #226: live writers reset stale counters before folding a new sample — a
// week-old success/failure pair does not resurrect into the profile.
func TestVaneP2StaleCountersResetOnSample(t *testing.T) {
	now := time.Now()
	stale := &vaneNodeState{successCount: 100, failureCount: 50, countersAt: now.Add(-8 * 24 * time.Hour)}
	stale.recordSample(now, true)
	require.Equal(t, uint64(1), stale.successCount)
	require.Equal(t, uint64(0), stale.failureCount)

	fresh := &vaneNodeState{successCount: 100, failureCount: 50, countersAt: now.Add(-time.Hour)}
	fresh.recordSample(now, true)
	require.Equal(t, uint64(101), fresh.successCount, "fresh counters keep accumulating")
	require.Equal(t, uint64(50), fresh.failureCount)
}

// #226: a stale latency EMA is replaced by the new sample, not folded into it.
func TestVaneP2StaleLatencyResetsOnSample(t *testing.T) {
	group, clock := cumulDecayGroup(t)
	group.mu.Lock()
	state := group.nodes["alpha"]
	identity, epoch := state.identity, state.epoch
	state.latencyMs, state.latencySamples, state.latencyAt = 800, 10, clock.Now().Add(-8*24*time.Hour)
	group.mu.Unlock()

	group.recordLatencyIdentity("alpha", identity, epoch, 100*time.Millisecond)
	group.mu.Lock()
	state = group.nodes["alpha"]
	require.Equal(t, float64(100), state.latencyMs)
	require.Equal(t, uint64(1), state.latencySamples)
	group.mu.Unlock()
}

// #226: stale close-profile totals are reset before the new close is added.
func TestVaneP2StaleCloseProfileResetsOnClose(t *testing.T) {
	group, clock := cumulDecayGroup(t)
	group.mu.Lock()
	state := group.nodes["alpha"]
	identity, epoch := state.identity, state.epoch
	state.totalDuration, state.durationCount, state.downloadTotal, state.totalsAt = 10*time.Hour, 100, 1<<30, clock.Now().Add(-8*24*time.Hour)
	group.mu.Unlock()

	group.recordCloseProfileIdentity("alpha", identity, epoch, vaneConnectionCloseObservation{Age: 10 * time.Second, TotalReadBytes: 1 << 20})
	group.mu.Lock()
	state = group.nodes["alpha"]
	require.Equal(t, 10*time.Second, state.totalDuration)
	require.Equal(t, uint64(1), state.durationCount)
	require.Equal(t, uint64(1<<20), state.downloadTotal)
	group.mu.Unlock()
}

// #227: capacity checks that never measured anything are counted apart from
// the measured outcomes, and a verdict the capacity epoch discarded is its own
// bucket — paced + limited + unmeasured + stale == all checks.
func TestVaneP2CapacityUnmeasuredCountedSeparately(t *testing.T) {
	group, _, _ := newVaneObservationRig(t, vaneSwitchLive)
	for _, reason := range []string{"paced", "limited", "no-proxy", "budget-denied", "probe-invalid", "stale-limited"} {
		group.diagnostics.record(vaneDiagnosticRecord{kind: "capacity-check", reason: reason})
	}
	counters := group.VaneDiagnostics().Counters
	require.Equal(t, uint64(6), counters.CapacityChecks)
	require.Equal(t, uint64(1), counters.CapacityPaced)
	require.Equal(t, uint64(1), counters.CapacityLimited)
	require.Equal(t, uint64(3), counters.CapacityUnmeasured)
	require.Equal(t, uint64(1), counters.CapacityStale)
	require.Equal(t, counters.CapacityChecks,
		counters.CapacityPaced+counters.CapacityLimited+counters.CapacityUnmeasured+counters.CapacityStale)
}

// #228: a typo'd option must fail the parse naming the key; valid options
// (and the common group keys) parse fine.
func TestVaneP2UnknownVaneKeysRejected(t *testing.T) {
	parse := func(extra map[string]any) error {
		proxyMap := map[string]C.Proxy{
			"COMPATIBLE": A.NewProxy(outbound.NewBase(outbound.BaseOption{Name: "COMPATIBLE", Type: C.Compatible})),
			"fallback":   newVaneTestProxy("fallback", true, false),
			"alpha":      newVaneTestProxy("alpha", true, true),
		}
		config := map[string]any{"name": "vane-p2", "type": "vane", "proxies": []string{"alpha"}, "empty-fallback": "fallback"}
		for k, v := range extra {
			config[k] = v
		}
		parsed, err := ParseProxyGroup(config, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
		if err == nil {
			_ = parsed.(*Vane).Close()
		}
		return err
	}
	for _, key := range []string{"demad-bps", "switch-margn", "target-cooldwon"} {
		err := parse(map[string]any{key: 1})
		require.Error(t, err, key)
		require.Contains(t, err.Error(), key)
	}
	// The removed event collector's keys are unknown now (#286): a config
	// that still carries them must fail loudly instead of silently
	// running without the collector.
	for _, key := range []string{"collect-events", "collector-dir", "collector-queue-size", "collector-max-file-size", "collector-max-file-age", "collector-flush-interval"} {
		err := parse(map[string]any{key: 1})
		require.Error(t, err, key)
		require.Contains(t, err.Error(), key)
	}
	require.NoError(t, parse(map[string]any{"demand-bps": "20M", "switch-margin": 2.0}))
}
