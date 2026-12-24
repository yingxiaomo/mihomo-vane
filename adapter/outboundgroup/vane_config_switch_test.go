package outboundgroup

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// VANE-CONFIG-02 / VANE-OFF-01 / VANE-ON-01: the real parser and DialContext wiring.
func TestVaneConfigSwitchRunsActualRace(t *testing.T) {
	for _, setting := range []string{"omitted", "null", "false", "true"} {
		t.Run(setting, func(t *testing.T) {
			clock := newVaneConnTestClock()
			underlying := &vaneConnTestConn{readFunc: func(p []byte) (int, error) { return len(p), nil }}
			alpha, beta := newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true)
			alpha.dialConn, alpha.delay, beta.delay = underlying, 20, 10
			config := map[string]any{
				"name": "switch-" + setting, "type": "vane", "proxies": []string{"alpha", "beta"},
				"families": []string{"DOMAIN-SUFFIX,googlevideo.com"}, "reconnect": true,
				"demand-bps": "1M",
			}
			if setting != "omitted" {
				config["vane"] = setting == "true"
			}
			if setting == "null" {
				config["vane"] = nil
			}
			parsed, err := ParseProxyGroup(config, map[string]C.Proxy{
				"COMPATIBLE": newVaneTestProxy("COMPATIBLE", true, false), "alpha": alpha, "beta": beta,
			}, map[string]P.ProxyProvider{}, nil, nil)
			if setting == "null" {
				// An explicit null is no longer silently the default: it
				// fails fast so a half-written line cannot run unnoticed.
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			group := parsed.(*Vane)
			installVaneEventRecorder(group)
			t.Cleanup(func() { _ = group.Close() })
			wantMode := vaneSwitchLive
			if setting == "false" {
				wantMode = vaneSwitchObserve
			}
			require.Equal(t, wantMode, group.switchMode)
			group.clock, group.diagnostics.clock = clock, clock
			// Tests inject the full probe; skip the production preflight, liveness
			// and capacity dials (the fake proxy hands every dial the same conn).
			group.racing.preflight = nil
			group.racing.liveness = nil
			group.racing.capacity = nil
			// Three real low windows meet unchanged production age/size/credit gates.
			var calls atomic.Int32
			entered, release := make(chan struct{}, 1), make(chan struct{})
			group.racing.probe = func(ctx context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
				calls.Add(1)
				if proxy.Name() != "beta" || limit != vaneRacingProbeByteCap {
					return vaneProbeResult{reason: "unexpected-candidate"}
				}
				entered <- struct{}{}
				select {
				case <-release:
					return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 40_000_000, capHit: true}
				case <-ctx.Done():
					return vaneProbeResult{reason: "canceled"}
				}
			}
			metadata := &C.Metadata{Host: "rr-switch.googlevideo.com", DstPort: 443, NetWork: C.TCP}
			conn, err := group.DialContext(t.Context(), metadata)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			observed := conn.(*vaneObservedConn)
			reader, counters := observed.UnwrapReader()
			for i := 0; i < 18; i++ {
				if i > 0 {
					clock.Advance(time.Second)
				}
				n, err := reader.Read(make([]byte, 256*1024))
				require.NoError(t, err)
				for _, counter := range counters {
					counter(int64(n))
				}
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("slow flow did not schedule race")
			}
			require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""))
			require.Equal(t, 1, countVaneEvents(group, "reconnect-suppressed", "no-evidence-candidate"))
			underlying.mu.Lock()
			before := underlying.closeCalls
			underlying.mu.Unlock()
			require.Zero(t, before)
			close(release)
			require.Eventually(t, func() bool {
				group.racingRuntime.mu.Lock()
				defer group.racingRuntime.mu.Unlock()
				return len(group.racingRuntime.inFlightTargets) == 0
			}, time.Second, time.Millisecond)
			require.Equal(t, int32(1), calls.Load())
			group.racingRuntime.mu.Lock()
			require.Len(t, group.racingRuntime.capabilities, 1)
			for member, cap := range group.racingRuntime.capabilities {
				require.Equal(t, "beta", member.name)
				require.Equal(t, float64(40_000_000), cap.lowerBoundBPS)
			}
			require.Equal(t, vaneRacingProbeByteCap, group.racingRuntime.budget.used)
			require.Zero(t, group.racingRuntime.budget.reserved)
			group.racingRuntime.mu.Unlock()
			require.Equal(t, 1, countVaneEvents(group, "handoff-would-commit", "probe"))
			underlying.mu.Lock()
			closes := underlying.closeCalls
			underlying.mu.Unlock()
			if setting == "false" {
				require.Zero(t, closes)
				require.Zero(t, group.VaneDiagnostics().Counters.ReconnectCommitted)
				group.mu.Lock()
				require.Empty(t, group.targetHandoffs)
				require.Empty(t, group.hints)
				require.Empty(t, vaneCooledNodesLocked(group))
				group.mu.Unlock()
				_, err = conn.Read(make([]byte, 1024))
				require.NoError(t, err, "dry-run connection remains readable")
			} else {
				require.Equal(t, 1, closes, "async callback closes without another low window")
				group.mu.Lock()
				require.Len(t, group.targetHandoffs, 1)
				require.True(t, group.nodeCoolingLocked(alpha.Name(), clock.Now()), "the switch cools the node it left")
				group.mu.Unlock()
			}
		})
	}
}

// VANE-OFF-01: an evidence-backed baseline plan must also be observation-only.
func TestVaneOffObserveKnownGoodNeverCloses(t *testing.T) {
	clock := newVaneConnTestClock()
	underlying := &vaneConnTestConn{readFunc: func(p []byte) (int, error) { return len(p), nil }}
	alpha, beta := newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true)
	alpha.dialConn = underlying
	// bandwidth-first scoring picks the node with throughput evidence (beta,
	// seeded below), so both need a dialable connection for this shadow test.
	beta.dialConn = underlying
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchObserve)
	t.Cleanup(func() { _ = group.Close() })
	seedChain01Traffic(t, group, "beta", clock.Now(), 40_000_000)
	metadata := &C.Metadata{Host: "rr-known.googlevideo.com", DstPort: 443, NetWork: C.TCP}
	conn, err := group.DialContext(t.Context(), metadata)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	readVaneLowWindows(t, conn, clock, 3)
	underlying.mu.Lock()
	closes := underlying.closeCalls
	underlying.mu.Unlock()
	require.Zero(t, closes)
	require.Equal(t, 1, countVaneEvents(group, "handoff-would-commit", "baseline"))
	require.Zero(t, group.VaneDiagnostics().Counters.ReconnectCommitted)
	group.mu.Lock()
	require.Empty(t, group.hints)
	require.Empty(t, group.targetHandoffs)
	require.Empty(t, group.ledger)
	require.Empty(t, vaneCooledNodesLocked(group))
	group.mu.Unlock()
}

// VANE-OFF-02: prove prepare succeeded and reached the flow submission gate.
func TestVaneOffValveNeverSubmitsKnownGoodAction(t *testing.T) {
	group, clock, _, _, gamma, flow, observed, underlying, metadata, _ := newValveRig(t, 2_000_000)
	t.Cleanup(func() { _ = group.Close() })
	configureVaneSwitchForTest(t, group, vaneSwitchObserve)
	seedChain01Traffic(t, group, gamma.Name(), clock.Now(), 40_000_000)
	key := group.targetScopeKey(metadata.Host, metadata.DstPort)
	plan, reason := group.prepareReconnectForNodeDetailedSkipCooldown(key, metadata.Host, metadata.DstPort, flow.candidate, flow.identity, flow.nodeEpoch, flow.valveCurrentBPS, true)
	require.Empty(t, reason)
	require.True(t, plan.knownGood)
	require.Equal(t, gamma.Name(), plan.challenger)
	var submissions atomic.Int32
	flow.setPolicySubmitter(func(action vanePolicyAction, delivered bool) {
		submissions.Add(1)
		observed.submitPolicyAction(action, delivered)
	})
	before := group.VaneDiagnostics().Counters.ReconnectCommitted
	flow.noteEmptyWindow(0, vaneThroughputWindow)
	flow.noteEmptyWindow(0, vaneThroughputWindow)
	require.Equal(t, 1, countVaneEvents(group, "reconnect-valve", ""))
	for _, event := range vaneRecordedEvents(group) {
		if event.Kind == "reconnect-valve" {
			require.Empty(t, event.Reason)
			require.Equal(t, gamma.Name(), event.To)
		}
	}
	require.Equal(t, 1, countVaneEvents(group, "handoff-would-commit", "dry-run"))
	require.Zero(t, submissions.Load())
	underlying.mu.Lock()
	closes := underlying.closeCalls
	underlying.mu.Unlock()
	require.Zero(t, closes)
	require.Equal(t, before, group.VaneDiagnostics().Counters.ReconnectCommitted)
}

// GRACE-NO-EVIDENCE-01 / WATCHDOG-NO-EVIDENCE-01: pin every settlement residue.
func TestVaneUntrustedObservationPreservesHealthAndHandoff(t *testing.T) {
	for _, mode := range []vaneSwitchMode{vaneSwitchLive, vaneSwitchObserve} {
		for _, source := range []string{"grace", "watchdog"} {
			t.Run(mode.String()+"/"+source, func(t *testing.T) {
				group, clock, _, beta, metadata := newTargetGroupForTest(t)
				t.Cleanup(func() { _ = group.Close() })
				plan := prepareTargetHandoffForTest(t, group, metadata, beta)
				plan.currentBPS = 4_000_000
				require.Empty(t, group.commitTargetHandoff(plan))
				decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
				require.NotNil(t, decision.handoff)
				flow := newVaneFlow(group, decision.proxy.Name(), metadata)
				flow.identity, flow.nodeEpoch = decision.identity, decision.nodeEpoch
				fast := vaneThroughputObservation{BitsPerSecond: 6_000_000, TotalBytes: 8 * 1024 * 1024, Age: 20 * time.Second}
				if source == "watchdog" {
					fast.BitsPerSecond = 2_000_000
				}
				require.Nil(t, flow.observe(fast))
				// An inconclusive window must retain the claimed token for a real verdict.
				flow.handoff = decision.handoff
				configureVaneSwitchForTest(t, group, mode)
				member := decision.handoff.toLease
				key := flow.targetStateKey
				group.mu.Lock()
				pref := vaneTargetPreference{to: member, expiresAt: clock.Now().Add(10 * time.Minute), updatedAt: clock.Now()}
				group.targetPreferences[key] = pref
				evidence := group.targetEvidence[vaneTargetEvidenceKey{target: key, member: member}]
				failureKey := vaneTargetFailureKey{target: key, member: member}
				failure := vaneTargetFailureState{capBPS: 12_000_000, capSamples: 2, capAt: clock.Now(), lossSamples: 3, attemptCount: 4, suspectedStallCount: 1}
				group.targetFailures[failureKey] = failure
				lease := group.targetHandoffs[key]
				// The tolerated stall window is longer than the handoff TTL;
				// keep the lease alive so the "still valid" assertion holds.
				lease.expiresAt = clock.Now().Add(10 * time.Minute)
				group.targetHandoffs[key] = lease
				group.pendingHandoffs[decision.handoff.id].expiresAt = lease.expiresAt
				slowCount := len(vaneCooledNodesLocked(group))
				group.mu.Unlock()
				Before := group.VaneDiagnostics().Counters
				if source == "grace" {
					clock.Advance(5 * time.Second)
					require.Nil(t, flow.observe(vaneThroughputObservation{BitsPerSecond: 2_000_000, TotalBytes: fast.TotalBytes, Age: 25 * time.Second}))
				} else {
					clock.Advance(stallToleranceForTest(t, flow) + time.Second)
					group.runFlowWatchdogTick(clock.Now())
				}
				flow.mu.Lock()
				if source == "grace" {
					// A graced real window still counts once (STALL-STREAK);
					// the grace only keeps the switch from firing on it.
					require.Equal(t, 1, flow.lowWindows)
				} else {
					// A tolerated stall promotes the streak to the trigger line.
					require.Equal(t, group.flow.lowWindows, flow.lowWindows)
					require.Equal(t, fast, flow.lastSample, "synthetic windows must preserve real throughput evidence")
				}
				require.Same(t, decision.handoff, flow.handoff, "不可信窗口必须保留token，等待真实落地判定")
				flow.mu.Unlock()
				group.mu.Lock()
				require.Equal(t, evidence, group.targetEvidence[vaneTargetEvidenceKey{target: key, member: member}])
				require.Equal(t, pref, group.targetPreferences[key])
				require.Equal(t, failure, group.targetFailures[failureKey], "capBPS and telemetry unchanged")
				require.Equal(t, lease, group.targetHandoffs[key])
				require.True(t, lease.expiresAt.After(clock.Now()), "the untrusted window arrives while the claimed lease is still valid")
				// VERIFY-STALL: in "on" mode a synthetic stall on the landing is
				// evidence about that node, so it may add exactly one cooldown.
				if mode == vaneSwitchLive && source == "watchdog" {
					require.Equal(t, slowCount+1, len(vaneCooledNodesLocked(group)))
				} else {
					require.Equal(t, slowCount, len(vaneCooledNodesLocked(group)))
				}
				if mode == vaneSwitchObserve {
					// A tolerated stall only observes in shadow mode; in "on"
					// mode it is a real switch and legitimately cools the node.
					require.False(t, group.nodeCoolingLocked(flow.candidate, clock.Now()))
				}
				group.mu.Unlock()
				After := group.VaneDiagnostics().Counters
				require.Equal(t, Before.LossSamples, After.LossSamples)
				require.Equal(t, Before.StallAttempts, After.StallAttempts)
				require.Equal(t, Before.StallSuspected, After.StallSuspected)
				require.Zero(t, countVaneEvents(group, "handoff-no-gain", ""))
				require.Zero(t, countVaneEvents(group, "handoff-measured", ""))
				if source == "grace" {
					require.Zero(t, countVaneEvents(group, "race-scheduled", ""))
				} else {
					// A tolerated stall is proof the node stopped delivering,
					// so it goes straight to the race trigger.
					require.Equal(t, 1, countVaneEvents(group, "race-scheduled", ""))
				}
			})
		}
	}
}

// OFF-PROBE-DELETED-01: actual source/AST absence, not an un-compilable reference.
func TestVaneOffProbeDeletedSourceContract(t *testing.T) {
	_, err := os.Stat("vane_offprobe_test.go")
	require.True(t, os.IsNotExist(err), "off-only test file must be deleted")
	paths, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, path := range paths {

		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				require.NotContains(t, []string{"vaneRacingOff", "scheduleEvidenceProbe", "runEvidenceProbe", "clearEvidenceProbeInflight", "evidenceProbeUntil", "evidenceProbeInflight", "vaneEvidenceProbeThrottle"}, id.Name, path)
			}
			return true
		})
	}
}

// SHADOW-KEPT-01: a capability-backed, non-knownGood plan still runs the race.
func TestVaneOffObserveCapabilityPlanStaysDryRun(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchObserve)
	member := vaneMemberLease{name: "beta", identity: group.nodeIdentities["beta"]}
	seedChain01Capability(t, group, member, 40_000_000, clock.Now())
	plan, reason := group.prepareReconnectForNodeDetailed(flow.targetKey, flow.target, flow.port, flow.candidate, flow.identity, flow.nodeEpoch, 1_000_000)
	require.Empty(t, reason)
	require.False(t, plan.knownGood)
	var submitted atomic.Int32
	flow.setPolicySubmitter(func(vanePolicyAction, bool) { submitted.Add(1) })
	for i := 0; i < 3; i++ {
		require.Nil(t, flow.observe(vaneObservationLowSample()))
	}
	require.Eventually(t, func() bool { return countVaneEvents(group, "handoff-would-commit", "capability-cache") == 1 }, time.Second, time.Millisecond)
	require.Equal(t, 1, countVaneEvents(group, "handoff-would-commit", "baseline"))
	require.Zero(t, submitted.Load())
	group.mu.Lock()
	require.Empty(t, group.targetHandoffs)
	require.Empty(t, group.hints)
	require.Empty(t, group.ledger)
	group.mu.Unlock()
}

func TestVaneLegacyRacingKeyDoesNotAffectOtherGroupTypes(t *testing.T) {
	_, err := ParseProxyGroup(map[string]any{"name": "select", "type": "select", "proxies": []string{"alpha"}, "racing": "on"},
		map[string]C.Proxy{"COMPATIBLE": newVaneTestProxy("COMPATIBLE", true, false), "alpha": newVaneTestProxy("alpha", true, true)}, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
}
