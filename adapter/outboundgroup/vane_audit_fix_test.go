package outboundgroup

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	A "github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// VERIFY-STALL-GRACE: a recently-fast graced low window says nothing about the
// node the flow just landed on — the client was reading fast 30 seconds ago —
// so it must not trigger the landing penalty. Synthetic silence still does
// (existing VERIFY-STALL coverage pins that side).
func TestVaneGracedLowsDoNotPenalizeLanding(t *testing.T) {
	group, clock, flow := newVaneObservationRig(t, vaneSwitchLive)
	key := group.targetScopeKey(flow.target, flow.port)
	now := clock.Now()
	group.mu.Lock()
	group.ledger[key] = vaneSwitchLedger{verifyNode: flow.candidate, verifyAt: now}
	group.mu.Unlock()

	fast := vaneThroughputObservation{BitsPerSecond: 6_000_000, TotalBytes: 8 * 1024 * 1024, Duration: 4 * time.Second, Age: 20 * time.Second}
	require.Nil(t, flow.observe(fast))
	for i := 0; i < 2; i++ {
		clock.Advance(5 * time.Second)
		low := vaneObservationLowSample()
		low.Duration = 4 * time.Second
		require.Nil(t, flow.observe(low))
	}
	require.Zero(t, countVaneEvents(group, "verify-penalty", ""),
		"a recently-fast graced landing must not cool the node")
	group.mu.Lock()
	cooling := group.nodeCoolingLocked(flow.candidate, clock.Now())
	group.mu.Unlock()
	require.False(t, cooling, "the landing node stays eligible")
}

// STICKY-SWEEP: sticky entries expire after one TTL, but the only prune points
// sit on reconnect paths — the write path must sweep them itself, or the map
// grows with every distinct host ever dialed until a stall happens to prune.
func TestVaneStickySweepExpiresWithoutReconnect(t *testing.T) {
	group, clock, alpha, _, _ := newTargetGroupForTest(t)
	now := clock.Now()
	group.mu.Lock()
	defer group.mu.Unlock()
	for i := 0; i < 8; i++ {
		group.rememberStickyLocked(fmt.Sprintf("host-%d.example.com", i), 443, alpha.Name(), now)
	}
	group.rememberStickyLocked("host-9.example.com", 443, alpha.Name(), now)
	require.Len(t, group.stickiness, 9, "no sweep inside the interval")

	later := now.Add(vaneStickyTTL + vaneStickySweepInterval)
	group.rememberStickyLocked("host-0.example.com", 443, alpha.Name(), later)
	require.Len(t, group.stickiness, 1, "expired stickies are swept by the write path alone")
}

// AUDIT-2026-11-28 opt-in fixes: a broken collector must degrade (native
// events off), not fail the whole config apply; rotated files are bounded;
// a stuck release cannot hold
// the config mux forever.
func TestVaneNativeCollectorFailureDegradesActivation(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocked, []byte("file"), 0o600))
	// Built directly: the constructor would reject the non-home path before
	// the acquire could exercise its own directory failure.
	spec := &vaneNativeCollectorSpec{directory: blocked, queueSize: 8, maxFileSize: 1 << 20, maxFileAge: time.Minute, flushInterval: 5 * time.Second}
	_, err := acquireVaneNativeCollector(spec)
	require.Error(t, err, "a file in place of the directory must fail the acquire")

	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, newVaneTestProxy("alpha", true, true))
	group.collectorSpec = spec
	batch := PrepareVaneLearningStates(map[string]C.Proxy{"vane": A.NewProxy(group)})
	require.Len(t, batch.entries, 1)
	require.Nil(t, batch.entries[0].collector, "the group runs with events disabled")
	require.NotNil(t, batch.entries[0].owner, "learning activation is unaffected")
	batch.Commit()
	group.Close()
}

func TestVaneNativePreparePreservesForeignAndActiveDirs(t *testing.T) {
	// The collector creates its privacy key under the home directory; a
	// fresh one keeps the test off the developer's real profile and makes
	// it pass on runners where ~/.config/mihomo does not exist. The test
	// store keeps the learning state out of cache.db, which Windows could
	// not remove from the temporary home while the singleton holds it.
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(oldHome) })
	useVaneLearningRegistryStoreForTest(t, "vane-test", newVaneLearningTestStore())

	parent := t.TempDir()
	foreign := filepath.Join(parent, "g-backup", "sentinel.txt")
	require.NoError(t, os.MkdirAll(filepath.Dir(foreign), 0o700))
	require.NoError(t, os.WriteFile(foreign, []byte("user backup"), 0o600))
	oldSpec := &vaneNativeCollectorSpec{directory: parent, queueSize: 8, maxFileSize: 1 << 20, maxFileAge: time.Minute, flushInterval: 5 * time.Second}
	old, err := acquireVaneNativeCollector(oldSpec)
	require.NoError(t, err)
	t.Cleanup(func() { releaseVaneNativeCollector(old) })
	active := filepath.Join(old.spec.directory, "sentinel.txt")
	require.NoError(t, os.WriteFile(active, []byte("active collector"), 0o600))

	group, _ := newVaneGroupForTest(newVaneConnTestClock(), 16, time.Hour, newVaneTestProxy("alpha", true, true))
	newSpec := *oldSpec
	newSpec.queueSize++
	group.collectorSpec = &newSpec
	t.Cleanup(func() { _ = group.Close() })
	batch := PrepareVaneLearningStates(map[string]C.Proxy{"vane": A.NewProxy(group)})
	require.Len(t, batch.entries, 1)
	require.NotNil(t, batch.entries[0].collector)
	batch.Commit()
	for _, path := range []string{foreign, active} {
		_, err := os.Stat(path)
		require.NoError(t, err, "prepare must preserve foreign data and the previous active collector")
	}
}

func TestVaneNativeRotatedFilesAreBounded(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < vaneNativeRetainedFiles+4; i++ {
		name := filepath.Join(dir, fmt.Sprintf("vane-native-v1.run.%d.%d.jsonl.ready", base.Add(time.Duration(i)*time.Second).Unix(), i))
		require.NoError(t, os.WriteFile(name, []byte("{}\n"), 0o600))
		stamp := base.Add(time.Duration(i) * time.Second)
		require.NoError(t, os.Chtimes(name, stamp, stamp))
	}
	pruneVaneNativeFiles(dir)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, vaneNativeRetainedFiles, "rotated files are capped")
	_, err = os.Stat(filepath.Join(dir, "vane-native-v1.run.0.0.jsonl.ready"))
	require.True(t, os.IsNotExist(err), "the oldest files go first")
}

func TestVaneNativeReleaseDeadlineContinuesReload(t *testing.T) {
	previous := vaneNativeReleaseDeadline
	vaneNativeReleaseDeadline = 30 * time.Millisecond
	t.Cleanup(func() { vaneNativeReleaseDeadline = previous })
	collector := &vaneNativeCollector{
		registryKey: "deadline-test", references: 1,
		stop: make(chan struct{}), done: make(chan struct{}), started: make(chan error, 1),
	}
	vaneNativeCollectorRegistry.Lock()
	vaneNativeCollectorRegistry.entries["deadline-test"] = collector
	vaneNativeCollectorRegistry.Unlock()
	t.Cleanup(func() {
		vaneNativeCollectorRegistry.Lock()
		delete(vaneNativeCollectorRegistry.entries, "deadline-test")
		vaneNativeCollectorRegistry.Unlock()
	})

	start := time.Now()
	releaseVaneNativeCollector(collector)
	require.Less(t, time.Since(start), time.Second, "the reload must not wait forever for a stuck collector")
	require.True(t, collector.stopped, "the stop signal was still delivered")
}

// TEST-PICK-PROBE-EVIDENCE-01 (2026-11-28 production incident): a node that
// went bad keeps its 7-day learning score because all its flows left and no
// fresh samples arrive — the pick then steers new flows onto it (probe said
// 0.15Mbps, pick tp=0.42, twice in a row). A fresh non-cap-hit probe now
// replaces the candidate's throughput estimate; a cap-hit record is a floor
// and never demotes.
func TestVanePickUsesFreshProbeEvidence(t *testing.T) {
	tests := []struct {
		name       string
		learnedBPS float64
		probeBPS   float64
		probeBytes int64
		capHit     bool
		wantCap    bool
	}{
		{
			name:       "slow probe caps learned throughput",
			learnedBPS: 20_000_000,
			probeBPS:   150_000,
			probeBytes: 4096,
			wantCap:    true,
		},
		{
			name:       "probe without history has proportional cost",
			probeBPS:   5_000_000,
			probeBytes: 4096,
			wantCap:    true,
		},
		{
			name:       "cap hit keeps learned throughput",
			learnedBPS: 20_000_000,
			probeBPS:   150_000,
			probeBytes: 4 << 20,
			capHit:     true,
		},
		{
			name:       "reduced budget cap keeps learned throughput",
			learnedBPS: 20_000_000,
			probeBPS:   5_242_880,
			probeBytes: 64 << 10,
			capHit:     true,
		},
		{
			// CAPACITY-FROM-PROBES: a timed probe measures the node, the
			// passive estimate only what the client asked for, so a faster
			// reading replaces it.
			name:       "faster timed probe replaces learned throughput",
			learnedBPS: 2_000_000,
			probeBPS:   17_800_000,
			probeBytes: 4096,
			wantCap:    true,
		},
		{
			name:       "faster cap hit raises learned throughput",
			learnedBPS: 2_000_000,
			probeBPS:   40_000_000,
			probeBytes: 4 << 20,
			capHit:     true,
			wantCap:    true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
			t.Cleanup(func() {
				group.Close()
				dropVaneRecordedEvents(group)
			})
			now := clock.Now()
			if test.learnedBPS > 0 {
				group.observeThroughputIdentity(alpha.Name(), alpha.identity, vaneTransportTCP, now, test.learnedBPS)
				group.observeThroughputIdentity(alpha.Name(), alpha.identity, vaneTransportTCP, now, test.learnedBPS)
			}
			group.mu.Lock()
			group.learning.mu.Lock()
			learned := group.ensureProxyNodeLocked(alpha, now).snapshot(vaneTransportTCP, now)
			group.learning.mu.Unlock()
			group.mu.Unlock()
			if test.learnedBPS > 0 {
				require.True(t, learned.throughput.valid)
				require.InDelta(t, math.Log(test.learnedBPS), learned.throughput.value, 1e-12)
			} else {
				require.False(t, learned.throughput.valid)
			}

			group.racingRuntime.mu.Lock()
			group.racingRuntime.capabilities[vaneMemberLease{name: alpha.Name(), identity: alpha.identity}] = vaneCapabilityRecord{
				lowerBoundBPS: test.probeBPS, bytes: test.probeBytes, capHit: test.capHit, observedAt: now,
			}
			group.racingRuntime.mu.Unlock()

			// A single candidate exposes its actual pick score without a second
			// raw probe accidentally winning the old test's name-only assertion.
			var scored []vaneDiagnosticRecord
			group.diagnostics.sink = func(record vaneDiagnosticRecord) {
				if record.kind == "pick-scored" {
					scored = append(scored, record)
				}
			}
			metadata := &C.Metadata{Host: "probe.example", DstPort: 443, NetWork: C.TCP}
			decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, alpha.Name(), decision.proxy.Name())
			require.Len(t, scored, 1)

			expected := learned
			if test.wantCap {
				// PROBE-HINT: a fresh probe (confidence 1) replaces the
				// learned estimate in the throughput dimension, so the
				// expected snapshot carries the probe reading as a hint
				// with full confidence rather than as the estimate itself.
				expected.probeHint = vaneMetricEstimate{value: math.Log(test.probeBPS), evidence: 1, confidence: 1, valid: true}
			}
			parts := scoreVaneMetricsPartsWith(vaneScoringFlat(), expected)
			require.Equal(t, parts.total, scored[0].scoreMicros, "the pick must score throughput in log(bit/s), not raw bit/s")
			require.Equal(t, parts.explain(), scored[0].scoreParts)
			if test.wantCap {
				require.Less(t, parts.throughput, 10.0, "a sub-20M probe must not receive the maximum-throughput score")
			}

			group.mu.Lock()
			group.learning.mu.Lock()
			after := group.nodes[alpha.Name()].snapshot(vaneTransportTCP, now)
			group.learning.mu.Unlock()
			group.mu.Unlock()
			require.Equal(t, learned.throughput, after.throughput, "the probe cap is pick-local and must not rewrite learning")
		})
	}
}

// TEST-PICK-PROBE-EVIDENCE-EPOCH-01: records for the same name+identity can
// coexist across promotions. Pick must use the newest observation, not the
// first map entry; in particular a newer cap-hit floor must cancel an older
// non-cap demotion.
func TestVanePickUsesNewestCapabilityEvidenceAcrossEpochs(t *testing.T) {
	tests := []struct {
		name         string
		oldCapHit    bool
		newCapHit    bool
		newProbeBPS  float64
		wantProbeCap bool
	}{
		{name: "new cap hit replaces old demotion", oldCapHit: false, newCapHit: true, newProbeBPS: 150_000},
		{name: "new non cap replaces old floor", oldCapHit: true, newCapHit: false, newProbeBPS: 2_000_000, wantProbeCap: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
			t.Cleanup(func() { _ = group.Close() })
			now := clock.Now()
			group.observeThroughputIdentity(alpha.Name(), alpha.identity, vaneTransportTCP, now, 20_000_000)
			group.observeThroughputIdentity(alpha.Name(), alpha.identity, vaneTransportTCP, now, 20_000_000)

			group.mu.Lock()
			group.learning.mu.Lock()
			learned := group.ensureProxyNodeLocked(alpha, now).snapshot(vaneTransportTCP, now)
			group.learning.mu.Unlock()
			group.mu.Unlock()

			group.racingRuntime.mu.Lock()
			group.racingRuntime.capabilities[vaneMemberLease{name: alpha.Name(), identity: alpha.identity, epoch: 1}] = vaneCapabilityRecord{
				lowerBoundBPS: 150_000, bytes: 4096, capHit: test.oldCapHit, observedAt: now.Add(-time.Minute),
			}
			group.racingRuntime.capabilities[vaneMemberLease{name: alpha.Name(), identity: alpha.identity, epoch: 2}] = vaneCapabilityRecord{
				lowerBoundBPS: test.newProbeBPS, bytes: 4096, capHit: test.newCapHit, observedAt: now,
			}
			group.racingRuntime.mu.Unlock()

			var scored []vaneDiagnosticRecord
			group.diagnostics.sink = func(record vaneDiagnosticRecord) {
				if record.kind == "pick-scored" {
					scored = append(scored, record)
				}
			}
			metadata := &C.Metadata{Host: "probe-epoch.example", DstPort: 443, NetWork: C.TCP}
			decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			require.Equal(t, alpha.Name(), decision.proxy.Name())
			require.Len(t, scored, 1)

			expected := learned
			if test.wantProbeCap {
				expected.throughput = vaneMetricEstimate{value: math.Log(test.newProbeBPS), evidence: 1, confidence: 1, valid: true}
			}
			parts := scoreVaneMetricsPartsWith(vaneScoringFlat(), expected)
			require.Equal(t, parts.total, scored[0].scoreMicros)
			require.Equal(t, parts.explain(), scored[0].scoreParts)
		})
	}
}

// TEST-FAMILY-GEOIP-01 (2026-11-28): GEOIP family rules give IP-only services
// (Telegram MTProto dials hardcoded IPs with no SNI) a family scope, so the
// ledger, hints and target memory apply to them too. Matching needs
// geoip.dat, which the sandbox lacks — fail-closed is pinned here; the real
// match is verified on the router like the GEOSITE round was.
func TestVaneFamilyGEOIPParseScopeAndFailClosed(t *testing.T) {
	rules, err := parseVaneFamilyRules([]string{"GEOIP,telegram"})
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, "telegram", rules[0].scope(), "the category is the scope, shared with GEOSITE,telegram")

	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	_, ok := matchVaneFamilyRule(&C.Metadata{DstIP: netip.MustParseAddr("91.108.56.145")}, rules)
	require.False(t, ok, "missing geoip database is no match, never an error")
}

func TestVaneIPTargetKeepsPerIPScopeWithoutGeoIP(t *testing.T) {
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	group, _, _, _, _ := newTargetGroupForTest(t)
	configureVaneFlowForTest(t, group, "GEOIP,telegram")

	key := group.targetScopeKey("91.108.56.145", 443)
	require.Empty(t, key.target, "without geoip data the IP target has no scope")
	stateKey := group.flowStateKeyForTarget("91.108.56.145", 443)
	require.Equal(t, "91.108.56.145", stateKey.targetScope, "the per-IP fallback lease is unchanged")
}
