package outboundgroup

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	// The default measures Cloudflare throughput; service-specific paths may differ.
	vaneDefaultRacingURL          = "https://speed.cloudflare.com/__down?bytes=33554432"
	vaneDefaultRacingBudgetMBHour = int64(64)
	// PROBE-CAP: 8MB per probe keeps a two-candidate race cheap (16MB worst
	// case) while still measuring 32 Mbps over the 2s steady window.
	vaneRacingProbeByteCap = int64(8 * 1024 * 1024)
	// vaneRacingProbeDuration bounds a probe by time, not bytes: a fast node
	// fills a small byte cap in a fraction of a second, which cannot measure
	// 50-100Mbps. Two seconds of sustained transfer is enough to rank speeds.
	vaneRacingProbeDuration = 2 * time.Second
	// Allow dial/TLS setup and the bounded download to finish within one probe.
	vaneRacingProbeTimeout       = 8 * time.Second
	vaneRacingMaxChallengers     = 2
	vaneRacingCapabilityTTL      = 10 * time.Minute
	vaneRacingProbeCursorTTL     = 10 * time.Minute // idle expiry, not a per-candidate failure ban
	vaneRacingNoWinnerCooldown   = 30 * time.Second
	vaneRacingMinimumReservation = int64(64 * 1024)
	// vaneRacingProbeMinDuration is the measurement floor for a proven
	// throughput lower bound. A probe whose header consumed almost the whole
	// budget leaves a body-read window of a few milliseconds; dividing by it
	// reports a bound far above what the node delivered (4KB in 1ms reads as
	// 32Mbps). Clamping to 100ms understates instead of overstating: a lower
	// bound is a promise that the node is at least this fast, so erring low
	// only makes the race more conservative, while erring high can pick the
	// wrong winner and poison the capability cache.
	vaneRacingProbeMinDuration = 100 * time.Millisecond
	// PROBE-WARMUP: the rate skips the first megabyte. TCP slow-start lives
	// there, and charging it as transmission time cost every node a roughly
	// fixed second - which made a 24Mbps node report 12Mbps and flattered
	// nodes whose handshake was quick. The bytes still count toward the cap;
	// only the measured window starts after the warmup.
	vaneRacingProbeWarmup = int64(1024 * 1024)
	// STAGED-PROBE: a wider, cheap preflight pool. Dial+TLS plus a bounded
	// Range request tells "reachable and starting fast" for a few hundred KB,
	// so a dead or slow-handshake candidate never reaches the full probe.
	vaneRacingPreflightCandidates = 8
	vaneRacingPreflightRangeBytes = int64(512 * 1024)
	// vaneRacingPreflightSlowHandshake: a slow TLS handshake usually means a
	// long RTT, whose slow start needs more window than a fast link; halve the
	// start-rate floor for those instead of dropping steady-fast nodes.
	vaneRacingPreflightSlowHandshake = 200 * time.Millisecond
	vaneRacingPreflightTimeout       = 4 * time.Second
	vaneRacingPreflightMinBPS        = float64(2_000_000)
	// vaneRacingPreflightTransferRTTFactor scales the transfer budget with
	// the measured handshake time. A 500ms-RTT line needs about a second
	// for the handshake alone, and a 512KB window over a slow start needs
	// seconds more — a single flat timeout killed every high-RTT node.
	vaneRacingPreflightTransferRTTFactor = 8
	// vaneRacingPreflightMinRateBytes is the smallest window from which a
	// transfer rate can be judged. Below it the transfer time is dominated
	// by the round trip, so the measured bps would describe the window size
	// rather than the line.
	vaneRacingPreflightMinRateBytes = int64(64 * 1024)
	// vaneRacingPreflightMinRangeBytes is the floor for the 416 retry: a
	// range smaller than this cannot be served by any endpoint.
	vaneRacingPreflightMinRangeBytes = int64(16 * 1024)
)

type vaneSwitchMode uint8

const (
	vaneSwitchObserve vaneSwitchMode = iota
	vaneSwitchLive
)

func (m vaneSwitchMode) String() string {
	switch m {
	case vaneSwitchObserve:
		return "shadow"
	case vaneSwitchLive:
		return "on"
	default:
		return "unknown"
	}
}

// vaneSwitchMode records whether the group acts on its own decisions. It is
// derived from the group's "vane" flag and is not a racing knob: it gates
// the paths that close a connection or cool a node.
func vaneSwitchModeFor(option VaneOption) vaneSwitchMode {
	if option.Vane != nil && !*option.Vane {
		return vaneSwitchObserve
	}
	return vaneSwitchLive
}

type vaneRacingConfig struct {
	url             *url.URL
	budgetBytesHour int64
	probe           vaneProbeFunc
	preflight       vanePreflightFunc
}

type vaneProbeFunc func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult

// vanePreflightFunc is the cheap half of a probe: dial, TLS, and a bounded
// Range request. It exists so a wide candidate pool can be filtered before the
// full download probe spends its bytes.
type vanePreflightFunc func(context.Context, C.Proxy, *url.URL) vanePreflightResult

type vanePreflightResult struct {
	ok     bool
	reason string
	bytes  int64
}

type vaneCapabilityRecord struct {
	lowerBoundBPS float64
	bytes         int64
	capHit        bool
	observedAt    time.Time
	// demoted marks a probe record real traffic came in far below. It keeps
	// admissions honest, but an app-limited window is no steady-rate
	// measurement, so pick must not cap on it (PROBE-GAP-DEMOTE).
	demoted bool
}

type vaneRaceRequest struct {
	targetKey   vaneTargetKey
	target      string
	port        uint16
	current     vaneMemberLease
	currentBPS  float64
	requiredBPS float64
	totalBytes  int64
	age         time.Duration
	lowWindows  int
	generation  uint64
	requestedAt time.Time
}

type vaneRaceResult struct {
	request       vaneRaceRequest
	taskID        uint64
	winner        vaneMemberLease
	lowerBoundBPS float64
	source        string
}

type vaneRaceCandidate struct {
	proxy         C.Proxy
	member        vaneMemberLease
	targetBPS     float64
	targetFresh   bool
	capabilityBPS float64
	capFresh      bool
	capDemoted    bool
	scoreMicros   int64
	blockUntil    time.Time
	// commitBlocked marks a target backoff or node cooldown still running:
	// commitTargetHandoff refuses both, so such a candidate is never a
	// fallback worth probing. Only a stall park is skipped at commit time.
	commitBlocked bool
	delayZero     bool
}

type vaneProbeResult struct {
	valid         bool
	reason        string
	bytes         int64
	duration      time.Duration
	lowerBoundBPS float64
	capHit        bool
}

type vaneRacingBudget struct {
	startedAt time.Time
	used      int64
	reserved  int64
	resets    int64
}

type vaneRaceProbeCursor struct {
	member    vaneMemberLease
	updatedAt time.Time
}

type vaneRacingRuntime struct {
	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	inFlight      bool
	nextTaskID    uint64
	activeTasks   map[uint64]context.CancelFunc
	capabilities  map[vaneMemberLease]vaneCapabilityRecord
	noWinnerUntil map[vaneTargetKey]time.Time
	probeCursors  map[vaneTargetKey]vaneRaceProbeCursor
	budget        vaneRacingBudget
	budgetResets  int64
	closed        bool
}

func newVaneRacingConfig(option VaneOption) (vaneRacingConfig, error) {
	config := vaneRacingConfig{budgetBytesHour: vaneDefaultRacingBudgetMBHour * 1024 * 1024}
	rawURL := strings.TrimSpace(option.RacingURL)
	if rawURL == "" {
		rawURL = vaneDefaultRacingURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Hostname() == "" {
		return vaneRacingConfig{}, fmt.Errorf("racing-url must be a complete HTTPS URL without userinfo")
	}
	if parsed.Fragment != "" {
		return vaneRacingConfig{}, fmt.Errorf("racing-url must not contain a fragment")
	}
	config.url = parsed
	config.probe = probeVaneCapability
	config.preflight = preflightVaneCandidate
	return config, nil
}

func newVaneRacingRuntime() vaneRacingRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	return vaneRacingRuntime{
		ctx:           ctx,
		cancel:        cancel,
		activeTasks:   make(map[uint64]context.CancelFunc),
		capabilities:  make(map[vaneMemberLease]vaneCapabilityRecord),
		noWinnerUntil: make(map[vaneTargetKey]time.Time),
		probeCursors:  make(map[vaneTargetKey]vaneRaceProbeCursor),
	}
}

func (a *Vane) stopRacing() {
	a.racingRuntime.mu.Lock()
	if a.racingRuntime.closed {
		a.racingRuntime.mu.Unlock()
		return
	}
	a.racingRuntime.closed = true
	cancel := a.racingRuntime.cancel
	cancels := make([]context.CancelFunc, 0, len(a.racingRuntime.activeTasks))
	for _, taskCancel := range a.racingRuntime.activeTasks {
		cancels = append(cancels, taskCancel)
	}
	a.racingRuntime.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, taskCancel := range cancels {
		taskCancel()
	}
}

func (a *Vane) racingGenerationCurrent(generation uint64) bool {
	a.mu.Lock()
	a.learning.mu.Lock()
	current := !a.closed && generation == a.learningGeneration && generation == a.learning.generation
	a.learning.mu.Unlock()
	a.mu.Unlock()
	a.racingRuntime.mu.Lock()
	closed := a.racingRuntime.closed
	a.racingRuntime.mu.Unlock()
	return current && !closed
}

func (a *Vane) scheduleReconnectRace(request vaneRaceRequest, callback func(vaneRaceResult), done ...func()) (bool, string) {
	// done releases the caller's per-flow race round even when the engine
	// returns without invoking the callback. It is variadic so existing test
	// callers that do not own a flow round stay unchanged.
	var finished func()
	if len(done) > 0 {
		finished = done[0]
	}
	// An empty targetScope means the flow is not gate-eligible. The scope comes
	// from reconnect-domains, or — when that gate is empty — from the
	// family rule that scoped the flow.
	if callback == nil || request.targetKey.targetScope == "" {
		return false, "invalid-race-request"
	}
	now := a.clock.Now()
	a.racingRuntime.mu.Lock()
	if a.racingRuntime.closed {
		a.racingRuntime.mu.Unlock()
		return false, "group-closed"
	}
	if a.racingRuntime.inFlight {
		a.racingRuntime.mu.Unlock()
		return false, "race-in-flight"
	}
	a.pruneRaceStateLocked(now)
	if until := a.racingRuntime.noWinnerUntil[request.targetKey]; until.After(now) {
		a.racingRuntime.mu.Unlock()
		return false, "no-winner-cooldown"
	}
	a.racingRuntime.inFlight = true
	a.racingRuntime.nextTaskID++
	taskID := a.racingRuntime.nextTaskID
	ctx, cancel := context.WithCancel(a.racingRuntime.ctx)
	a.racingRuntime.activeTasks[taskID] = cancel
	a.racingRuntime.mu.Unlock()

	a.diagnostics.record(vaneDiagnosticRecord{
		kind:       "race-scheduled",
		handoffID:  taskID,
		target:     request.target,
		bucket:     request.targetKey.targetScope,
		port:       request.port,
		from:       request.current.name,
		bps:        request.currentBPS,
		totalBytes: request.totalBytes,
		age:        request.age,
		lowWindows: request.lowWindows,
	})
	go a.runReconnectRace(ctx, cancel, taskID, request, callback, finished)
	return true, ""
}

func (a *Vane) finishRaceTask(taskID uint64, request vaneRaceRequest, noWinner, stale bool) {
	now := a.clock.Now()
	a.racingRuntime.mu.Lock()
	delete(a.racingRuntime.activeTasks, taskID)
	a.racingRuntime.inFlight = false
	// A stale race says nothing about the current candidates, so it must not
	// suppress the next race for this target.
	if noWinner && !stale && !a.racingRuntime.closed {
		a.racingRuntime.noWinnerUntil[request.targetKey] = now.Add(vaneRacingNoWinnerCooldown)
	}
	a.pruneRaceStateLocked(now)
	a.racingRuntime.mu.Unlock()
}

func (a *Vane) pruneRaceStateLocked(now time.Time) {
	for target, until := range a.racingRuntime.noWinnerUntil {
		if !until.After(now) {
			delete(a.racingRuntime.noWinnerUntil, target)
		}
	}
	trimTargetMap(a.racingRuntime.noWinnerUntil, vaneTargetStateLimit, func(until time.Time) time.Time { return until })
	for target, cursor := range a.racingRuntime.probeCursors {
		if now.Before(cursor.updatedAt) || now.Sub(cursor.updatedAt) >= vaneRacingProbeCursorTTL {
			delete(a.racingRuntime.probeCursors, target)
		}
	}
	trimTargetMap(a.racingRuntime.probeCursors, vaneTargetStateLimit, func(cursor vaneRaceProbeCursor) time.Time { return cursor.updatedAt })
}

func (a *Vane) runReconnectRace(ctx context.Context, cancel context.CancelFunc, taskID uint64, request vaneRaceRequest, callback func(vaneRaceResult), done func()) {
	defer cancel()
	noWinner := true
	stale := false
	var lastProbed vaneMemberLease
	defer func() {
		// Advance only a funded, completed round. Group cancellation and stale
		// generations must not steer the next round; canceling a losing peer
		// after finding a winner does not cancel the round itself.
		if lastProbed.name != "" && !stale && ctx.Err() == nil && a.racingGenerationCurrent(request.generation) {
			a.racingRuntime.mu.Lock()
			if !a.racingRuntime.closed {
				a.racingRuntime.probeCursors[request.targetKey] = vaneRaceProbeCursor{member: lastProbed, updatedAt: a.clock.Now()}
			}
			a.racingRuntime.mu.Unlock()
		}
		a.finishRaceTask(taskID, request, noWinner, stale)
		if done != nil {
			done()
		}
	}()
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:      "race-started",
		handoffID: taskID,
		target:    request.target,
		bucket:    request.targetKey.targetScope,
		port:      request.port,
		from:      request.current.name,
		bps:       request.currentBPS,
	})

	candidates, reason := a.snapshotRaceCandidates(request)
	if reason != "" {
		if reason == "stale-generation" {
			stale = true
			a.recordRaceDiscardedStale(request, "", taskID)
		} else {
			a.recordRaceNoWinner(request, reason, taskID)
		}
		return
	}
	for _, candidate := range candidates {
		if candidate.targetFresh && candidate.targetBPS >= request.requiredBPS {
			if !a.validateRaceWinner(request, candidate.member) {
				stale = true
				a.recordRaceDiscardedStale(request, candidate.member.name, taskID)
				return
			}
			noWinner = false
			a.recordRaceQualified(request, taskID, candidate.member, candidate.targetBPS, "target-evidence")
			callback(vaneRaceResult{request: request, taskID: taskID, winner: candidate.member, lowerBoundBPS: candidate.targetBPS, source: "target-evidence"})
			return
		}
	}
	for _, candidate := range candidates {
		if candidate.capFresh && candidate.capabilityBPS >= request.requiredBPS {
			if !a.validateRaceWinner(request, candidate.member) {
				stale = true
				a.recordRaceDiscardedStale(request, candidate.member.name, taskID)
				return
			}
			noWinner = false
			a.recordRaceQualified(request, taskID, candidate.member, candidate.capabilityBPS, "capability-cache")
			callback(vaneRaceResult{request: request, taskID: taskID, winner: candidate.member, lowerBoundBPS: candidate.capabilityBPS, source: "capability-cache"})
			return
		}
	}

	candidates = a.preflightRaceCandidates(ctx, candidates)
	if len(candidates) == 0 {
		a.recordRaceNoWinner(request, "preflight-failed", taskID)
		return
	}
	probeCandidates := a.selectRaceProbeCandidates(request.targetKey, candidates, a.clock.Now())
	if len(probeCandidates) == 0 {
		a.recordRaceNoWinner(request, "cached-below-required", taskID)
		return
	}

	limits := a.reserveRaceBudget(len(probeCandidates), a.clock.Now())
	if len(limits) == 0 {
		a.diagnostics.record(vaneDiagnosticRecord{kind: "race-budget-denied", handoffID: taskID, target: request.target, bucket: request.targetKey.targetScope, port: request.port, from: request.current.name})
		a.recordRaceNoWinner(request, "budget-denied", taskID)
		return
	}
	probeCandidates = probeCandidates[:len(limits)]
	lastProbed = probeCandidates[len(probeCandidates)-1].member

	type outcome struct {
		candidate vaneRaceCandidate
		result    vaneProbeResult
		limit     int64
	}
	outcomes := make(chan outcome, len(probeCandidates))
	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()
	for index, candidate := range probeCandidates {
		limit := limits[index]
		go func(candidate vaneRaceCandidate, limit int64) {
			probe := a.racing.probe
			if probe == nil {
				probe = probeVaneCapability
			}
			result := probe(probeCtx, candidate.proxy, a.racing.url, limit)
			a.settleRaceBudget(limit, result.bytes)
			outcomes <- outcome{candidate: candidate, result: result, limit: limit}
		}(candidate, limit)
	}

	remaining := len(probeCandidates)
	for remaining > 0 {
		select {
		case <-ctx.Done():
			a.diagnostics.record(vaneDiagnosticRecord{kind: "race-canceled", reason: "group-canceled", handoffID: taskID, target: request.target, bucket: request.targetKey.targetScope, port: request.port, from: request.current.name})
			return
		case outcome := <-outcomes:
			remaining--
			result := outcome.result
			kind := "race-probe-invalid"
			if result.valid {
				kind = "race-probe-success"
			} else if errors.Is(probeCtx.Err(), context.Canceled) && result.reason == "canceled" {
				kind = "race-probe-canceled"
			}
			a.diagnostics.record(vaneDiagnosticRecord{
				kind:       kind,
				reason:     result.reason,
				handoffID:  taskID,
				target:     request.target,
				bucket:     request.targetKey.targetScope,
				port:       request.port,
				from:       request.current.name,
				to:         outcome.candidate.member.name,
				bps:        result.lowerBoundBPS,
				totalBytes: result.bytes,
				age:        result.duration,
			})
			if result.valid && a.validateRaceWinner(request, outcome.candidate.member) {
				a.racingRuntime.mu.Lock()
				a.racingRuntime.capabilities[outcome.candidate.member] = vaneCapabilityRecord{
					lowerBoundBPS: result.lowerBoundBPS, bytes: result.bytes, capHit: result.capHit, observedAt: a.clock.Now(),
				}
				a.pruneCapabilitiesLocked(a.clock.Now())
				a.racingRuntime.mu.Unlock()
			}
			if !result.valid || result.lowerBoundBPS < request.requiredBPS {
				continue
			}
			if !a.validateRaceWinner(request, outcome.candidate.member) {
				stale = true
				a.recordRaceDiscardedStale(request, outcome.candidate.member.name, taskID)
				continue
			}
			probeCancel()
			noWinner = false
			a.recordRaceQualified(request, taskID, outcome.candidate.member, result.lowerBoundBPS, "probe")
			callback(vaneRaceResult{request: request, taskID: taskID, winner: outcome.candidate.member, lowerBoundBPS: result.lowerBoundBPS, source: "probe"})
			for remaining > 0 {
				drained := <-outcomes
				remaining--
				drainedKind := "race-probe-invalid"
				if drained.result.valid {
					// A probe that completed (cap-hit) before the winner fired
					// is a paid measurement: bank its capability instead of
					// re-probing the same node next round.
					drainedKind = "race-probe-surplus"
				} else if errors.Is(probeCtx.Err(), context.Canceled) && drained.result.reason == "canceled" {
					drainedKind = "race-probe-canceled"
				}
				a.diagnostics.record(vaneDiagnosticRecord{
					kind: drainedKind, reason: drained.result.reason, handoffID: taskID,
					target: request.target, bucket: request.targetKey.targetScope, port: request.port,
					from: request.current.name, to: drained.candidate.member.name,
					bps:        drained.result.lowerBoundBPS,
					totalBytes: drained.result.bytes, age: drained.result.duration,
				})
				if drained.result.valid && a.validateRaceWinner(request, drained.candidate.member) {
					a.racingRuntime.mu.Lock()
					a.racingRuntime.capabilities[drained.candidate.member] = vaneCapabilityRecord{
						lowerBoundBPS: drained.result.lowerBoundBPS, bytes: drained.result.bytes, capHit: drained.result.capHit, observedAt: a.clock.Now(),
					}
					a.pruneCapabilitiesLocked(a.clock.Now())
					a.racingRuntime.mu.Unlock()
				}
			}
			return
		}
	}
	a.recordRaceNoWinner(request, "no-qualified-challenger", taskID)
}

// selectRaceProbeCandidates rotates only paid probes, after real-target and
// capability proofs have had their chance. Each target keeps its own bounded,
// identity-bound cursor because target evidence can filter different
// candidate pools. Probe failures never become business-health evidence.
func (a *Vane) selectRaceProbeCandidates(target vaneTargetKey, candidates []vaneRaceCandidate, now time.Time) []vaneRaceCandidate {
	a.racingRuntime.mu.Lock()
	a.pruneRaceStateLocked(now)
	cursor, ok := a.racingRuntime.probeCursors[target]
	a.racingRuntime.mu.Unlock()
	start := 0
	if ok {
		// Match by name+identity, not the full lease: an innocent epoch bump
		// (ranking selected the node between rounds) must not reset the
		// rotation and re-probe the candidates that just failed. A real
		// replacement changes the identity and misses on purpose.
		for index, candidate := range candidates {
			if candidate.member.name == cursor.member.name && candidate.member.identity == cursor.member.identity {
				start = index + 1
				break
			}
		}
	}
	selected := make([]vaneRaceCandidate, 0, vaneRacingMaxChallengers)
	for offset := 0; offset < len(candidates) && len(selected) < vaneRacingMaxChallengers; offset++ {
		candidate := candidates[(start+offset)%len(candidates)]
		if !candidate.capFresh {
			selected = append(selected, candidate)
		}
	}
	return selected
}

func (a *Vane) snapshotRaceCandidates(request vaneRaceRequest) ([]vaneRaceCandidate, string) {
	proxies := a.GetProxies(false)
	type healthyProxy struct {
		proxy C.Proxy
		alive bool
		delay uint16
	}
	healthy := make([]healthyProxy, 0, len(proxies))
	for _, proxy := range proxies {
		healthy = append(healthy, healthyProxy{proxy: proxy, alive: proxy.AliveForTestUrl(a.testURL), delay: proxy.LastDelayForTestUrl(a.testURL)})
	}
	now := a.clock.Now()
	candidates := make([]vaneRaceCandidate, 0, len(proxies))
	a.mu.Lock()
	a.learning.mu.Lock()
	if request.generation != a.learningGeneration || request.generation != a.learning.generation || !a.memberLeaseCurrentLocked(request.current) {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return nil, "stale-generation"
	}
	for _, item := range healthy {
		proxy := item.proxy
		identity := vaneProxyPersistentIdentity(proxy)
		if proxy.Name() == request.current.name || !item.alive || identity == "" {
			continue
		}
		// P1 (audit 2026-11-22): the lease keeps its zero epoch for a node
		// without live state. Promoting the persisted learning epoch here
		// made validateRaceWinner demand a live a.nodes entry the node cannot
		// have (adoption happens only when something actually selects it), so
		// every probe result for a never-selected node was discarded as false
		// stale-generation — racing was silently inert for exactly its target
		// demographic, burning the probe budget on repeats. Zero-epoch leases
		// pass memberLeaseCurrentLocked on identity match, and the capability
		// records written under epoch 0 are found by the zero-epoch fallback
		// in prepare/commit.
		member := a.memberLeaseLocked(proxy.Name(), identity)
		snapshot := vaneMetricsSnapshot{}
		if state := a.nodes[proxy.Name()]; state != nil && state.identity == identity {
			snapshot = state.snapshot(vaneTransportTCP, now)
		}
		targetBPS, targetFresh, targetDegraded := a.targetEvidenceLocked(request.targetKey, member, now)
		// Round3 item 8a: fresh real-target evidence below the race bar proves
		// the candidate slow for this target — probing its generic capability
		// would only spend budget on a loser.
		if targetFresh && (targetDegraded || targetBPS < request.requiredBPS) {
			continue
		}
		// Round3 item 8a: a dial-cooldown candidate is rejected at commit time
		// anyway — do not pay a probe for it.
		dialKey := vaneCooldownKey{transport: vaneTransportTCP, target: request.target, port: request.port, candidate: member.name, identity: member.identity}
		if a.cooldownUntilLocked(dialKey, now, false).After(now) {
			continue
		}
		blockUntil, commitBlocked := a.targetMemberBlockedLocked(request.targetKey, member, now)
		// NODE-COOLDOWN: a node sits out on its own record, across every target.
		if state := a.nodes[member.name]; state != nil && state.cooldown.After(blockUntil) {
			blockUntil = state.cooldown
		}
		if a.nodeCoolingLocked(member.name, now) {
			commitBlocked = true
		}
		// Step 3: the loss and stall records stay observations — they only
		// filter or cool a challenger here and never write back to the failure
		// streak. The baseline path applies the same two guards in prepare
		// (TARGET-GUARDS); a frequent staller it skips lands here, parked.
		// Same lock (a.mu) and same read style as targetMemberBlockedLocked.
		if state, ok := a.targetFailures[vaneTargetFailureKey{target: request.targetKey, member: member}]; ok {
			if state.lossDegraded() {
				continue
			}
			// A frequent staller is not excluded: it is parked on its own
			// cooldown so an idle challenger wins the slot, while the
			// earliest-expiry fallback still recovers it when everyone cools.
			if state.stallFrequent() {
				if until := now.Add(vaneStallCooldown); until.After(blockUntil) {
					blockUntil = until
				}
			}
		}
		candidates = append(candidates, vaneRaceCandidate{
			proxy: proxy, member: member, targetBPS: targetBPS, targetFresh: targetFresh,
			scoreMicros: scoreVaneMetricsFlat(snapshot), blockUntil: blockUntil, commitBlocked: commitBlocked,
			delayZero: item.delay == 0,
		})
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
	if len(candidates) == 0 {
		return nil, "no-challenger"
	}

	a.racingRuntime.mu.Lock()
	for index := range candidates {
		// EPOCH-0 FALLBACK: a probe of a never-selected node wrote its record
		// under epoch 0; once the node is adopted its lease carries epoch 1.
		// Without the fallback that record is invisible here and the node is
		// re-probed (even a cached slow one) for the whole capability TTL —
		// the same fallback pick, prepare and commit already apply. The exact
		// lease still wins when both exist.
		capability, ok := a.racingRuntime.capabilities[candidates[index].member]
		if !ok {
			zeroEpoch := candidates[index].member
			zeroEpoch.epoch = 0
			capability, ok = a.racingRuntime.capabilities[zeroEpoch]
		}
		if ok && !capability.observedAt.IsZero() && now.Sub(capability.observedAt) <= vaneRacingCapabilityTTL {
			candidates[index].capDemoted = capability.demoted
			if !capability.demoted {
				candidates[index].capFresh = true
				candidates[index].capabilityBPS = capability.lowerBoundBPS
			}
		}
	}
	a.racingRuntime.mu.Unlock()

	// Round3 item 8a: a candidate with no evidence at all and no successful
	// health check is not known to be fast — probing an unknown spends budget
	// without buying information.
	pool := candidates[:0]
	for _, candidate := range candidates {
		if !candidate.targetFresh && !candidate.capFresh && !candidate.capDemoted && candidate.delayZero {
			continue
		}
		pool = append(pool, candidate)
	}
	candidates = pool
	if len(candidates) == 0 {
		return nil, "no-challenger"
	}

	available := candidates[:0]
	blocked := make([]vaneRaceCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.blockUntil.After(now) {
			blocked = append(blocked, candidate)
		} else {
			available = append(available, candidate)
		}
	}
	if len(available) == 0 {
		// STALL-ONLY FALLBACK: when everyone is cooling, only a candidate held
		// back by the stall park alone is recovered — commit does not check
		// that park. A target backoff or node cooldown (switch-away, slow) is
		// refused at commit as candidate-cooldown/challenger-slow-cooldown, so
		// probing it would spend budget on a certain rejection and, because a
		// probe winner skips the no-winner suppression, repeat every round
		// until the cooldown ends. With no stall-only candidate the race ends
		// on the no-winner path, which installs the normal suppression.
		parked := blocked[:0]
		for _, candidate := range blocked {
			if !candidate.commitBlocked {
				parked = append(parked, candidate)
			}
		}
		blocked = parked
		if len(blocked) == 0 {
			return nil, "challengers-cooling"
		}
		sort.Slice(blocked, func(i, j int) bool {
			if !blocked[i].blockUntil.Equal(blocked[j].blockUntil) {
				return blocked[i].blockUntil.Before(blocked[j].blockUntil)
			}
			return blocked[i].member.name < blocked[j].member.name
		})
		available = append(available, blocked[0])
	}
	candidates = available
	sort.SliceStable(candidates, func(i, j int) bool {
		return orderRaceCandidatesLess(candidates[i], candidates[j])
	})
	return candidates, ""
}

// orderRaceCandidatesLess orders race candidates best-first. Scores are a
// 0-10 rate where higher wins (compareVaneCandidateScores), so the score tie
// break MUST be descending — an ascending order here puts the worst nodes at
// the front of the pool, and the preflight/selection cuts then probe exactly
// those worst nodes.
func orderRaceCandidatesLess(left, right vaneRaceCandidate) bool {
	if left.targetFresh != right.targetFresh {
		return left.targetFresh
	}
	if left.targetFresh && left.targetBPS != right.targetBPS {
		return left.targetBPS > right.targetBPS
	}
	if left.capFresh != right.capFresh {
		return left.capFresh
	}
	if left.capFresh && left.capabilityBPS != right.capabilityBPS {
		return left.capabilityBPS > right.capabilityBPS
	}
	if left.scoreMicros != right.scoreMicros {
		return left.scoreMicros > right.scoreMicros
	}
	return left.member.name < right.member.name
}

// vaneFreshCapability is one fresh probe measurement. capHit marks a probe
// that filled the byte cap: its bps is a floor (more exists beyond it), not a
// measured rate — usable as challenger evidence, never as a pick demotion.
type vaneFreshCapability struct {
	bps        float64
	capHit     bool
	observedAt time.Time
	demoted    bool
}

// snapshotFreshCapabilities copies the fresh capability records (TTL 10min).
// "Fresh" is the admission semantics: reconnect prepare/commit treat a record
// inside the TTL as probe evidence that may skip a race. The pick scorer uses
// snapshotCapabilitiesForScoring instead, which also returns fade-window
// records. It takes racingRuntime.mu only and MUST be called without holding
// a.mu or learning.mu: no caller of prepare/commit may hold racingRuntime.mu
// when calling in, and no path may ever take racingRuntime.mu before a.mu.
// The order is racingRuntime.mu first (snapshot, released), then a.mu.
func (a *Vane) snapshotFreshCapabilities(now time.Time) map[vaneMemberLease]vaneFreshCapability {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	fresh := make(map[vaneMemberLease]vaneFreshCapability, len(a.racingRuntime.capabilities))
	for member, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || now.Sub(record.observedAt) > vaneRacingCapabilityTTL {
			continue
		}
		fresh[member] = vaneFreshCapability{bps: record.lowerBoundBPS, capHit: record.capHit, observedAt: record.observedAt, demoted: record.demoted}
	}
	return fresh
}

// snapshotCapabilitiesForScoring copies capability records inside the fade
// window (two TTLs) for the pick scorer. Records older than the fresh TTL
// carry observedAt in the fade range: PROBE-EVIDENCE-PICK grades them with
// vaneProbeEvidenceFreshness, so their influence decays instead of dropping
// at the TTL edge. Evidence admission (prepare/commit) must keep using
// snapshotFreshCapabilities — an aged record may soften a score, never skip
// a probe. Lock contract mirrors snapshotFreshCapabilities.
func (a *Vane) snapshotCapabilitiesForScoring(now time.Time) map[vaneMemberLease]vaneFreshCapability {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	fresh := make(map[vaneMemberLease]vaneFreshCapability, len(a.racingRuntime.capabilities))
	for member, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || now.Sub(record.observedAt) > 2*vaneRacingCapabilityTTL {
			continue
		}
		fresh[member] = vaneFreshCapability{bps: record.lowerBoundBPS, capHit: record.capHit, observedAt: record.observedAt, demoted: record.demoted}
	}
	return fresh
}

// vaneProbeEvidenceFreshness grades probe evidence age: 1 through the fresh
// TTL, then a linear fade to 0 across one more TTL. The scoring path uses it
// as the estimate confidence so a proven node's advantage decays instead of
// vanishing at the TTL edge.
func vaneProbeEvidenceFreshness(now, observedAt time.Time) float64 {
	age := now.Sub(observedAt)
	if age <= 0 {
		return 1
	}
	if age <= vaneRacingCapabilityTTL {
		return 1
	}
	fade := vaneRacingCapabilityTTL - (age - vaneRacingCapabilityTTL)
	if fade <= 0 {
		return 0
	}
	return float64(fade) / float64(vaneRacingCapabilityTTL)
}

func (a *Vane) validateRaceWinner(request vaneRaceRequest, member vaneMemberLease) bool {
	if !a.racingGenerationCurrent(request.generation) {
		return false
	}
	release, ok := a.lockVaneIdentities(map[string]string{
		request.current.name: request.current.identity,
		member.name:          member.identity,
	})
	if !ok {
		return false
	}
	defer release()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.memberLeaseCurrentLocked(request.current) && a.memberLeaseCurrentLocked(member)
}

func (a *Vane) reserveRaceBudget(count int, now time.Time) []int64 {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	return a.reserveRaceBudgetBytesLocked(count, vaneRacingProbeByteCap, now)
}

// reserveRaceBudgetBytes reserves count reservations of per bytes each. The
// preflight stage uses a much smaller reservation than a full probe.
func (a *Vane) reserveRaceBudgetBytes(count int, per int64, now time.Time) []int64 {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	return a.reserveRaceBudgetBytesLocked(count, per, now)
}

// vaneBudgetHourElapsed reports whether the calendar hour that startedAt
// opened has lapsed by now. A window opened at 19:45 is spent when the clock
// passes 20:00, so evening demand starts each hour with a full budget.
func vaneBudgetHourElapsed(startedAt, now time.Time) bool {
	if startedAt.IsZero() || !now.After(startedAt) {
		return false
	}
	start, end := startedAt.Truncate(time.Hour), now.Truncate(time.Hour)
	return end.After(start)
}

func (a *Vane) reserveRaceBudgetBytesLocked(count int, per int64, now time.Time) []int64 {
	if count <= 0 || per <= 0 {
		return nil
	}
	budget := &a.racingRuntime.budget
	// CALENDAR-HOUR WINDOW: the budget covers one calendar hour, not the first
	// hour after process start. Evening demand used to inherit a window that
	// idle-day exploration had already drained (2026-12-03: full at 20:30,
	// 58min of evidence-blind switching), so a window whose hour has lapsed
	// resets even with budget spent, as long as nothing is still reserved.
	// The 64MB/h cap itself is unchanged: within any single calendar hour at
	// most one window is live, so hourly spend still cannot exceed the cap.
	if budget.startedAt.IsZero() || vaneBudgetHourElapsed(budget.startedAt, now) {
		if budget.reserved == 0 {
			a.racingRuntime.budgetResets++
			*budget = vaneRacingBudget{startedAt: now}
		}
	}
	available := a.racing.budgetBytesHour - budget.used - budget.reserved
	limits := make([]int64, 0, count)
	for len(limits) < count && available >= vaneRacingMinimumReservation {
		limit := per
		if available < limit {
			limit = available
		}
		limits = append(limits, limit)
		budget.reserved += limit
		available -= limit
	}
	return limits
}

// preflightRaceCandidates filters a wider candidate pool with the cheap
// handshake+Range preflight, so the full probe only runs on nodes that proved
// they can start a download. Each preflight reserves its own tiny slice of the
// racing budget and settles with the bytes it actually read.
func (a *Vane) preflightRaceCandidates(ctx context.Context, candidates []vaneRaceCandidate) []vaneRaceCandidate {
	preflight := a.racing.preflight
	if preflight == nil || len(candidates) == 0 {
		return candidates
	}
	// FRESH-FIRST: candidates with fresh capability evidence are settled by
	// the fast paths long before this pool is consulted; preflighting them
	// only spends budget to re-learn what is already known.
	unknown := make([]vaneRaceCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if !candidate.capFresh {
			unknown = append(unknown, candidate)
		}
	}
	pool := unknown
	if len(pool) == 0 {
		return candidates
	}
	if len(pool) > vaneRacingPreflightCandidates {
		pool = pool[:vaneRacingPreflightCandidates]
	}
	// RESERVE-ACTUAL: reserve what the request will really ask for. The
	// Range is clamped to the endpoint's advertised size, so reserving the
	// full window over-reserves small endpoints and can deny a concurrent
	// race for budget it does not need.
	rangeBytes := vaneRacingPreflightRangeBytes
	if a.racing.url != nil {
		rangeBytes = vanePreflightRangeFor(a.racing.url)
	}
	limits := a.reserveRaceBudgetBytes(len(pool), rangeBytes, a.clock.Now())
	if len(limits) == 0 {
		return candidates
	}
	pool = pool[:len(limits)]
	type outcome struct {
		index     int
		candidate vaneRaceCandidate
		ok        bool
	}
	outcomes := make(chan outcome, len(pool))
	for index, candidate := range pool {
		limit := limits[index]
		go func(index int, c vaneRaceCandidate, limit int64) {
			result := preflight(ctx, c.proxy, a.racing.url)
			a.settleRaceBudget(limit, result.bytes)
			outcomes <- outcome{index: index, candidate: c, ok: result.ok}
		}(index, candidate, limit)
	}
	// BEST-FIRST-ORDER: the outcomes arrive in completion order, but the
	// caller picks the first two PASSING candidates for the full-speed
	// probe. Restoring the scored order here keeps the best candidates
	// under test instead of whichever two happened to finish first.
	passedFlags := make([]bool, len(pool))
	for range pool {
		out := <-outcomes
		if out.ok {
			passedFlags[out.index] = true
		}
	}
	passed := make([]vaneRaceCandidate, 0, len(pool))
	for index, candidate := range pool {
		if passedFlags[index] {
			passed = append(passed, candidate)
		}
	}
	return passed
}

func (a *Vane) settleRaceBudget(reserved, actual int64) {
	if actual < 0 {
		actual = 0
	}
	if actual > reserved {
		actual = reserved
	}
	a.racingRuntime.mu.Lock()
	if a.racingRuntime.budget.reserved >= reserved {
		a.racingRuntime.budget.reserved -= reserved
	} else {
		a.racingRuntime.budget.reserved = 0
	}
	a.racingRuntime.budget.used += actual
	a.racingRuntime.mu.Unlock()
}

func (a *Vane) pruneCapabilitiesLocked(now time.Time) {
	// CAPABILITY-FADE-WINDOW: records are kept for two TTLs so the pick
	// scorer can fade probe evidence gradually instead of dropping it at the
	// hard edge (2026-12-03 evening oscillation). Consumers that need "still
	// fresh" semantics check the TTL themselves — race candidate capping and
	// preflight unknown filtering do — so keeping fade-window records here
	// changes memory only, not freshness decisions.
	for key, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || now.Sub(record.observedAt) > 2*vaneRacingCapabilityTTL {
			delete(a.racingRuntime.capabilities, key)
		}
	}
	if len(a.racingRuntime.capabilities) <= vaneTargetStateLimit {
		return
	}
	type entry struct {
		key     vaneMemberLease
		time    time.Time
		keyText string
	}
	entries := make([]entry, 0, len(a.racingRuntime.capabilities))
	for key, value := range a.racingRuntime.capabilities {
		entries = append(entries, entry{key: key, time: value.observedAt, keyText: fmt.Sprint(key)})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].time.Equal(entries[j].time) {
			return entries[i].time.Before(entries[j].time)
		}
		return entries[i].keyText < entries[j].keyText
	})
	for i := 0; i < len(entries)-vaneTargetStateLimit; i++ {
		delete(a.racingRuntime.capabilities, entries[i].key)
	}
}

func (a *Vane) recordRaceQualified(request vaneRaceRequest, taskID uint64, member vaneMemberLease, bps float64, source string) {
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:      "race-candidate-qualified",
		reason:    source,
		handoffID: taskID,
		target:    request.target,
		bucket:    request.targetKey.targetScope,
		port:      request.port,
		from:      request.current.name,
		to:        member.name,
		bps:       bps,
	})
}

func (a *Vane) recordRaceNoWinner(request vaneRaceRequest, reason string, taskID uint64) {
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:      "race-no-winner",
		reason:    reason,
		handoffID: taskID,
		target:    request.target,
		bucket:    request.targetKey.targetScope,
		port:      request.port,
		from:      request.current.name,
		bps:       request.currentBPS,
	})
}

// recordRaceDiscardedStale marks a race whose result belonged to a superseded
// generation. It never suppresses future races: a stale outcome says nothing
// about the current candidates.
func (a *Vane) recordRaceDiscardedStale(request vaneRaceRequest, to string, taskID uint64) {
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:      "race-canceled",
		reason:    "stale-generation",
		handoffID: taskID,
		target:    request.target,
		bucket:    request.targetKey.targetScope,
		port:      request.port,
		from:      request.current.name,
		to:        to,
	})
}

// vaneProbeBoundDuration floors a body-read window before it is turned into a
// throughput lower bound. See vaneRacingProbeMinDuration for why the floor
// exists and why it errs low.
func vaneProbeBoundDuration(duration time.Duration) time.Duration {
	if duration < vaneRacingProbeMinDuration {
		return vaneRacingProbeMinDuration
	}
	return duration
}

// vaneProbeSteadyRate turns a body read into a throughput lower bound measured
// over the post-warmup window. A probe that read its full byte limit (the
// normal 4 MiB case) always clears twice the warmup and is timed over the
// post-warmup window only, so slow start does not drag it down.
//
// A partial read that stopped short of twice the warmup — the 8s probe timeout
// fired, or the remaining budget left only a small byte limit — is
// deliberately timed over the whole read, slow start included, and therefore
// errs low, matching vaneProbeBoundDuration. The bytes left after the warmup
// on such a read are only one or two RTTs of burst; timing them alone would
// overstate the rate, and an overstated rate moves traffic onto a node that
// cannot sustain it, which is worse than understating a node's rate.
func vaneProbeSteadyRate(total, warmupTotal int64, elapsed, warmupElapsed time.Duration) (float64, time.Duration) {
	window := elapsed - warmupElapsed
	if warmupTotal <= 0 || total < 2*warmupTotal || window < vaneRacingProbeMinDuration {
		duration := vaneProbeBoundDuration(elapsed)
		return 8 * float64(total) / duration.Seconds(), duration
	}
	duration := vaneProbeBoundDuration(window)
	return 8 * float64(total-warmupTotal) / duration.Seconds(), duration
}

// preflightVaneCandidate does the cheap half of a probe: dial, TLS handshake,
// then one bounded Range request. A dead node, a slow handshake, or a node
// whose download path returns no bytes is rejected here for a few hundred KB,
// instead of paying the full probe byte cap to learn the same thing.
func preflightVaneCandidate(ctx context.Context, proxy C.Proxy, endpoint *url.URL) vanePreflightResult {
	return preflightVaneCandidateWithTLSConfig(ctx, proxy, endpoint, nil)
}

// preflightVaneCandidateWithTLSConfig lets tests pin the TLS trust pool;
// production callers pass nil for the default config.
func preflightVaneCandidateWithTLSConfig(ctx context.Context, proxy C.Proxy, endpoint *url.URL, tlsConfig *tls.Config) vanePreflightResult {
	if proxy == nil || endpoint == nil || endpoint.Scheme != "https" {
		return vanePreflightResult{reason: "invalid-request"}
	}
	port := uint16(443)
	if rawPort := endpoint.Port(); rawPort != "" {
		parsed, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || parsed == 0 {
			return vanePreflightResult{reason: "invalid-port"}
		}
		port = uint16(parsed)
	}
	metadata := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if err := metadata.SetRemoteAddress(net.JoinHostPort(endpoint.Hostname(), strconv.Itoa(int(port)))); err != nil {
		return vanePreflightResult{reason: "invalid-address"}
	}
	// PREFLIGHT-DIAL-BUDGET: the dial gets its own share of the budget. A
	// probe that has to dial, complete a TLS handshake and then transfer a
	// window on a 500ms-RTT line cannot do it in one flat timeout.
	dialBudget := vaneRacingPreflightTimeout
	dialCtx, cancelDial := context.WithTimeout(ctx, dialBudget)
	defer cancelDial()
	conn, err := proxy.DialContext(dialCtx, metadata)
	if err != nil {
		return vanePreflightResult{reason: "dial-error"}
	}
	if conn == nil {
		return vanePreflightResult{reason: "nil-connection"}
	}
	defer conn.Close()
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName: endpoint.Hostname(),
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
	}
	// PREFLIGHT-HANDSHAKE-BUDGET: the handshake is measured separately from
	// the transfer, and each gets its own deadline. A single flat timeout
	// across dial + handshake + transfer killed every high-RTT node: a
	// 500ms-RTT line needs ~1s just for the handshake, and a 512KB window
	// over a slow start needs seconds more.
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, vaneRacingPreflightTimeout)
	defer cancelHandshake()
	_ = conn.SetDeadline(time.Now().Add(vaneRacingPreflightTimeout))
	tlsConn := tls.Client(conn, tlsConfig)
	handshakeStarted := time.Now()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		return vanePreflightResult{reason: "tls-error"}
	}
	handshakeElapsed := time.Since(handshakeStarted)
	// The transfer deadline scales with the measured handshake: a slow
	// handshake is a long RTT, and a long RTT needs a bigger window before
	// the transfer rate becomes meaningful.
	transferBudget := vaneRacingPreflightTimeout
	if scaled := handshakeElapsed * vaneRacingPreflightTransferRTTFactor; scaled > transferBudget {
		transferBudget = scaled
	}
	_ = conn.SetDeadline(time.Now().Add(transferBudget))
	probeCtx, cancel := context.WithTimeout(ctx, transferBudget)
	defer cancel()
	if negotiated := tlsConn.ConnectionState().NegotiatedProtocol; negotiated != "" && negotiated != "http/1.1" {
		return vanePreflightResult{reason: "alpn-mismatch"}
	}
	rangeBytes := vanePreflightRangeFor(endpoint)
	read, elapsed, rangeErr := vanePreflightFetchRange(probeCtx, tlsConn, endpoint, rangeBytes)
	if rangeErr != nil {
		return vanePreflightResult{reason: rangeErr.reason, bytes: read}
	}
	if read <= 0 {
		return vanePreflightResult{reason: "empty-body"}
	}
	minBPS := vaneRacingPreflightMinBPS
	if handshakeElapsed >= vaneRacingPreflightSlowHandshake {
		// A slow handshake means a long RTT: slow start needs a bigger
		// window than a fast link gets, so judge the start rate leniently.
		minBPS = vaneRacingPreflightMinBPS / 2
	}
	if rangeBytes < vaneRacingPreflightMinRateBytes {
		// SMALL-RANGE: too few bytes to measure a rate from — the transfer
		// time is dominated by the round trip, so the computed bps would be
		// an artefact of the window size rather than the line's speed. Judge
		// reachability only.
		return vanePreflightResult{ok: true, reason: "range", bytes: read}
	}
	bps := 8 * float64(read) / vaneProbeBoundDuration(elapsed).Seconds()
	if bps < minBPS {
		return vanePreflightResult{reason: "slow-start", bytes: read}
	}
	return vanePreflightResult{ok: true, reason: "range", bytes: read}
}

// vanePreflightRangeError carries the reason a range request failed.
type vanePreflightRangeError struct {
	reason string
}

func (e *vanePreflightRangeError) Error() string { return e.reason }

// vanePreflightFetchRange performs the Range request and reads the body. A
// 416 (Range Not Satisfiable) means the endpoint is smaller than the window
// we asked for — that is a property of the ENDPOINT, not of the node's
// speed, so it is retried once with a smaller window instead of failing the
// candidate.
func vanePreflightFetchRange(ctx context.Context, tlsConn net.Conn, endpoint *url.URL, rangeBytes int64) (int64, time.Duration, *vanePreflightRangeError) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return 0, 0, &vanePreflightRangeError{reason: "request-error"}
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=0-%d", rangeBytes-1))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "mihomo-vane-racing/1")
	request.Close = true
	started := time.Now()
	if err := request.Write(tlsConn); err != nil {
		return 0, 0, &vanePreflightRangeError{reason: "write-error"}
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), request)
	if err != nil {
		return 0, 0, &vanePreflightRangeError{reason: "response-error"}
	}
	if response.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		// 416: the endpoint is smaller than the window we asked for. Retry
		// once with a much smaller window instead of failing the candidate.
		_ = response.Body.Close()
		smaller := rangeBytes / 4
		if smaller < vaneRacingPreflightMinRangeBytes {
			smaller = vaneRacingPreflightMinRangeBytes
		}
		retry, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return 0, 0, &vanePreflightRangeError{reason: "request-error"}
		}
		retry.Header.Set("Range", fmt.Sprintf("bytes=0-%d", smaller-1))
		retry.Header.Set("Accept-Encoding", "identity")
		retry.Header.Set("User-Agent", "mihomo-vane-racing/1")
		retry.Close = true
		if err := retry.Write(tlsConn); err != nil {
			return 0, 0, &vanePreflightRangeError{reason: "write-error"}
		}
		retryResponse, err := http.ReadResponse(bufio.NewReader(tlsConn), retry)
		if err != nil {
			return 0, 0, &vanePreflightRangeError{reason: "response-error"}
		}
		if retryResponse.StatusCode < 200 || retryResponse.StatusCode >= 300 {
			_ = retryResponse.Body.Close()
			return 0, 0, &vanePreflightRangeError{reason: "non-2xx"}
		}
		defer retryResponse.Body.Close()
		read, _ := io.CopyN(io.Discard, retryResponse.Body, smaller)
		return read, time.Since(started), nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_ = response.Body.Close()
		return 0, 0, &vanePreflightRangeError{reason: "non-2xx"}
	}
	defer response.Body.Close()
	read, _ := io.CopyN(io.Discard, response.Body, rangeBytes)
	return read, time.Since(started), nil
}

// vanePreflightRangeFor clamps the preflight Range to what the endpoint
// advertises, so a racing-url smaller than the preflight window cannot make
// every preflight fail with an empty body.
func vanePreflightRangeFor(endpoint *url.URL) int64 {
	limit := vaneRacingPreflightRangeBytes
	if raw := endpoint.Query().Get("bytes"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 && parsed < limit {
			limit = parsed
		}
	}
	return limit
}

func probeVaneCapability(ctx context.Context, proxy C.Proxy, endpoint *url.URL, byteLimit int64) vaneProbeResult {
	return probeVaneCapabilityWithTLSConfig(ctx, proxy, endpoint, byteLimit, nil)
}

// vaneRaceLeaseID renders the log-friendly lease ID of a race-sourced handoff
// so one string identifies the race behind a committed lease.
func vaneRaceLeaseID(generation, taskID uint64) string {
	if taskID == 0 {
		return ""
	}
	return fmt.Sprintf("vane-race-%d-%d", generation, taskID)
}

func probeVaneCapabilityWithTLSConfig(ctx context.Context, proxy C.Proxy, endpoint *url.URL, byteLimit int64, tlsConfig *tls.Config) vaneProbeResult {
	if proxy == nil || endpoint == nil || endpoint.Scheme != "https" || byteLimit <= 0 {
		return vaneProbeResult{reason: "invalid-request"}
	}
	probeCtx, cancel := context.WithTimeout(ctx, vaneRacingProbeTimeout)
	defer cancel()
	port := uint16(443)
	if rawPort := endpoint.Port(); rawPort != "" {
		parsed, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || parsed == 0 {
			return vaneProbeResult{reason: "invalid-port"}
		}
		port = uint16(parsed)
	}
	metadata := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if err := metadata.SetRemoteAddress(net.JoinHostPort(endpoint.Hostname(), strconv.Itoa(int(port)))); err != nil {
		return vaneProbeResult{reason: "invalid-address"}
	}
	conn, err := proxy.DialContext(probeCtx, metadata)
	if err != nil {
		if errors.Is(probeCtx.Err(), context.Canceled) {
			return vaneProbeResult{reason: "canceled"}
		}
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return vaneProbeResult{reason: "dial-timeout"}
		}
		return vaneProbeResult{reason: "dial-error"}
	}
	if conn == nil {
		return vaneProbeResult{reason: "nil-connection"}
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(vaneRacingProbeTimeout))
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	tlsConfig.ServerName = endpoint.Hostname()
	tlsConfig.MinVersion = tls.VersionTLS12
	tlsConfig.NextProtos = []string{"http/1.1"}
	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		if errors.Is(probeCtx.Err(), context.Canceled) {
			return vaneProbeResult{reason: "canceled"}
		}
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return vaneProbeResult{reason: "tls-timeout"}
		}
		return vaneProbeResult{reason: "tls-error"}
	}
	if negotiated := tlsConn.ConnectionState().NegotiatedProtocol; negotiated != "" && negotiated != "http/1.1" {
		return vaneProbeResult{reason: "alpn-mismatch"}
	}
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return vaneProbeResult{reason: "request-error"}
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "mihomo-vane-racing/1")
	request.Close = true
	if err := request.Write(tlsConn); err != nil {
		if errors.Is(probeCtx.Err(), context.Canceled) {
			return vaneProbeResult{reason: "canceled"}
		}
		return vaneProbeResult{reason: "write-error"}
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), request)
	if err != nil {
		if errors.Is(probeCtx.Err(), context.Canceled) {
			return vaneProbeResult{reason: "canceled"}
		}
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return vaneProbeResult{reason: "header-timeout"}
		}
		return vaneProbeResult{reason: "response-error"}
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return vaneProbeResult{reason: "redirect-disallowed"}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return vaneProbeResult{reason: "non-2xx"}
	}
	started := time.Now()
	buffer := make([]byte, 32*1024)
	var total int64
	var warmupAt time.Time
	var warmupTotal int64
	for total < byteLimit {
		if time.Since(started) >= vaneRacingProbeDuration {
			if total == 0 {
				return vaneProbeResult{reason: "zero-bytes", duration: time.Since(started)}
			}
			warmupElapsed := time.Duration(0)
			if warmupTotal > 0 {
				warmupElapsed = warmupAt.Sub(started)
			}
			rate, duration := vaneProbeSteadyRate(total, warmupTotal, time.Since(started), warmupElapsed)
			return vaneProbeResult{
				valid: true, reason: "time-hit", bytes: total, duration: duration,
				lowerBoundBPS: rate,
			}
		}
		want := int64(len(buffer))
		if remaining := byteLimit - total; remaining < want {
			want = remaining
		}
		n, readErr := response.Body.Read(buffer[:want])
		if n > 0 {
			total += int64(n)
			if warmupTotal == 0 && total >= vaneRacingProbeWarmup {
				warmupTotal, warmupAt = total, time.Now()
			}
		}
		if total >= byteLimit {
			rate, duration := vaneProbeSteadyRate(total, warmupTotal, time.Since(started), warmupAt.Sub(started))
			return vaneProbeResult{
				valid: true, reason: "cap-hit", bytes: total, duration: duration,
				lowerBoundBPS: rate, capHit: true,
			}
		}
		if readErr != nil {
			duration := time.Since(started)
			if total == 0 && errors.Is(readErr, io.EOF) {
				return vaneProbeResult{reason: "zero-bytes", duration: duration}
			}
			if errors.Is(probeCtx.Err(), context.Canceled) {
				return vaneProbeResult{reason: "canceled", bytes: total, duration: duration}
			}
			// A timeout from either budget counts: the context deadline and the
			// connection deadline are set milliseconds apart, so Read often
			// returns an i/o timeout before probeCtx.Err() flips. Classifying
			// on the context alone made this depend on which timer won.
			var netErr net.Error
			if errors.Is(probeCtx.Err(), context.DeadlineExceeded) || (errors.As(readErr, &netErr) && netErr.Timeout()) {
				// A deadline that fires after bytes arrived already measured what
				// the node delivered: those bytes are a proven lower bound, using
				// the same formula as a cap-hit. Zero bytes stays invalid because
				// nothing was measured. The duration guard matters here: when the
				// header consumed most of the budget the read loop can end almost
				// immediately, and a tiny duration would inflate the bound.
				if total > 0 {
					rate, bound := vaneProbeSteadyRate(total, warmupTotal, duration, warmupAt.Sub(started))
					return vaneProbeResult{
						valid: true, reason: "read-timeout", bytes: total, duration: bound,
						lowerBoundBPS: rate,
					}
				}
				return vaneProbeResult{reason: "read-timeout", bytes: total, duration: duration}
			}
			if errors.Is(readErr, io.EOF) {
				return vaneProbeResult{reason: "early-eof", bytes: total, duration: duration}
			}
			return vaneProbeResult{reason: "read-error", bytes: total, duration: duration}
		}
		if n == 0 {
			return vaneProbeResult{reason: "zero-progress", bytes: total, duration: time.Since(started)}
		}
	}
	return vaneProbeResult{reason: "internal-error", bytes: total, duration: time.Since(started)}
}
