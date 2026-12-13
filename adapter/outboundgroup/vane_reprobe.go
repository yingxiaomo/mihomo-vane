package outboundgroup

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	// Background re-probe is deliberately slow and small: it fills missing
	// throughput evidence, it does not chase every capability-cache expiry.
	// The first batch waits five minutes after group construction so startup
	// and reload bursts settle before any probe budget is spent; after that
	// the watchdog
	// tick offers one batch every interval. A batch probes at most four
	// nodes, two at a time, and a funded attempt cools that node down for
	// half an hour whether it succeeds or fails.
	vaneReprobeInitialDelay     = 5 * time.Minute
	vaneReprobeInterval         = 15 * time.Minute
	vaneReprobeBatchSize        = 4
	vaneReprobeMaxConcurrent    = 2
	vaneReprobeAttemptCooldown  = 30 * time.Minute
	vaneReprobeStaleAfter       = 30 * time.Minute
	vaneReprobeConfidenceBelow  = 0.5
	vaneReprobeBudgetDivisor    = int64(4)
	vaneReprobeAttemptRetention = 24 * time.Hour
	vaneReprobeCloseWait        = 2 * time.Second
)

type vaneReprobeCandidate struct {
	proxy        C.Proxy
	member       vaneMemberLease
	missing      bool
	confidence   float64
	lastAttempt  time.Time
	capabilityAt time.Time
}

// maybeScheduleReprobe starts one background batch when due. It is called
// from the existing watchdog tick, so the scheduler inherits that goroutine's
// lifecycle: no flow ever tracked means no watchdog and no re-probe, and
// Close cancels the racing context the batch runs on. Observe mode
// (vane:false) still re-probes, exactly as reconnect race probes still run
// there: this is measurement that only records capability evidence, never a
// switch decision. The capacity check is live-only because it arbitrates a
// pending switch; re-probe arbitrates nothing.
func (a *Vane) maybeScheduleReprobe(now time.Time) bool {
	if a == nil || a.racing.probe == nil || a.racing.url == nil || a.racing.budgetBytesHour <= 0 {
		return false
	}
	a.racingRuntime.mu.Lock()
	if a.racingRuntime.closed || a.racingRuntime.reprobeRunning || now.Before(a.racingRuntime.reprobeNextAt) {
		a.racingRuntime.mu.Unlock()
		return false
	}
	a.pruneReprobeAttemptsLocked(now)
	a.racingRuntime.reprobeNextAt = now.Add(vaneReprobeInterval)
	a.racingRuntime.reprobeRunning = true
	done := make(chan struct{})
	a.racingRuntime.reprobeDone = done
	ctx := a.racingRuntime.ctx
	a.racingRuntime.mu.Unlock()
	go a.runReprobeBatch(ctx, done)
	return true
}

func (a *Vane) pruneReprobeAttemptsLocked(now time.Time) {
	for member, attemptedAt := range a.racingRuntime.reprobeLastAttempt {
		if !attemptedAt.After(now) && now.Sub(attemptedAt) >= vaneReprobeAttemptRetention {
			delete(a.racingRuntime.reprobeLastAttempt, member)
		}
	}
	if len(a.racingRuntime.reprobeLastAttempt) <= vaneTargetStateLimit {
		return
	}
	type entry struct {
		member vaneMemberLease
		at     time.Time
	}
	entries := make([]entry, 0, len(a.racingRuntime.reprobeLastAttempt))
	for member, at := range a.racingRuntime.reprobeLastAttempt {
		entries = append(entries, entry{member: member, at: at})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].at.Equal(entries[j].at) {
			return entries[i].at.Before(entries[j].at)
		}
		return entries[i].member.name < entries[j].member.name
	})
	for i := 0; i < len(entries)-vaneTargetStateLimit; i++ {
		delete(a.racingRuntime.reprobeLastAttempt, entries[i].member)
	}
}

// waitReprobeQuiet waits bounded time for an in-flight batch to exit after
// Close cancels the racing context, mirroring waitWatchdogQuiet.
func (a *Vane) waitReprobeQuiet(timeout time.Duration) {
	a.racingRuntime.mu.Lock()
	done := a.racingRuntime.reprobeDone
	a.racingRuntime.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (a *Vane) runReprobeBatch(ctx context.Context, done chan struct{}) {
	defer func() {
		a.racingRuntime.mu.Lock()
		a.racingRuntime.reprobeRunning = false
		a.racingRuntime.mu.Unlock()
		close(done)
	}()
	candidates, generation := a.snapshotReprobeCandidates(a.clock.Now())
	if len(candidates) == 0 {
		return
	}
	// Reuse the capacity check's 2MiB probe window: enough to prove a fast
	// node's lower bound or measure a slow one, at a quarter of a full race
	// probe's byte cap. The endpoint clamp still applies.
	per := vaneVerifyProbeBytes
	if limit := vaneProbeLimitFor(a.racing.url); limit < per {
		per = limit
	}
	if per <= 0 {
		return
	}
	budgetDeniedRecorded := false
	for start := 0; start < len(candidates); start += vaneReprobeMaxConcurrent {
		end := start + vaneReprobeMaxConcurrent
		if end > len(candidates) {
			end = len(candidates)
		}
		type funded struct {
			candidate vaneReprobeCandidate
			limit     int64
		}
		var batch []funded
		denied := false
		for _, candidate := range candidates[start:end] {
			if ctx.Err() != nil {
				break
			}
			limits := a.reserveReprobeBudgetBytes(1, per, a.clock.Now())
			if len(limits) == 0 {
				// Auxiliary work yields: stop the batch instead of trying
				// later candidates against the same exhausted slice. The
				// unfunded candidate keeps its old attempt stamp, so it
				// stays at the front of the rotation next interval.
				if !budgetDeniedRecorded {
					budgetDeniedRecorded = true
					a.diagnostics.record(vaneDiagnosticRecord{kind: "reprobe-budget-denied", reason: "budget-denied", to: candidate.member.name})
				}
				denied = true
				break
			}
			if !a.markReprobeAttempt(candidate.member, a.clock.Now()) {
				a.settleReprobeBudget(limits[0], 0)
				continue
			}
			batch = append(batch, funded{candidate: candidate, limit: limits[0]})
		}
		var wg sync.WaitGroup
		for _, item := range batch {
			wg.Add(1)
			go func(item funded) {
				defer wg.Done()
				a.probeReprobeCandidate(ctx, generation, item.candidate, item.limit)
			}(item)
		}
		wg.Wait()
		if denied || ctx.Err() != nil {
			return
		}
	}
}

func (a *Vane) markReprobeAttempt(member vaneMemberLease, now time.Time) bool {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	if a.racingRuntime.closed {
		return false
	}
	if _, ok := a.racingRuntime.reprobeInFlight[member]; ok {
		return false
	}
	a.racingRuntime.reprobeInFlight[member] = struct{}{}
	a.racingRuntime.reprobeLastAttempt[member] = now
	return true
}

func (a *Vane) probeReprobeCandidate(ctx context.Context, generation uint64, candidate vaneReprobeCandidate, limit int64) {
	probeCtx, cancel := context.WithTimeout(ctx, vaneRacingProbeTimeout)
	result := a.racing.probe(probeCtx, candidate.proxy, a.racing.url, limit)
	cancel()
	a.settleReprobeBudget(limit, result.bytes)

	a.racingRuntime.mu.Lock()
	delete(a.racingRuntime.reprobeInFlight, candidate.member)
	a.racingRuntime.mu.Unlock()

	record := vaneDiagnosticRecord{
		reason:     result.reason,
		to:         candidate.member.name,
		bps:        result.lowerBoundBPS,
		totalBytes: result.bytes,
		age:        result.duration,
	}
	valid := result.valid && result.lowerBoundBPS > 0 && !math.IsNaN(result.lowerBoundBPS) && !math.IsInf(result.lowerBoundBPS, 0)
	if valid && a.validateReprobeCandidate(generation, candidate.member) {
		now := a.clock.Now()
		recorded := false
		a.racingRuntime.mu.Lock()
		if !a.racingRuntime.closed {
			// The capability record is the existing probe-evidence archive:
			// pick folds it in as probeHint and race admission reads it.
			// Deliberately not observeThroughput: a controlled probe is not
			// passive traffic, and writing both would double-count one
			// measurement into the learned estimate and the 7-day peak.
			a.racingRuntime.capabilities[candidate.member] = vaneCapabilityRecord{
				lowerBoundBPS: result.lowerBoundBPS,
				bytes:         result.bytes,
				capHit:        result.capHit,
				observedAt:    now,
			}
			a.pruneCapabilitiesLocked(now)
			recorded = true
		}
		a.racingRuntime.mu.Unlock()
		if recorded {
			record.kind = "reprobe-probe-success"
			a.diagnostics.record(record)
			return
		}
		record.kind = "reprobe-probe-canceled"
		record.reason = "group-closed"
		a.diagnostics.record(record)
		return
	}
	if valid {
		record.kind = "reprobe-probe-canceled"
		record.reason = "stale-generation"
	} else if result.reason == "canceled" || ctx.Err() != nil {
		record.kind = "reprobe-probe-canceled"
		if record.reason == "" {
			record.reason = "canceled"
		}
	} else {
		record.kind = "reprobe-probe-invalid"
	}
	a.diagnostics.record(record)
}

func (a *Vane) validateReprobeCandidate(generation uint64, member vaneMemberLease) bool {
	a.mu.Lock()
	a.learning.mu.Lock()
	defer a.learning.mu.Unlock()
	defer a.mu.Unlock()
	return a.sharedStateWritableLocked() &&
		generation == a.learningGeneration && generation == a.learning.generation &&
		a.memberLeaseCurrentLocked(member)
}

// snapshotReprobeCandidates picks the nodes whose throughput evidence is
// missing or weak and whose last probe evidence is stale. Exploration is a
// different channel: it spends real user traffic on low-coverage nodes at
// pick time. Re-probe spends budgeted probe bytes in the background and
// touches neither exploration slots nor lastExplored stamps; a node
// exploration just measured has fresh throughput confidence and drops out of
// this pool on its own.
func (a *Vane) snapshotReprobeCandidates(now time.Time) ([]vaneReprobeCandidate, uint64) {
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

	// Copy probe-side state before a.mu: racingRuntime.mu must never nest
	// inside it (same lock contract as snapshotFreshCapabilities).
	type nameIdentity struct{ name, identity string }
	capabilityAt := make(map[nameIdentity]time.Time)
	lastAttempt := make(map[nameIdentity]time.Time)
	inFlight := make(map[nameIdentity]bool)
	a.racingRuntime.mu.Lock()
	if a.racingRuntime.closed {
		a.racingRuntime.mu.Unlock()
		return nil, 0
	}
	for member, record := range a.racingRuntime.capabilities {
		key := nameIdentity{member.name, member.identity}
		if record.observedAt.After(capabilityAt[key]) {
			capabilityAt[key] = record.observedAt
		}
	}
	for member, attemptedAt := range a.racingRuntime.reprobeLastAttempt {
		key := nameIdentity{member.name, member.identity}
		if attemptedAt.After(lastAttempt[key]) {
			lastAttempt[key] = attemptedAt
		}
	}
	for member := range a.racingRuntime.reprobeInFlight {
		inFlight[nameIdentity{member.name, member.identity}] = true
	}
	a.racingRuntime.mu.Unlock()

	a.mu.Lock()
	a.learning.mu.Lock()
	if !a.sharedStateWritableLocked() {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return nil, 0
	}
	generation := a.learningGeneration
	candidates := make([]vaneReprobeCandidate, 0, len(healthy))
	seen := make(map[nameIdentity]bool, len(healthy))
	for _, item := range healthy {
		proxy := item.proxy
		identity := vaneProxyPersistentIdentity(proxy)
		key := nameIdentity{proxy.Name(), identity}
		// A node with no successful health check and no evidence is not known
		// to be reachable; probing it spends budget without buying the
		// missing-fast-node information this channel exists for (same guard
		// as the race pool).
		if identity == "" || !item.alive || item.delay == 0 || seen[key] || inFlight[key] {
			continue
		}
		seen[key] = true
		if attemptedAt := lastAttempt[key]; attemptedAt.After(now) || (!attemptedAt.IsZero() && now.Sub(attemptedAt) < vaneReprobeAttemptCooldown) {
			continue
		}
		if capAt := capabilityAt[key]; capAt.After(now) || (!capAt.IsZero() && now.Sub(capAt) < vaneReprobeStaleAfter) {
			continue
		}
		state := a.nodes[proxy.Name()]
		if state != nil && state.identity != identity {
			state = nil
		}
		if state == nil {
			state = a.learning.nodes[vaneLearningNodeKey(proxy.Name(), identity)]
			if state != nil && (state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) || now.Sub(state.lastObservedAt) >= a.stateTTL) {
				state = nil
			}
		}
		snapshot := vaneMetricsSnapshot{}
		if state != nil {
			if state.cooldown.After(now) {
				continue
			}
			snapshot = state.snapshot(vaneTransportTCP, now)
		}
		if vaneLatencyHardCapped(snapshot) {
			continue
		}
		confidence := vaneEstimateConfidence(snapshot.throughput)
		if snapshot.throughput.valid && confidence >= vaneReprobeConfidenceBelow {
			continue
		}
		member := vaneMemberLease{name: proxy.Name(), identity: identity}
		if live := a.nodes[proxy.Name()]; live != nil && live.identity == identity {
			member.epoch = live.epoch
		}
		candidates = append(candidates, vaneReprobeCandidate{
			proxy:        proxy,
			member:       member,
			missing:      !snapshot.throughput.valid,
			confidence:   confidence,
			lastAttempt:  lastAttempt[key],
			capabilityAt: capabilityAt[key],
		})
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()

	// Missing evidence first, then weakest confidence, then the longest
	// unattempted: with the attempt cooldown this rotates through a large
	// pool instead of re-probing the same head of the list every interval.
	sort.Slice(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if left.missing != right.missing {
			return left.missing
		}
		if left.confidence != right.confidence {
			return left.confidence < right.confidence
		}
		if !left.lastAttempt.Equal(right.lastAttempt) {
			return left.lastAttempt.Before(right.lastAttempt)
		}
		if !left.capabilityAt.Equal(right.capabilityAt) {
			return left.capabilityAt.Before(right.capabilityAt)
		}
		return left.member.name < right.member.name
	})
	if len(candidates) > vaneReprobeBatchSize {
		candidates = candidates[:vaneReprobeBatchSize]
	}
	return candidates, generation
}
