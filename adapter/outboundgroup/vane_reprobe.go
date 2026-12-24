package outboundgroup

import (
	"context"
	"math"
	"sort"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	// Background re-probe is deliberately slow and small: it best-effort
	// fills missing throughput evidence, it does not keep every node's
	// evidence fresh. The sub-quota funds roughly eight probes an hour,
	// which cannot hold more than a node or two inside the capability TTL,
	// so a refreshed record still fades and expires before its next turn;
	// that duty cycle is accepted, not a freshness promise. The first batch
	// waits five minutes after group construction so startup and reload
	// bursts settle before any probe budget is spent; after that the
	// watchdog tick offers one batch every interval. A batch probes at most
	// four nodes, two at a time.
	vaneReprobeInitialDelay  = 5 * time.Minute
	vaneReprobeInterval      = 15 * time.Minute
	vaneReprobeBatchSize     = 4
	vaneReprobeMaxConcurrent = 2
	// A funded attempt cools that node down for half an hour whether it
	// succeeds or fails. The cooldown is rotation and budget pacing, not
	// freshness: batches offer up to sixteen attempts an hour against
	// roughly eight funded, so a shorter cooldown would let the head of
	// the pool re-burn the slice and starve the tail.
	vaneReprobeAttemptCooldown = 30 * time.Minute
	// Capability evidence older than the race-admission TTL is stale for
	// re-probe purposes: race admission already ignores it and pick only
	// fades it, so refreshing it buys real evidence. Anchored to the TTL
	// constant so the two lines can never drift apart again.
	vaneReprobeStaleAfter      = vaneRacingCapabilityTTL
	vaneReprobeConfidenceBelow = 0.5
	// The re-probe slice is its own policy knob, independent of the
	// capacity check's divisor: both happen to be 4 today, but sizing
	// background sampling and sizing switch arbitration are separate
	// decisions and must be tunable separately.
	vaneReprobeBudgetDivisor    = int64(4)
	vaneReprobeAttemptRetention = 24 * time.Hour
	vaneReprobeCloseWait        = 2 * time.Second
	// vaneReprobeBatchTimeout bounds one whole batch. The batch otherwise only
	// stops on group Close, so a single probe that ignores its context would
	// leave reprobeRunning true forever and re-probe would never run again.
	// Every probe is itself bounded by vaneRacingProbeTimeout, so this is a
	// backstop that covers a stuck probe, not the normal path.
	vaneReprobeBatchTimeout = 3 * vaneRacingProbeTimeout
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
// there: this is measurement that records capability evidence and never
// initiates a switch itself, though the evidence it banks feeds pick's
// probeHint and the race capability fast path like any other probe record.
// The capacity check is live-only because it arbitrates a pending switch;
// re-probe arbitrates nothing.
func (a *Vane) maybeScheduleReprobe(now time.Time) bool {
	if a == nil || a.racing.probe == nil || a.racing.url == nil || a.racing.budgetBytesHour <= 0 {
		return false
	}
	a.racingRuntime.mu.Lock()
	// A due time more than one interval (plus the future-stamp tolerance,
	// so a small NTP step backward does not fire an extra batch) in the
	// future means the wall clock stepped backward after it was stamped;
	// treat rollback as due instead of stalling re-probe for the size of
	// the jump (same convention as the target-state prune gate).
	wait := a.racingRuntime.reprobeNextAt.Sub(now)
	if a.racingRuntime.closed || a.racingRuntime.reprobeRunning || (wait > 0 && wait <= vaneReprobeInterval+vaneFutureStampTolerance) {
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
	// Bound the whole batch. ctx is the group's racing context and only fires on
	// Close; without this a probe that ignores cancellation would keep the wait
	// loop - and therefore reprobeRunning - alive forever. batchCtx also fires
	// on ctx.Done, so a Close still stops the batch immediately.
	a.racingRuntime.mu.Lock()
	batchTimeout := a.racingRuntime.reprobeBatchTimeout
	a.racingRuntime.mu.Unlock()
	if batchTimeout <= 0 {
		batchTimeout = vaneReprobeBatchTimeout
	}
	batchCtx, batchCancel := context.WithTimeout(ctx, batchTimeout)
	defer batchCancel()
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
			ticket    vaneBudgetTicket
			attempt   uint64
		}
		var batch []funded
		denied := false
		for _, candidate := range candidates[start:end] {
			if batchCtx.Err() != nil {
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
			attempt, ok := a.markReprobeAttempt(candidate.member, a.clock.Now())
			if !ok {
				a.settleReprobeBudget(limits[0], 0)
				continue
			}
			batch = append(batch, funded{candidate: candidate, ticket: limits[0], attempt: attempt})
		}
		// ABANDON-ON-DEADLINE: a probe that ignores cancellation (stuck in
		// DialContext or a blocking Read) must not pin the batch — and through
		// it reprobeRunning — until it decides to return. The completion
		// channel is buffered per goroutine, so a late send after this function
		// has returned never blocks, and no extra waiter goroutine is needed.
		// The select below fires on the batch deadline (batchCtx's own timeout)
		// or group Close. Either way the marks this batch still owns are
		// cleared, and a duplicate attempt cannot start while the marks exist
		// (a closed group also rejects markReprobeAttempt); a probe that returns
		// later finds its token gone and drops its result instead of deleting a
		// newer batch's mark.
		probeDone := make(chan struct{}, len(batch))
		for _, item := range batch {
			go func(item funded) {
				defer func() { probeDone <- struct{}{} }()
				a.probeReprobeCandidate(batchCtx, generation, item.candidate, item.ticket, item.attempt)
			}(item)
		}
		for waiting := len(batch); waiting > 0; {
			select {
			case <-batchCtx.Done():
				// Release the whole batch's reservations: a probe that ignores
				// cancellation would otherwise pin them until it returns.
				tickets := make([]vaneBudgetTicket, 0, len(batch))
				for _, item := range batch {
					tickets = append(tickets, item.ticket)
				}
				a.abandonReservations(tickets)
				a.racingRuntime.mu.Lock()
				for _, item := range batch {
					// Only clear the mark this batch still owns: a probe that
					// already finished removed its own entry, and a newer
					// attempt (if any) must keep its token.
					if token, ok := a.racingRuntime.reprobeInFlight[item.candidate.member]; ok && token == item.attempt {
						delete(a.racingRuntime.reprobeInFlight, item.candidate.member)
					}
				}
				a.racingRuntime.mu.Unlock()
				return
			case <-probeDone:
				waiting--
			}
		}
		if denied || batchCtx.Err() != nil {
			return
		}
	}
}

// markReprobeAttempt reserves the member's in-flight slot and returns the
// attempt token that owns it. The token is the proof of ownership a probe must
// present when it finishes: a batch that timed out clears the mark, so a probe
// that ignored cancellation returns to find a missing or newer token and drops
// its result instead of deleting the next batch's mark or publishing stale
// capability evidence.
func (a *Vane) markReprobeAttempt(member vaneMemberLease, now time.Time) (uint64, bool) {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	if a.racingRuntime.closed {
		return 0, false
	}
	if _, ok := a.racingRuntime.reprobeInFlight[member]; ok {
		return 0, false
	}
	a.racingRuntime.reprobeAttemptSeq++
	token := a.racingRuntime.reprobeAttemptSeq
	a.racingRuntime.reprobeInFlight[member] = token
	a.racingRuntime.reprobeLastAttempt[member] = now
	return token, true
}

func (a *Vane) probeReprobeCandidate(ctx context.Context, generation uint64, candidate vaneReprobeCandidate, ticket vaneBudgetTicket, attempt uint64) {
	// No extra timeout wrapper: probeVaneCapability already bounds itself
	// with vaneRacingProbeTimeout, and ctx carries group Close.
	startedAt := a.clock.Now()
	result := a.racing.probe(ctx, candidate.proxy, a.racing.url, ticket.bytes)
	a.settleReprobeBudget(ticket, vaneProbeChargeBytes(ticket, result))

	a.racingRuntime.mu.Lock()
	token, stillOwned := a.racingRuntime.reprobeInFlight[candidate.member]
	a.racingRuntime.mu.Unlock()
	owned := stillOwned && token == attempt

	// Diagnostics count the settled (clamped) bytes, the same number the
	// budget ledger charges, for success, invalid and canceled alike; the
	// raw read count can exceed the reservation and would overstate spend.
	settledBytes := result.bytes
	if settledBytes < 0 {
		settledBytes = 0
	}
	if settledBytes > ticket.bytes {
		settledBytes = ticket.bytes
	}
	record := vaneDiagnosticRecord{
		reason:     result.reason,
		to:         candidate.member.name,
		bps:        result.lowerBoundBPS,
		totalBytes: settledBytes,
		age:        result.duration,
	}
	valid := result.valid && result.lowerBoundBPS > 0 && !math.IsNaN(result.lowerBoundBPS) && !math.IsInf(result.lowerBoundBPS, 0)
	if !owned {
		// A timed-out batch abandoned this attempt (and its reservation): the
		// mark is gone or now belongs to a newer batch. Drop the result - never
		// touch the newer in-flight mark and never overwrite capability
		// evidence with an old measurement.
		record.kind = "reprobe-probe-canceled"
		if result.reason == "canceled" || ctx.Err() != nil {
			record.reason = "canceled"
		} else {
			record.reason = "superseded"
		}
		a.diagnostics.record(record)
		return
	}
	// Validation (a.mu + learning.mu) and the write (racingRuntime.mu) are
	// deliberately two critical sections: the lock contract forbids taking
	// racingRuntime.mu while holding a.mu (see snapshotFreshCapabilities).
	// The seam is harmless — if a reload
	// supersedes this group between the two, the record lands in this
	// group's own capability table, which the successor group never reads;
	// the closed recheck under racingRuntime.mu covers Close exactly.
	if valid && a.validateReprobeCandidate(generation, candidate.member) {
		now := a.clock.Now()
		recorded := false
		closed := false
		a.racingRuntime.mu.Lock()
		// Re-check ownership under the same lock as the write: a batch timeout
		// could have fired while validation ran (a.mu cannot nest inside
		// racingRuntime.mu), in which case this result is already stale.
		if token, ok := a.racingRuntime.reprobeInFlight[candidate.member]; ok && token == attempt {
			delete(a.racingRuntime.reprobeInFlight, candidate.member)
			closed = a.racingRuntime.closed
			if !closed {
				// The capability record is the existing probe-evidence archive:
				// pick folds it in as probeHint and race admission reads it.
				// Deliberately not observeThroughput: a controlled probe is not
				// passive traffic, and writing both would double-count one
				// measurement into the learned estimate and the 7-day peak.
				// Newer-measurement guard (#270 item 23): a race
				// probe that landed during this re-probe is fresher
				// evidence; this older window must not overwrite it.
				recorded = a.recordCapabilityLocked(candidate.member, vaneCapabilityRecord{
					lowerBoundBPS: result.lowerBoundBPS,
					bytes:         result.bytes,
					capHit:        result.capHit,
					observedAt:    now,
				}, startedAt)
			}
		}
		a.racingRuntime.mu.Unlock()
		if recorded {
			record.kind = "reprobe-probe-success"
			a.diagnostics.record(record)
			return
		}
		record.kind = "reprobe-probe-canceled"
		if closed {
			record.reason = "group-closed"
		} else {
			record.reason = "superseded"
		}
		a.diagnostics.record(record)
		return
	}
	// Valid but superseded generation, or an invalid/canceled probe: release
	// the mark only if it is still ours (a timed-out batch already cleared it).
	a.racingRuntime.mu.Lock()
	if token, ok := a.racingRuntime.reprobeInFlight[candidate.member]; ok && token == attempt {
		delete(a.racingRuntime.reprobeInFlight, candidate.member)
	}
	a.racingRuntime.mu.Unlock()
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
		// Stamps slightly in the future are fresh evidence / a just-funded
		// attempt (clock skew within tolerance); stamps far in the future
		// mean the wall clock stepped backward, and rollback counts as due
		// rather than stalling the node for the size of the jump.
		if attemptedAt := lastAttempt[key]; !attemptedAt.IsZero() {
			if d := now.Sub(attemptedAt); d > -vaneFutureStampTolerance && d < vaneReprobeAttemptCooldown {
				continue
			}
		}
		if capAt := capabilityAt[key]; !capAt.IsZero() {
			if d := now.Sub(capAt); d > -vaneFutureStampTolerance && d < vaneReprobeStaleAfter {
				continue
			}
		}
		state := a.vaneNodeStateLocked(proxy.Name(), identity, now, false)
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
