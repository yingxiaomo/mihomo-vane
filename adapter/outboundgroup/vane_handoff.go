package outboundgroup

import "time"

const vaneHandoffMaxClaims = 3

// Tokens are immutable handles; only the group owns their outcome.
type vanePendingHandoff struct {
	token     *vaneHandoffToken
	expiresAt time.Time
	claims    int
	claimed   bool
	// weak marks a commit that rested the old node only briefly (IDLE-SOCKET):
	// the full switch-away rest and one switch debt are still owed unless a
	// confirming claim upgrades it. weakCharged records that a claim already
	// charged the full rest, so a later termination never owes it twice.
	weak        bool
	weakCharged bool
}

// Caller holds a.mu. Reconnects never extend the commit's deadline.
func (a *Vane) registerHandoffLocked(token *vaneHandoffToken, expiresAt time.Time, weak bool) {
	if token == nil || token.targetKey.targetScope == "" {
		return
	}
	a.pruneHandoffsLocked(a.clock.Now())
	if a.pendingHandoffs == nil {
		a.pendingHandoffs = make(map[uint64]*vanePendingHandoff)
	}
	for _, pending := range a.pendingHandoffs {
		if pending.token == token {
			return
		}
		if pending.token.id == token.id || pending.token.targetKey == token.targetKey {
			a.discardHandoffLocked(pending.token, "superseded")
		}
	}
	if len(a.pendingHandoffs) >= vaneTargetStateLimit {
		var oldest *vanePendingHandoff
		for _, pending := range a.pendingHandoffs {
			if oldest == nil || pending.expiresAt.Before(oldest.expiresAt) ||
				(pending.expiresAt.Equal(oldest.expiresAt) && pending.token.id < oldest.token.id) {
				oldest = pending
			}
		}
		a.discardHandoffLocked(oldest.token, "state-limit")
	}
	a.pendingHandoffs[token.id] = &vanePendingHandoff{token: token, expiresAt: expiresAt, weak: weak}
	// 16: go through startWatchdog so watchdogDone is published even when
	// a handoff registration is what first starts the ticker.
	a.startWatchdog()
}

func (a *Vane) pendingHandoffLocked(token *vaneHandoffToken) *vanePendingHandoff {
	if token == nil {
		return nil
	}
	pending := a.pendingHandoffs[token.id]
	if pending == nil || pending.token != token {
		return nil
	}
	return pending
}

func (a *Vane) handoffOwnedLocked(token *vaneHandoffToken) bool {
	if !a.memberLeaseCurrentLocked(token.fromLease) || !a.memberLeaseCurrentLocked(token.toLease) {
		return false
	}
	if token.baseline {
		hint, ok := a.hints[vaneFlowKey{target: token.bucket, port: token.port}]
		return ok && hint.handoff == token && hint.candidate == token.toLease.name && hint.identity == token.toLease.identity
	}
	lease, ok := a.targetHandoffs[token.targetKey]
	return ok && lease.token == token && lease.from == token.fromLease && lease.to == token.toLease
}

// Both the target lease and baseline hint grant one measurement attempt.
func (a *Vane) claimHandoffLocked(token *vaneHandoffToken, now time.Time) bool {
	pending := a.pendingHandoffLocked(token)
	if pending == nil {
		return false
	}
	if !pending.expiresAt.After(now) {
		a.expireHandoffLocked(pending)
		return false
	}
	if !a.handoffOwnedLocked(token) {
		a.discardHandoffLocked(token, "stale-owner")
		return false
	}
	if pending.claimed || pending.claims >= vaneHandoffMaxClaims {
		return false
	}
	pending.claimed = true
	pending.claims++
	return true
}

func (a *Vane) claimedHandoffLocked(token *vaneHandoffToken, now time.Time) *vanePendingHandoff {
	pending := a.pendingHandoffLocked(token)
	if pending == nil {
		return nil
	}
	if !pending.expiresAt.After(now) {
		a.expireHandoffLocked(pending)
		return nil
	}
	if !a.handoffOwnedLocked(token) {
		a.discardHandoffLocked(token, "stale-owner")
		return nil
	}
	if !pending.claimed {
		return nil
	}
	return pending
}

// Leave two watchdog ticks before the fixed deadline for a late reconnect's
// single recovery attempt. The shortening exists only for a flow that has
// not yet delivered any real sample since the switch: an unmeasured
// landing must be judged before its token expires, or the recovery valve
// has nothing to act on. A measured flow already proved the landing, so its
// buffer-derived tolerance governs and the deadline must not cut it short —
// a well-buffered video flow going quiet after the switch is a paused
// player, not a stall, until its buffer runs out.
func (a *Vane) handoffSilenceThreshold(token *vaneHandoffToken, started time.Time, threshold time.Duration, measured bool) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if measured {
		return threshold
	}
	pending := a.pendingHandoffLocked(token)
	if pending == nil || !pending.claimed {
		return threshold
	}
	latest := pending.expiresAt.Sub(started) - 2*vaneWatchdogTick
	if latest < vaneWatchdogTick {
		latest = vaneWatchdogTick
	}
	if latest < threshold {
		return latest
	}
	return threshold
}

func (a *Vane) handoffPending(token *vaneHandoffToken) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.claimedHandoffLocked(token, a.clock.Now()) != nil
}

// Remove only selection state owned by the original token, never a value copy.
func (a *Vane) takePendingHandoffLocked(token *vaneHandoffToken) bool {
	pending := a.pendingHandoffLocked(token)
	if pending == nil {
		return false
	}
	// IDLE-SOCKET: a weak commit whose confirming claim never arrived still owes
	// the old node the full switch-away rest. Record it here under a.mu; the
	// cooldown write is deferred to applyWeakHandoffDebtsLocked because this
	// removal also runs from a.mu-only sweeps, while the shared node state it
	// would cool is fenced under a.learning.mu. A claimed weak handoff already
	// charged it (weakCharged), so it is never owed twice.
	if pending.weak && !pending.weakCharged {
		a.recordWeakHandoffDebtLocked(pending.token.fromLease.name, pending.token.fromLease.identity)
	}
	delete(a.pendingHandoffs, token.id)
	if lease, ok := a.targetHandoffs[token.targetKey]; ok && lease.token == token {
		delete(a.targetHandoffs, token.targetKey)
	}
	key := vaneFlowKey{target: token.bucket, port: token.port}
	if hint, ok := a.hints[key]; ok && hint.handoff == token {
		delete(a.hints, key)
	}
	return true
}

// vaneWeakHandoffDebtKey identifies the incarnation a weak-handoff debt is
// owed by. The debt used to be keyed by name alone, so a provider rebind
// between recording and materializing charged the full switch-away rest to
// the new endpoint that happened to reuse the name (#270 item 46).
type vaneWeakHandoffDebtKey struct {
	name     string
	identity string
}

// recordWeakHandoffDebtLocked notes that a weak commit's full switch-away rest
// is still owed by the (name, identity) incarnation. Caller holds a.mu.
// Batched per incarnation: apply charges one switch debt for it, never one
// per swept copy of the same incarnation.
func (a *Vane) recordWeakHandoffDebtLocked(name, identity string) {
	if name == "" {
		return
	}
	if a.weakHandoffDebts == nil {
		a.weakHandoffDebts = make(map[vaneWeakHandoffDebtKey]int)
	}
	a.weakHandoffDebts[vaneWeakHandoffDebtKey{name: name, identity: identity}]++
}

// applyWeakHandoffDebtsLocked materializes the deferred weak-handoff debts
// recorded above. Caller holds a.mu and a.learning.mu, so the shared node
// cooldown it writes is fenced exactly like every other cool path; a superseded
// or closed group therefore leaves the debt unmaterialized instead of steering
// its successor's pool.
func (a *Vane) applyWeakHandoffDebtsLocked() {
	if len(a.weakHandoffDebts) == 0 || !a.sharedStateWritableLocked() {
		return
	}
	now := a.clock.Now()
	for debt := range a.weakHandoffDebts {
		if debt.identity != "" {
			// REBIND (#270 item 46): the rest is owed by the incarnation the
			// weak commit left. If the name now belongs to a different
			// endpoint — per the refreshed identity table, or per the live
			// state row already rebound — cooling by name would bench the
			// new incarnation for the old one's debt. The old incarnation
			// is gone from the pool, so the debt is simply dropped. An
			// empty debt identity keeps the name-wide charge, matching the
			// group's identity-less convention.
			if current := a.nodeIdentities[debt.name]; current != "" && current != debt.identity {
				continue
			}
			if state := a.nodes[debt.name]; state != nil && state.identity != "" && state.identity != debt.identity {
				continue
			}
		}
		a.coolNodeLocked(debt.name, now.Add(vaneSwitchAwayCooldown), true)
	}
	a.weakHandoffDebts = nil
}

func (a *Vane) recordHandoffOutcome(token *vaneHandoffToken, kind, reason string) {
	a.diagnostics.record(vaneDiagnosticRecord{
		kind: kind, reason: reason, handoffID: token.id, leaseID: token.leaseID,
		target: token.target, bucket: token.bucket, port: token.port,
		from: token.from, to: token.to, previousBPS: token.previousBPS,
	})
}

func (a *Vane) discardHandoffLocked(token *vaneHandoffToken, reason string) bool {
	if !a.takePendingHandoffLocked(token) {
		return false
	}
	a.recordHandoffOutcome(token, "handoff-discarded", reason)
	return true
}

func (a *Vane) expireHandoffLocked(pending *vanePendingHandoff) {
	kind, reason := "handoff-expired", "unclaimed-timeout"
	if pending.claims > 0 {
		kind, reason = "handoff-insufficient", "settlement-timeout"
	}
	if a.takePendingHandoffLocked(pending.token) {
		a.recordHandoffOutcome(pending.token, kind, reason)
	}
}

func (a *Vane) pruneHandoffsLocked(now time.Time) {
	for _, pending := range a.pendingHandoffs {
		if !pending.expiresAt.After(now) {
			a.expireHandoffLocked(pending)
		} else if !a.handoffOwnedLocked(pending.token) {
			a.discardHandoffLocked(pending.token, "stale-owner")
		}
	}
}

func (a *Vane) expireHandoffs(now time.Time) {
	a.mu.Lock()
	// The watchdog sweep is the one periodic, both-lock owner of handoff expiry,
	// so it also materializes any deferred weak-handoff debt a.mu-only sweeps
	// could only record.
	a.learning.mu.Lock()
	a.pruneHandoffsLocked(now)
	a.applyWeakHandoffDebtsLocked()
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

func (a *Vane) cancelPendingHandoffs(reason string) {
	a.mu.Lock()
	for _, pending := range a.pendingHandoffs {
		if a.takePendingHandoffLocked(pending.token) {
			a.recordHandoffOutcome(pending.token, "handoff-cancelled", reason)
		}
	}
	a.mu.Unlock()
}

func (a *Vane) cancelHandoff(token *vaneHandoffToken, reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.claimedHandoffLocked(token, a.clock.Now()) != nil && a.takePendingHandoffLocked(token) {
		a.recordHandoffOutcome(token, "handoff-cancelled", reason)
	}
}

// A small response or idle keep-alive is not proof of transport failure.
// Return an unmeasured claim to the same hint/lease for a bounded next attempt.
// A close that never wrote payload is equally unmeasured — the request may
// never have been sent — so it returns the claim the same bounded way instead
// of cancelling the whole handoff; only a policy close (our own switch) or a
// closed group cancels it.
func (a *Vane) settleHandoffOnClose(token *vaneHandoffToken, observation vaneConnectionCloseObservation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.claimedHandoffLocked(token, a.clock.Now())
	if pending == nil {
		return
	}
	if a.closed || observation.PolicyClosed {
		if a.takePendingHandoffLocked(token) {
			a.recordHandoffOutcome(token, "handoff-cancelled", "connection-closed")
		}
		return
	}
	if pending.claims < vaneHandoffMaxClaims {
		pending.claimed = false
		if !token.baseline {
			lease := a.targetHandoffs[token.targetKey]
			lease.claimed = false
			a.targetHandoffs[token.targetKey] = lease
		}
		return
	}
	if a.takePendingHandoffLocked(token) {
		a.recordHandoffOutcome(token, "handoff-insufficient", "close-unmeasured")
	}
}

// TLS reachability cannot verify the body on the connection just switched to.
// Try the existing evidence-only valve once per unmeasured claim; it never
// probes. Reports whether it submitted a recovery action, so the caller can
// tell "the valve found no challenger" from "the valve rescued the flow" and
// only escalate to a budgeted race in the former case.
//
// The one shot follows the long-stall claim/settle pattern: entering the
// valve only claims it, and only a recovery commit that actually lands
// spends it. A valve that found no challenger, a dropped action, or a
// commit the ledger rejected releases the claim, so a later watchdog tick
// can retry instead of the flow silently losing its only rescue.
func (f *vaneFlow) recoverUnmeasuredHandoff(now time.Time) bool {
	f.mu.Lock()
	token := f.handoff
	blocked := f.closed || f.aborted || f.handoffStallTried || f.handoffStallClaim != 0 ||
		backlogGraceActive(f.backloggedAt, now)
	f.mu.Unlock()
	if blocked || token == nil || f.group.switchMode != vaneSwitchLive || !f.group.handoffPending(token) {
		return false
	}
	f.mu.Lock()
	if f.handoff != token || f.closed || f.aborted || f.handoffStallTried || f.handoffStallClaim != 0 {
		f.mu.Unlock()
		return false
	}
	f.handoffStallSeq++
	if f.handoffStallSeq == 0 {
		f.handoffStallSeq = 1
	}
	claim := f.handoffStallSeq
	f.handoffStallClaim = claim
	f.mu.Unlock()
	submitted := f.reconnectValveSettle(true, func(committed bool) {
		f.settleHandoffStall(claim, committed)
	})
	if !submitted {
		f.settleHandoffStall(claim, false)
		return false
	}
	f.group.recordHandoffOutcome(token, "stall-alive-escalated", "unmeasured-landing")
	return true
}

// settleHandoffStall records the outcome of the unmeasured-recovery claim.
// Only a committed recovery spends the one shot; every other outcome
// releases the claim it owns so a later tick may retry. A commit still
// spends the shot even if an earlier dropped-action settle already released
// the claim (the captured action can run after submitPolicyAction returned).
func (f *vaneFlow) settleHandoffStall(claim uint64, committed bool) {
	if f == nil || claim == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handoffStallClaim == claim {
		f.handoffStallClaim = 0
	}
	if committed {
		f.handoffStallTried = true
	}
}

// Taking the handle under f.mu makes old close/failure callbacks harmless after
// the claim is returned to another connection.
func (f *vaneFlow) takeHandoff() *vaneHandoffToken {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	token := f.handoff
	f.handoff = nil
	f.mu.Unlock()
	return token
}

func (f *vaneFlow) settleHandoffOnClose(observation vaneConnectionCloseObservation) {
	f.group.settleHandoffOnClose(f.takeHandoff(), observation)
}

func (f *vaneFlow) cancelHandoff(reason string) {
	f.group.cancelHandoff(f.takeHandoff(), reason)
}
