package outboundgroup

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// VERIFY-STALL / VERIFY-PACED. The watchdog reads a socket and nothing else,
// so two of its signals are ambiguous. Silence is an idle client or a node
// that stopped delivering; a low window is a client pacing itself or a node at
// its limit. Guessing on silence benched healthy nodes (2026-12-03/04: 118
// handoffs committed, 5 ever measured). Both questions are answered by asking
// the node itself for a few kilobytes instead.
const (
	// vaneLivenessTimeout bounds the handshake that answers "is the path from
	// this node to the flow's own target still up".
	vaneLivenessTimeout = 5 * time.Second
	// vaneLivenessTrust is how long an "alive" verdict excuses silent flows to
	// the target that was verified (node + identity + host:port; see
	// vaneLivenessKey), not every flow on the node. It doubles with every
	// consecutive success up to the cap below, so an idle player costs about
	// one handshake every two minutes, and resets on a failure.
	vaneLivenessTrustMin = 30 * time.Second
	// The trust cap bounds how long a dead node can hide behind a stale
	// "alive" verdict while a resumed player buffers. Buffering does not
	// wait ten minutes, so the cap is two.
	vaneLivenessTrustMax = 2 * time.Minute
	// vaneLivenessStateLimit bounds the per-target verdict table: one entry per
	// (node, identity, target host, target port), so the budget is shared
	// across every target a node is checked against. 256 entries of a few
	// dozen bytes is trivial memory; at 64 a pool of dozens of nodes times
	// a handful of targets thrashed the table and re-handshook constantly
	// (#270 item 81).
	vaneLivenessStateLimit = 256
	// vaneCapacityFailCooldown is the per-node pause after an invalid
	// capacity probe (#270 item 80). One minute matches the paced
	// backoff floor: long enough that a dead node is not re-dialed by
	// every low flow, short enough that a recovered node is re-measured
	// within the same low episode's neighborhood.
	vaneCapacityFailCooldown = time.Minute
	// vaneLivenessPendingLimit bounds the pending-handshake table, like
	// vaneLivenessStateLimit bounds the verdict table. Over the limit expired
	// marks are swept first, then the oldest claims are evicted, so the table
	// cannot grow without bound.
	vaneLivenessPendingLimit = 64
	// vaneLivenessPerTick bounds how many handshakes one watchdog tick may run.
	vaneLivenessPerTick = 2
	// vaneLivenessSyncWait bounds how long nodePathDead blocks a watchdog worker
	// waiting for a verdict. The handshake keeps running in the background and
	// records its verdict for a later tick; a worker that exceeds this returns
	// "unverified" and moves on, so one stuck handshake can no longer pin the
	// whole watchdog tick (stall detection, re-probe scheduling and handoff
	// expiry all ride that tick).
	// Bounded wait for an in-flight handshake verdict. It must comfortably
	// cover the concurrent 400ms handshakes the watchdog overlap test pins
	// (#230) while staying far below the 5s liveness timeout, so a peer that
	// never answers cannot hold the tick for the full timeout.
	vaneLivenessSyncWait = time.Second
	// vaneLivenessPendingTTL bounds how long a pending handshake mark blocks a
	// retry for the same key. A background handshake clears its mark when it
	// returns; one stuck past its own timeout (a peer that ignores the context)
	// would otherwise dedupe every later tick forever, starving that key. An
	// entry older than this is treated as abandoned and replaced.
	vaneLivenessPendingTTL = vaneLivenessTimeout + vaneLivenessSyncWait
	// vaneCapacityAbandonGrace is how long past its own probe timeout the
	// capacity collector waits before abandoning a probe that ignored its
	// cancellation. It only needs to cover the gap between the context
	// deadline and a well-behaved probe reacting to it.
	vaneCapacityAbandonGrace = 2 * time.Second
	// vaneVerifyProbeBytes caps the capacity check behind a low window. It
	// must exceed the probe warmup (vaneRacingProbeWarmup, 1MiB) by enough
	// tail to measure steady state: at 1MiB the whole transfer was TCP
	// ramp on a high-RTT node and the check undermeasured a 35Mbps node
	// at 7Mbps, convicting a client-paced flow as node-limited.
	vaneVerifyProbeBytes = int64(2 << 20)
	// vanePacedHeadroom is how many times the low window a node must measure
	// before the window is read as the client pacing itself.
	vanePacedHeadroom = 2.0
	// vanePacedBackoff doubles with every consecutive "paced" verdict.
	vanePacedBackoffMin = time.Minute
	// The backoff cap bounds how long a collapsed node can hide behind a
	// stale "client is pacing" verdict. Ten minutes of degraded playback
	// is the most that trade is worth.
	vanePacedBackoffMax = 10 * time.Minute
)

type vaneLivenessFunc func(ctx context.Context, proxy C.Proxy, host string, port uint16) bool

type vaneLivenessState struct {
	at        time.Time
	ok        bool
	trust     time.Duration
	successes int
}

// vaneLivenessClaim is one pending-handshake mark. token increases with every
// claim: a returning handshake may record its verdict and clear the mark only
// while the map still holds its own token, so a handshake whose expired mark
// was replaced drops its late result instead of overwriting the newer verdict
// or deleting the newer owner's mark.
type vaneLivenessClaim struct {
	token     uint64
	claimedAt time.Time
}

// vaneLivenessKey keys a verdict by node NAME + IDENTITY + TARGET so a
// provider that rebinds a display name to a different backend does not inherit
// the old node's alive/dead verdict, and — #299 — so one target's verdict
// cannot speak for another target on the same node.
//
// The target is part of the key because the verdict is a statement about the
// node's path to ONE host:port (nodePathDead handshakes f.target/f.port), not
// about the node. Without it, a host that happens to answer vouched for every
// other host on the node for up to vaneLivenessTrustMax (2 min), and a host
// that failed convicted all of them — the alive case hid a truly dead target,
// the dead case charged a full switch (markPathDead → weakTrigger=false) and a
// landing penalty for a target that was never checked. A non-443 check is
// weaker still (dial only), so its "alive" must not be reused by a 443 flow
// either. Coarsening the key to a target bucket instead would still merge
// different hosts; the host:port pair is the unit that was actually verified.
type vaneLivenessKey struct {
	name     string
	identity string
	target   string
	port     uint16
}

// vaneLivenessKeyLess is the deterministic tie-break for evicting entries that
// share a timestamp: name, then identity, then target, then port. Every field
// of the key participates, so two verdicts for the same node and identity but
// different targets still have a stable order and the map's iteration order can
// never decide which one is dropped.
func vaneLivenessKeyLess(a, b vaneLivenessKey) bool {
	if a.name != b.name {
		return a.name < b.name
	}
	if a.identity != b.identity {
		return a.identity < b.identity
	}
	if a.target != b.target {
		return a.target < b.target
	}
	return a.port < b.port
}

// livenessVanePath dials the flow's own target through the node and finishes
// the TLS handshake on 443. It moves about ten kilobytes: counted
// (LivenessChecks), but too small to reserve from the racing budget.
func livenessVanePath(ctx context.Context, proxy C.Proxy, host string, port uint16) bool {
	conn, err := dialVaneTarget(ctx, proxy, host, port)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if port != 443 {
		return true
	}
	return vaneTLSHandshake(ctx, conn, host)
}

// dialVaneTarget opens a connection to host:port through the node.
func dialVaneTarget(ctx context.Context, proxy C.Proxy, host string, port uint16) (net.Conn, error) {
	if proxy == nil || host == "" {
		return nil, errors.New("vane: no node or target to check")
	}
	metadata := &C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if err := metadata.SetRemoteAddress(net.JoinHostPort(host, strconv.Itoa(int(port)))); err != nil {
		return nil, err
	}
	return proxy.DialContext(ctx, metadata)
}

// vaneTLSHandshake completes a TLS handshake under the target's name. The
// certificate is deliberately not verified: this answers "is the path up",
// carries no data and trusts nothing from the far end, while a verification
// failure (router clock skew, an unusual chain) would read as a dead node and
// bench a healthy line.
func vaneTLSHandshake(ctx context.Context, conn net.Conn, host string) bool {
	_ = conn.SetDeadline(time.Now().Add(vaneLivenessTimeout))
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) //nolint:gosec // liveness only
	return tlsConn.HandshakeContext(ctx) == nil
}

// proxyForNode resolves a member by name from the providers. Called off the
// selection path, with no lock held. An identity-mismatched same-name provider
// is not the node the flow is on (the display name can be rebound), so it
// reads as absent: nil.
func (a *Vane) proxyForNode(name, identity string) C.Proxy {
	for _, proxy := range a.GetProxies(false) {
		if proxy.Name() == name && (identity == "" || vaneProxyPersistentIdentity(proxy) == identity) {
			return proxy
		}
	}
	return nil
}

// nodePathDead reports whether a silent flow's node can no longer reach the
// flow's own target, and whether that was verified. Without a checker there is
// nothing to verify with: the silence is judged on its own, as before.
//
// The handshake runs on a watchdog pool worker, concurrently with the other
// flows' checks, so one slow node no longer stalls the tick for everyone
// else. That is bounded twice: a verdict is reused for its trust window, and
// at most vaneLivenessPerTick checks run per tick.
// claimLivenessSlot reserves one of the tick's vaneLivenessPerTick liveness
// handshakes. The add-then-check is atomic, so concurrent pool workers can
// never over-spend the cap the way a load-then-add would (#256).
func (a *Vane) claimLivenessSlot() bool {
	if a.livenessThisTick.Add(1) > vaneLivenessPerTick {
		a.livenessThisTick.Add(-1)
		return false
	}
	return true
}

func (a *Vane) nodePathDead(f *vaneFlow, now time.Time) (dead, verified bool) {
	if a.racing.liveness == nil || f.target == "" {
		return true, false
	}
	// Key the verdict by node NAME + IDENTITY + the flow's own TARGET: a
	// provider can rebind a display name to a different backend, and a stale
	// verdict must not hide the new node's real liveness (nor wrongly excuse
	// it). The target is part of the key because the handshake below verifies
	// the path to f.target:f.port, not the node in general (#299).
	cacheKey := vaneLivenessKey{name: f.candidate, identity: f.identity, target: f.target, port: f.port}
	a.racingRuntime.mu.Lock()
	state, cached := a.racingRuntime.liveness[cacheKey]
	a.racingRuntime.mu.Unlock()
	if cached && !state.at.IsZero() && !vaneFutureStamped(state.at, now) && now.Sub(state.at) < state.trust {
		return !state.ok, true
	}
	// Resolve the proxy before claiming a pending mark or a tick slot: a
	// node that left the pool (or whose name was rebound) cannot be
	// measured, and recording that as a verified "dead" verdict occupied
	// the slot and convicted the key for the trust window (#270 item
	// 27/53). Unverified, like having no checker: silence is judged on
	// its own, without markPathDead.
	proxy := a.proxyForNode(f.candidate, f.identity)
	if proxy == nil {
		return true, false
	}
	// DEDUP-FIRST: if a handshake for this key is already in flight, do not
	// claim one of the tick's scarce slots for a duplicate — that would let a
	// handful of duplicate keys starve every other key's check. A pending mark
	// carries a token and the time it was claimed; one older than
	// vaneLivenessPendingTTL belongs to a handshake that never returned (a peer
	// ignoring its context) and is treated as absent and replaced, so one
	// wedged key cannot block its own retries forever. The token is the proof
	// of ownership: a late handshake whose mark was replaced must neither
	// record its verdict nor delete the new owner's mark.
	a.racingRuntime.mu.Lock()
	if claim, pending := a.racingRuntime.livenessPending[cacheKey]; pending && !vaneFutureStamped(claim.claimedAt, now) && now.Sub(claim.claimedAt) < vaneLivenessPendingTTL {
		a.racingRuntime.mu.Unlock()
		return false, false
	}
	a.racingRuntime.livenessPendingSeq++
	token := a.racingRuntime.livenessPendingSeq
	a.racingRuntime.livenessPending[cacheKey] = vaneLivenessClaim{token: token, claimedAt: now}
	a.racingRuntime.mu.Unlock()
	if !a.claimLivenessSlot() {
		// No slot this tick: undo the claim so the next tick can retry at once.
		// Only delete the mark this call still owns: a delayed rollback must
		// not erase a newer handshake's pending entry.
		a.racingRuntime.mu.Lock()
		if claim, ok := a.racingRuntime.livenessPending[cacheKey]; ok && claim.token == token {
			delete(a.racingRuntime.livenessPending, cacheKey)
		}
		a.racingRuntime.mu.Unlock()
		return false, false
	}
	// SWEEP-AFTER-SLOT: only a claim that actually won a tick slot may bound
	// the table. A temporary claim that loses the slot is rolled back above and
	// must never evict another handshake's fresh mark. The sweep protects this
	// claim's token so a tie on claimedAt cannot drop the handshake it is about
	// to start.
	a.racingRuntime.mu.Lock()
	a.sweepLivenessPendingLocked(now, token)
	a.racingRuntime.mu.Unlock()
	// ASYNC-HANDSHAKE: run the handshake in the background so a peer that never
	// answers cannot hold the watchdog worker (and therefore the whole tick)
	// for the full vaneLivenessTimeout. The worker waits only vaneLivenessSyncWait
	// for a verdict; past that it reports unverified and returns, and the
	// handshake's verdict is cached for the next tick.
	done := make(chan bool, 1)
	go func() {
		// 18: a panicking handshake must still settle the pending mark and
		// answer the waiter (as not-alive), not crash the process or leave
		// the mark to expire on its own.
		alive := false
		defer func() {
			if r := recover(); r != nil {
				vaneLogGoroutinePanic("liveness handshake", r)
				a.racingRuntime.mu.Lock()
				if claim, ok := a.racingRuntime.livenessPending[cacheKey]; ok && claim.token == token {
					delete(a.racingRuntime.livenessPending, cacheKey)
				}
				a.racingRuntime.mu.Unlock()
				done <- false
			}
		}()
		hctx, cancel := context.WithTimeout(a.racingRuntime.ctx, vaneLivenessTimeout)
		defer cancel()
		alive = proxy != nil && a.racing.liveness(hctx, proxy, f.target, f.port)
		// OWNERSHIP + VERDICT: one critical section. A handshake that still
		// holds the pending mark clears it and writes its verdict without
		// dropping racingRuntime.mu, so no new claim can slip in between the
		// delete and the write and have its verdict overwritten by this one.
		// A mark replaced after vaneLivenessPendingTTL belongs to a newer
		// handshake: this late return must neither overwrite its verdict nor
		// delete its mark.
		a.racingRuntime.mu.Lock()
		owned := false
		if claim, ok := a.racingRuntime.livenessPending[cacheKey]; ok && claim.token == token {
			delete(a.racingRuntime.livenessPending, cacheKey)
			owned = true
			a.recordLivenessLocked(f.candidate, f.identity, f.target, f.port, alive, a.clock.Now())
		}
		a.racingRuntime.mu.Unlock()
		if owned {
			a.recordLivenessDiagnostic(f.candidate, alive)
		}
		done <- alive
	}()
	select {
	case alive := <-done:
		return !alive, true
	case <-time.After(vaneLivenessSyncWait):
		return false, false
	case <-a.racingRuntime.ctx.Done():
		return false, false
	}
}

// sweepLivenessPendingLocked bounds the pending-handshake table. Expired
// marks can no longer block a retry and are dropped first; if the table is
// still over the limit the oldest claims are evicted (ties break on the key),
// mirroring the verdict table's bound. The claim identified by protectToken
// (0 when there is none) is never dropped: the handshake that triggered the
// sweep is about to start and must keep its ownership proof. The caller holds
// racingRuntime.mu.
func (a *Vane) sweepLivenessPendingLocked(now time.Time, protectToken uint64) {
	if len(a.racingRuntime.livenessPending) <= vaneLivenessPendingLimit {
		return
	}
	for key, claim := range a.racingRuntime.livenessPending {
		if claim.token == protectToken {
			continue
		}
		if vaneFutureStamped(claim.claimedAt, now) || now.Sub(claim.claimedAt) >= vaneLivenessPendingTTL {
			delete(a.racingRuntime.livenessPending, key)
		}
	}
	for len(a.racingRuntime.livenessPending) > vaneLivenessPendingLimit {
		var oldestKey vaneLivenessKey
		var oldestAt time.Time
		first := true
		for key, claim := range a.racingRuntime.livenessPending {
			if claim.token == protectToken {
				continue
			}
			if first || claim.claimedAt.Before(oldestAt) ||
				(claim.claimedAt.Equal(oldestAt) && vaneLivenessKeyLess(key, oldestKey)) {
				oldestKey, oldestAt, first = key, claim.claimedAt, false
			}
		}
		if first {
			break
		}
		delete(a.racingRuntime.livenessPending, oldestKey)
	}
}

// recordLivenessLocked stores one verdict for the (node, identity, target) it
// was measured on while the caller holds racingRuntime.mu. It is the half of
// recordLiveness that can share a critical section with a handshake's
// ownership check; now is passed in so the verdict's timestamp is taken under
// the same lock as the write. The caller records the diagnostic after
// releasing the lock.
func (a *Vane) recordLivenessLocked(name, identity, target string, port uint16, alive bool, now time.Time) {
	key := vaneLivenessKey{name: name, identity: identity, target: target, port: port}
	state := a.racingRuntime.liveness[key]
	if alive {
		state.successes++
		// The FIRST success vouches for vaneLivenessTrustMin (30s); each further
		// consecutive success doubles it, capped at vaneLivenessTrustMax. The
		// loop starts at step 1 so a single success stays 30s (the old step 0
		// start doubled it to 60s on the very first verdict).
		trust := vaneLivenessTrustMin
		for step := 1; step < state.successes && trust < vaneLivenessTrustMax; step++ {
			trust *= 2
		}
		if trust > vaneLivenessTrustMax {
			trust = vaneLivenessTrustMax
		}
		state.at, state.ok, state.trust = now, true, trust
	} else {
		state.at, state.ok, state.successes, state.trust = now, false, 0, vaneLivenessTrustMin
	}
	a.racingRuntime.liveness[key] = state
	if len(a.racingRuntime.liveness) > vaneLivenessStateLimit {
		for node, stale := range a.racingRuntime.liveness {
			if vaneFutureStamped(stale.at, now) || now.Sub(stale.at) >= vaneLivenessTrustMax {
				delete(a.racingRuntime.liveness, node)
			}
		}
		// The sweep above only drops entries no verdict can still vouch
		// for. When every entry is fresh it deletes nothing, so the map
		// would grow past the limit without bound — the limit is a bound,
		// not a suggestion. Evict the verdict with the least trust
		// remaining first (#270 item 81): oldest-first could drop a
		// long-trust alive verdict seconds after it was earned while a
		// nearly-expired dead verdict stayed. Remaining trust is
		// at+trust; ties break on age, then the key, so the choice is
		// deterministic and does not depend on map iteration order.
		for len(a.racingRuntime.liveness) > vaneLivenessStateLimit {
			var victimKey vaneLivenessKey
			var victimExpiry time.Time
			var victimAt time.Time
			first := true
			for node, entry := range a.racingRuntime.liveness {
				expiry := entry.at.Add(entry.trust)
				if first || expiry.Before(victimExpiry) ||
					(expiry.Equal(victimExpiry) && (entry.at.Before(victimAt) ||
						(entry.at.Equal(victimAt) && vaneLivenessKeyLess(node, victimKey)))) {
					victimKey, victimExpiry, victimAt, first = node, expiry, entry.at, false
				}
			}
			delete(a.racingRuntime.liveness, victimKey)
		}
	}
}

// recordLivenessDiagnostic records the diagnostic for one liveness verdict.
// Called without racingRuntime.mu held: diagnostics have their own lock.
func (a *Vane) recordLivenessDiagnostic(name string, alive bool) {
	reason := "dead"
	if alive {
		reason = "alive"
	}
	a.diagnostics.record(vaneDiagnosticRecord{kind: "liveness-check", reason: reason, to: name})
}

// recordLiveness stores one verdict for the (node, identity, target) it was
// measured on. The target is carried explicitly rather than read back from a
// flow so a caller can never store a verdict under a target it did not check.
func (a *Vane) recordLiveness(name, identity, target string, port uint16, alive bool) {
	now := a.clock.Now()
	a.racingRuntime.mu.Lock()
	a.recordLivenessLocked(name, identity, target, port, alive, now)
	a.racingRuntime.mu.Unlock()
	a.recordLivenessDiagnostic(name, alive)
}

// verifyFlowCapacity asks the node of a flow that keeps reporting low
// throughput whether it has headroom over that flow. A node measured at least
// vanePacedHeadroom times the reference rate is not the limit: the client is
// pacing itself and the window starts no streak (grace "verified-paced").
// Anything else, including no budget or no proxy, leaves the streak as it
// were.
//
// Only a flow the watchdog could switch is worth a probe: the same size gates
// as the trigger apply, so a keep-alive-sized flow never pays for one.
// Pending (loss/latency/steady-slow) checks use the smaller pending floor
// instead: their windows do not count until the verdict lands, so the check
// must run before the flow reaches min-bytes, or a slow flow's verdict would
// always arrive after the streak it was meant to arbitrate. refBPS is the
// rate the node must comfortably beat: the window rate for a throughput low,
// the flow's own steady rate for a pending low.
func (a *Vane) verifyFlowCapacity(f *vaneFlow, sample vaneThroughputObservation, now time.Time, refBPS float64, pending bool) {
	config := &a.flow
	minBytes := config.minBytes
	if pending {
		minBytes = vaneVerifyPendingMinBytes
	}
	if a.racing.capacity == nil || a.racing.url == nil || a.switchMode != vaneSwitchLive ||
		sample.synthetic || sample.BitsPerSecond <= 0 || sample.TotalBytes < minBytes ||
		(!f.targetScoped && sample.TotalBytes < vaneSwitchMinBytes) {
		return
	}
	windowBPS := sample.BitsPerSecond
	if refBPS <= 0 {
		refBPS = windowBPS
	}
	// Per-node failure cooldown (#270 item 80): a node whose capacity
	// probe just failed to measure is not re-dialed by the next low
	// flow. The verdict gates below are per-flow, so without this a
	// dead node with many flows paid a probe per flow.
	failKey := vaneCapNameIdentity{name: f.candidate, identity: f.identity}
	a.racingRuntime.mu.Lock()
	failAt, cooling := a.racingRuntime.capacityFailAt[failKey]
	a.racingRuntime.mu.Unlock()
	if cooling && !vaneFutureStamped(failAt, now) && now.Sub(failAt) < vaneCapacityFailCooldown {
		return
	}
	f.mu.Lock()
	if f.verifying || f.limitedVerdictActiveLocked(now) || f.closed || f.aborted || f.pacedVerifiedLocked(now) || f.pacedVouchHoldsLocked(sample.BitsPerSecond) {
		f.mu.Unlock()
		return
	}
	// CAPACITY-EPOCH: the check arbitrates THIS low episode. If the episode
	// ends while the probe runs (a non-low real window, or the flow closing)
	// the verdict describes a flow state that no longer exists.
	epoch := f.capacityEpoch
	f.verifying = true
	f.mu.Unlock()

	proxy := a.proxyForNode(f.candidate, f.identity)
	go func() {
		// COLLECT: always clear verifying when this goroutine exits, including a
		// panic or a future early return. This deferred collector is the sole
		// owner of clearing verifying; verdict application no longer touches it.
		defer func() {
			f.mu.Lock()
			f.verifying = false
			f.mu.Unlock()
		}()
		// 18: a panic anywhere below (verdict application included) must
		// not crash the process; verifying still clears via the defer above.
		defer vaneRecoverGoroutine("capacity collector")
		probeTimeout := a.racingRuntime.capacityProbeTimeout
		if probeTimeout <= 0 {
			probeTimeout = vaneRacingProbeTimeout
		}
		grace := a.racingRuntime.capacityAbandonGrace
		if grace <= 0 {
			grace = vaneCapacityAbandonGrace
		}
		ctx, cancel := context.WithTimeout(a.racingRuntime.ctx, probeTimeout)
		defer cancel()
		// Build an explicit outcome. measured=false means the node was never
		// actually tested (no proxy, no budget, or a probe with no valid rate);
		// that must NOT end the low episode — see applyCapacityVerdict.
		outcome := vaneCapacityOutcome{reason: "no-proxy", windowBPS: windowBPS}
		if proxy != nil {
			outcome.reason = "budget-denied"
			// Clamp the reservation to what the endpoint can serve, like a
			// full probe: reserving bytes the body cannot deliver holds
			// budget hostage until settlement.
			per := vaneVerifyProbeBytes
			if limit := vaneProbeLimitFor(a.racing.url); limit < per {
				per = limit
			}
			if limits := a.reserveCapacityBudgetBytes(1, per, a.clock.Now()); len(limits) > 0 {
				ticket := limits[0]
				// ABANDON-ON-HANG: run the probe in its own goroutine so a probe
				// that ignores its context (stuck in DialContext or a blocking
				// Read) cannot keep this collector — and therefore f.verifying —
				// alive forever. A well-behaved probe returns well inside
				// probeTimeout; the extra grace only covers reacting to the
				// deadline. On the bound we abandon the reservation (reclaimable
				// at once) and report an unmeasured outcome, which fails open.
				// After the abandon the reservation is released and no settle
				// runs: the stuck probe's late result only lands in the
				// buffered probeDone channel with no collector left to read
				// it, so it is never booked (no double charge).
				probeDone := make(chan vaneProbeResult, 1)
				go func() {
					// 18: a panicking probe answers invalid at once instead
					// of leaving the collector to wait out the abandon bound.
					defer func() {
						if r := recover(); r != nil {
							vaneLogGoroutinePanic("capacity probe", r)
							probeDone <- vaneProbeResult{reason: "probe-panic"}
						}
					}()
					probeDone <- a.racing.capacity(ctx, proxy, a.racing.url, ticket.bytes)
				}()
				select {
				case result := <-probeDone:
					a.settleCapacityBudget(ticket, vaneProbeChargeBytes(ticket, result))
					outcome.bps = result.lowerBoundBPS
					outcome.bytes = result.bytes
					if outcome.bytes > ticket.bytes {
						outcome.bytes = ticket.bytes
					}
					if outcome.bytes < 0 {
						outcome.bytes = 0
					}
					if result.valid {
						outcome.measured = true
						outcome.paced = result.lowerBoundBPS >= vanePacedHeadroom*refBPS
						if outcome.paced {
							outcome.reason = "paced"
						} else {
							outcome.reason = "limited"
						}
					} else {
						outcome.reason = "probe-invalid"
					}
				case <-time.After(probeTimeout + grace):
					a.abandonReservations([]vaneBudgetTicket{ticket})
					outcome.reason = "probe-abandoned"
				}
				if outcome.reason == "probe-invalid" || outcome.reason == "probe-abandoned" {
					a.racingRuntime.mu.Lock()
					if a.racingRuntime.capacityFailAt == nil {
						a.racingRuntime.capacityFailAt = make(map[vaneCapNameIdentity]time.Time)
					}
					now := a.clock.Now()
					for key, at := range a.racingRuntime.capacityFailAt {
						if vaneFutureStamped(at, now) || now.Sub(at) >= vaneCapacityFailCooldown {
							delete(a.racingRuntime.capacityFailAt, key)
						}
					}
					a.racingRuntime.capacityFailAt[failKey] = now
					a.racingRuntime.mu.Unlock()
				}
			}
		}
		applied := f.applyCapacityVerdict(a.clock.Now(), outcome, epoch)
		reason := outcome.reason
		if !applied && outcome.measured {
			// CAPACITY-EPOCH: the episode this check arbitrated already ended,
			// so the measured verdict booked nothing. Keep the event (the probe
			// really ran) but mark it stale so the counters and a human reader
			// do not book it as this round's verdict. An unmeasured outcome
			// never was a verdict: it stays in the Unmeasured bucket.
			reason = "stale-" + reason
		}
		a.diagnostics.record(vaneDiagnosticRecord{
			kind: "capacity-check", reason: reason, target: f.target, bucket: f.targetKey.target,
			port: f.port, from: f.candidate, bps: outcome.bps, totalBytes: outcome.bytes,
		})
	}()
}

// vaneCapacityOutcome is the result of one capacity check. measured is false
// when the node was not actually tested (no proxy, no budget, or a probe that
// returned no valid rate); such an outcome only clears the pending-window
// marker (see applyCapacityVerdict) instead of ending the low episode.
// windowBPS is the window rate the check arbitrated: on a paced verdict it is
// the rate the client chose, recorded as the pacedBPS vouch rate, not as the
// flow's steady rate.
type vaneCapacityOutcome struct {
	measured  bool
	paced     bool
	bps       float64
	reason    string
	windowBPS float64
	// bytes is the settled (clamped) probe byte count for diagnostics.
	bytes int64
}

// applyCapacityVerdict books one capacity check and reports whether the
// verdict belonged to the episode it was arbitrating (false means a stale
// verdict that wrote nothing). A measured "paced" verdict
// vouches for the node for a backing-off window, drops the streak however
// long it has grown, and cancels any race the streak already started: the
// #218 cut happened because a paced verdict 0.5s before the switch could
// clear neither a 17-window streak nor the race it had already won. A
// measured non-paced verdict ends the low episode as node-limited and
// confirms the pending loss/latency/steady-slow windows the check was
// arbitrating, writing the degraded evidence they held back. An unmeasured
// outcome only clears pendingSignalLows: it must not promote the pending
// windows into the streak (pendingSignalLows -> lowWindows) — a probe that
// never measured is not a limited verdict. Clearing f.verifying is owned
// solely by the capacity goroutine's deferred collector in
// verifyFlowCapacity, so every exit path - including a panic or an early
// return - releases the in-flight flag.
func (f *vaneFlow) applyCapacityVerdict(now time.Time, outcome vaneCapacityOutcome, epoch uint64) bool {
	f.mu.Lock()
	if epoch != f.capacityEpoch {
		// The episode this check was arbitrating is over: the flow recovered,
		// closed, or started a new round. A stale verdict must not write
		// limitedAt, confirm pending windows the new round owns, or drop a
		// streak/race the new round already built.
		f.mu.Unlock()
		return false
	}
	if !outcome.measured {
		// UNMEASURED-FAIL-OPEN: P2-2 (#307). A probe that could not measure
		// must fail open without promoting the pending windows. Advancing the
		// streak here made an unmeasured check equivalent to a limited
		// verdict (pendingSignalLows -> lowWindows): the pending windows were
		// never verified, so they must not switch the flow to a low state.
		// Clear the marker only; the next real window is judged fresh.
		f.pendingSignalLows = 0
		f.mu.Unlock()
		return true
	}
	if !outcome.paced {
		f.limitedAt, f.pacedChecks, f.pacedBPS = now, 0, 0
		pending := f.pendingSignalLows
		pendingBPS := f.pendingSignalBPS
		f.pendingSignalLows = 0
		f.lowWindows += pending
		f.mu.Unlock()
		if pending > 0 {
			f.confirmPendingEvidence(pendingBPS)
		}
		return true
	}
	// Paced: the client is pacing itself. The window rate it was paced at is
	// the flow's own demand: record it as the paced vouch's rate (pacedBPS),
	// not as the steadyBPS EMA.
	f.pacedAt = now
	if f.pacedChecks < 60 {
		f.pacedChecks++
	}
	f.lowWindows = 0
	f.pendingSignalLows = 0
	f.raceToken = 0
	if outcome.windowBPS > 0 {
		f.pacedBPS = outcome.windowBPS
	}
	f.mu.Unlock()
	return true
}

// confirmPendingEvidence writes the degraded target evidence a limited
// capacity verdict confirmed for pending windows, and drops the preference
// those windows would have invalidated had they counted at once. It mirrors
// the evidence block in observe, which pending windows skip while untrusted.
func (f *vaneFlow) confirmPendingEvidence(bps float64) {
	if f.targetStateKey.targetScope == "" || bps <= 0 {
		return
	}
	member := vaneMemberLease{name: f.candidate, identity: f.identity, epoch: f.nodeEpoch}
	f.group.recordTargetEvidence(f.targetStateKey, member, bps, true)
	f.group.invalidateTargetPreference(f.targetStateKey, member)
}

// pacedVerifiedLocked reports whether a capacity check still vouches for the
// node. The caller holds f.mu.
func (f *vaneFlow) pacedVerifiedLocked(now time.Time) bool {
	if f.pacedAt.IsZero() {
		return false
	}
	backoff := vanePacedBackoffMin
	for step := 1; step < f.pacedChecks && backoff < vanePacedBackoffMax; step++ {
		backoff *= 2
	}
	// The loop doubles one step past the cap in its last iteration (8 -> 16);
	// clamp so a sustained paced node is vouched for at most vanePacedBackoffMax.
	if backoff > vanePacedBackoffMax {
		backoff = vanePacedBackoffMax
	}
	return !vaneFutureStamped(f.pacedAt, now) && now.Sub(f.pacedAt) < backoff
}

// pacedVouchHoldsLocked reports whether a paced vouch still describes this
// flow's rate. A vouch is a claim about a rate — the node out-delivers the
// window the verdict arbitrated — and while the flow keeps running at that
// rate (within a factor of two either way, the same half-rate bound the
// steady floor uses) the claim is still being demonstrated live by the flow
// itself, so the vouch holds without a time limit and the flow is never
// re-probed for the same rate. That is the #222 fix for a never-fast flow:
// the time-based vouch (pacedVerifiedLocked) expired every few minutes and
// the next steady window re-armed the probe, so a voice call paid the 2 MiB
// probe tax forever. A collapse below half the vouched rate or an upshift
// past twice it breaks the vouch — the node may be failing, or the flow may
// want headroom the vouch never promised — and the ordinary machinery
// (pending, probe, streak) takes over. The caller holds f.mu.
func (f *vaneFlow) pacedVouchHoldsLocked(bps float64) bool {
	if f.pacedAt.IsZero() || f.pacedBPS <= 0 || bps <= 0 {
		return false
	}
	return bps >= f.pacedBPS/2 && bps <= f.pacedBPS*2
}

// resetCapacityVerdictLocked forgets the verdicts of a finished low episode.
// The caller holds f.mu.
func (f *vaneFlow) resetCapacityVerdictLocked() {
	f.pacedAt, f.pacedChecks, f.limitedAt = time.Time{}, 0, time.Time{}
	f.pacedBPS = 0
	// CAPACITY-EPOCH: a check still in flight belongs to the episode that just
	// ended; its verdict must not land on the next one.
	f.capacityEpoch++
}

// limitedVerdictActiveLocked reports whether a limited capacity verdict still
// gates verification. The caller holds f.mu. A limited verdict older than
// vaneLimitedVerdictTTL is re-measured instead of trusted: a steady flow just
// under the global low line never produces the non-low window that used to
// clear limitedAt, so without the TTL the node would be judged limited forever
// and switched on every round even after it recovered.
func (f *vaneFlow) limitedVerdictActiveLocked(now time.Time) bool {
	return !f.limitedAt.IsZero() && !vaneFutureStamped(f.limitedAt, now) && now.Sub(f.limitedAt) < vaneLimitedVerdictTTL
}

// markPathDead records that the node failed the liveness handshake: a switch
// asked for by that evidence is charged in full, unlike a switch asked for by
// silence alone (IDLE-SOCKET).
func (f *vaneFlow) markPathDead(now time.Time) {
	f.mu.Lock()
	f.pathDeadAt = now
	f.mu.Unlock()
}
