package outboundgroup

import (
	"fmt"
	"math"
	"sort"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	vaneTargetPreferenceTTL = 10 * time.Minute
	// vaneMinVerdictWindow keeps a verdict off a sub-second burst: a 200 ms
	// sample can report tens of Mbps from a few hundred kilobytes, and that
	// must not pin a preference.
	vaneMinVerdictWindow  = 3 * time.Second
	vaneTargetEvidenceTTL = 10 * time.Minute
	vaneTargetStateLimit  = 1024
	// vaneTargetPruneInterval bounds how often pruneTargetStateLocked scans
	// the four target tables (#257). The scan measured ~29µs at 64
	// entries/table and ~419µs at the 1024 cap (BenchmarkVanePruneTargetState,
	// sandbox CPU), several times the whole close settlement it rides on.
	// Read paths check expiry and lease currency themselves, so gated
	// reclamation changes no verdict. A table over vaneTargetStateLimit
	// bypasses the gate: the cap is a hard bound, not 1024 plus a second of
	// inserts.
	vaneTargetPruneInterval = time.Second
)

var vaneTargetFailureBackoff = [...]time.Duration{
	30 * time.Second,
	1 * time.Minute,
	2 * time.Minute,
	4 * time.Minute,
	8 * time.Minute,
	15 * time.Minute,
}

type vaneTargetKey struct {
	transport   vaneTransport
	targetScope string
	port        uint16
}

type vaneMemberLease struct {
	name     string
	identity string
	epoch    uint64
}

type vaneHandoffLease struct {
	id        uint64
	key       vaneTargetKey
	from      vaneMemberLease
	to        vaneMemberLease
	expiresAt time.Time
	updatedAt time.Time
	claimed   bool
	token     *vaneHandoffToken
	// weakTrigger: the commit rested the node only briefly. The first
	// reconnect that claims the lease confirms the stall and upgrades the rest.
	weakTrigger bool
}

type vaneTargetPreference struct {
	to        vaneMemberLease
	expiresAt time.Time
	updatedAt time.Time
}

type vaneTargetEvidenceKey struct {
	target vaneTargetKey
	member vaneMemberLease
}

type vaneTargetEvidence struct {
	bitsPerSecond float64
	observedAt    time.Time
	// degraded marks a window whose throughput was healthy but whose loss or
	// latency crossed its line: the node is bad for this target even though it
	// is fast. Readers must not treat it as admitting evidence.
	degraded bool
}

type vaneTargetFailureKey struct {
	target vaneTargetKey
	member vaneMemberLease
}

type vaneTargetFailureState struct {
	streak        uint8
	blockUntil    time.Time
	lastFailureAt time.Time
	// observation fields (round5 item 2): passive loss telemetry. It never
	// enters pick scoring or the blocked state: a record holding only these
	// fields keeps its zero streak/blockUntil/lastFailureAt, so it can never
	// act as a failure. Challenger selection does read it as a guard rail,
	// in both the race and the baseline (knownGood) path: lossDegraded and
	// stallFrequent exclude or park a race challenger (STEP3-001/002) and
	// drop a baseline candidate (TARGET-GUARDS in prepare).
	lossEMA             float64
	lossSamples         int64
	attemptCount        int64
	suspectedStallCount int64
	lastObservedAt      time.Time
	// §A (§12.3 step 1): the real-traffic throughput this (target, candidate)
	// pair last delivered, recorded at settlement. Record-only for now — no
	// selection path reads it; the read side is targetCapabilityLocked.
	capBPS     float64
	capAt      time.Time
	capSamples int64
}

// loss EMA weights early evidence more heavily and stabilizes the estimate
// as samples accumulate. The stall signature window and minimum attempt count
// are internal starting values. The Step 3 thresholds are deliberately fixed
// instead of tuned from shadow samples: the network is not stationary, so a
// number fitted to last week's samples is pseudo-precision. The real switching
// decision comes from live measurement (racing probes, target traffic
// evidence, the decaying loss EMA); these thresholds are only guard rails.
const (
	vaneLossAlphaBase    = 0.4
	vaneLossAlphaDecay   = 0.05
	vaneStallMinAge      = 10 * time.Second
	vaneStallMinAttempts = 5
	// Step 3 selection guard rails (STEP3-001 / STEP3-002): a healthy
	// path retransmits well under 1%, so 5% is already visibly bad for a stream,
	// and stalling one time in five is frequent enough to step aside.
	vaneLossDegradedThreshold  = 0.05
	vaneStallFrequentThreshold = 0.20
	// vaneStallCooldown is an independent cooldown source. It holds the same
	// value as vaneRacingNoWinnerCooldown but means something different, so it
	// is deliberately not reused from there.
	vaneStallCooldown = 30 * time.Second
)

// String renders the key for learning-state maps (round6 item 3). The format
// is internal to this package: persisted records carry the structured fields.
func (k vaneTargetKey) String() string {
	return fmt.Sprintf("%s|%s|%d", k.transport.String(), k.targetScope, k.port)
}

func (a *Vane) targetScopeForKey(target string, port uint16) (vaneTargetKey, bool) {
	key := a.targetScopeKey(target, port)
	if key.target == "" {
		return vaneTargetKey{}, false
	}
	return vaneTargetKey{
		transport:   vaneTransportTCP,
		targetScope: key.target,
		port:        port,
	}, true
}

// flowStateKeyForTarget keeps rescue preparation, reconnect selection and landing
// settlement in one scope. Hosts outside configured families still need a lease.
func (a *Vane) flowStateKeyForTarget(target string, port uint16) vaneTargetKey {
	if key, ok := a.targetScopeForKey(target, port); ok {
		return key
	}
	return vaneTargetKey{transport: vaneTransportTCP, targetScope: vaneHostScope(target), port: port}
}

// vaneStickyTTL is how long a host stays on one exit after a pick.
// It only spans the gap between two segments of the same stream: a player that
// rebuilds its connection while the buffer refills lands on the exit the host
// was already using. It is deliberately short — the pool must stay free to
// follow the fastest node as soon as the scores say so, and a node that goes
// bad has to lose the host on the next pick, not after a five minute wait.
const vaneStickyTTL = 60 * time.Second

// vaneStickySweepInterval bounds how often the write path sweeps expired
// sticky entries. The other prune points sit on reconnect paths, so without
// this the map grew with every distinct host ever dialed.
const vaneStickySweepInterval = time.Minute

// vaneStickyKeyFor builds the per-host stickiness key used when no family rule
// claims the host: every such TCP host gets its own 60s slot instead of sharing
// one with unrelated sites. Family hosts share their family's slot (stickyKeyFor).
func vaneStickyKeyFor(target string, port uint16) vaneTargetKey {
	return vaneTargetKey{transport: vaneTransportTCP, targetScope: vaneHostScope(target), port: port}
}

// stickyKeyFor scopes the sticky choice by the family rule set that claims the
// host, not by the host itself. A page and its CDN are different hostnames but
// the same service, and the user's rule set already says so: "GEOSITE,youtube"
// covers www.youtube.com and every rr*.googlevideo.com. Keying the sticky on
// the raw host gave each of them its own choice, so a switch could leave the
// page on one exit and the video on another — two IPs for one account.
func (a *Vane) stickyKeyFor(target string, port uint16) vaneTargetKey {
	if scopeKey := a.targetScopeKey(target, port); scopeKey.target != "" {
		return vaneTargetKey{transport: vaneTransportTCP, targetScope: scopeKey.target, port: port}
	}
	return vaneStickyKeyFor(target, port)
}

// stickyChoiceLocked reports the live sticky node for this host, if any.
// The caller must hold a.mu.
func (a *Vane) stickyChoiceLocked(target string, port uint16, now time.Time) (string, string, bool) {
	choice, ok := a.stickiness[a.stickyKeyFor(target, port)]
	if !ok || choice.name == "" || !choice.expiresAt.After(now) {
		return "", "", false
	}
	// STICKY-IDENTITY: return the identity the choice was made for. A provider
	// reload can reuse a name for a different endpoint, so the caller must not
	// pin by name alone.
	return choice.name, choice.identity, true
}

// rememberStickyLocked pins this host to name for vaneStickyTTL. The caller
// must hold a.mu.
func (a *Vane) rememberStickyLocked(target string, port uint16, name string, now time.Time) {
	if name == "" {
		return
	}
	// STICKY-SWEEP: entries live one TTL; sweep at most once per interval so
	// the per-pick write path never pays a full-map pass on every dial.
	if now.Sub(a.stickySweptAt) >= vaneStickySweepInterval {
		for key, choice := range a.stickiness {
			if !choice.expiresAt.After(now) {
				delete(a.stickiness, key)
			}
		}
		a.stickySweptAt = now
	}
	identity := ""
	if st := a.nodes[name]; st != nil {
		identity = st.identity
	}
	key := a.stickyKeyFor(target, port)
	choice := a.stickiness[key]
	if choice.name != name || choice.identity != identity || !choice.expiresAt.After(now) {
		// STICKY-RENEW: only a real change of exit renews a live window.
		// Renewing on every hit pinned the host forever — each new connection
		// pushed expiresAt out another 60s, so a slow node was never
		// re-evaluated. An EXPIRED window is different: when the same node
		// wins again after expiry, this pick is a fresh decision and must
		// start a fresh window. Without it the dead entry sat in the map
		// until the next sweep (up to vaneStickySweepInterval later) while
		// stickyChoiceLocked kept reporting no choice — a protection vacuum
		// of up to ~60s after every expiry the incumbent survived (#270
		// item 11).
		choice.expiresAt = now.Add(vaneStickyTTL)
	}
	choice.name = name
	choice.identity = identity
	a.stickiness[key] = choice
}

func (a *Vane) memberLeaseLocked(name, identity string) vaneMemberLease {
	lease := vaneMemberLease{name: name, identity: identity}
	if state := a.nodes[name]; state != nil && state.identity == identity {
		lease.epoch = state.epoch
	}
	return lease
}

func (a *Vane) memberLeaseCurrentLocked(lease vaneMemberLease) bool {
	if lease.name == "" || lease.identity == "" || a.nodeIdentities[lease.name] != lease.identity {
		return false
	}
	if lease.epoch == 0 {
		return true
	}
	state := a.nodes[lease.name]
	return state != nil && state.identity == lease.identity && state.epoch == lease.epoch
}

func (a *Vane) targetMemberBlockedLocked(key vaneTargetKey, member vaneMemberLease, now time.Time) (time.Time, bool) {
	state, ok := a.targetFailures[vaneTargetFailureKey{target: key, member: member}]
	if !ok || !state.blockUntil.After(now) {
		return time.Time{}, false
	}
	return state.blockUntil, true
}

func (a *Vane) recordTargetFailureLocked(key vaneTargetKey, member vaneMemberLease, now time.Time) vaneTargetFailureState {
	failureKey := vaneTargetFailureKey{target: key, member: member}
	state := a.targetFailures[failureKey]
	if state.streak < uint8(len(vaneTargetFailureBackoff)) {
		state.streak++
	}
	index := int(state.streak) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(vaneTargetFailureBackoff) {
		index = len(vaneTargetFailureBackoff) - 1
	}
	state.lastFailureAt = now
	state.blockUntil = now.Add(vaneTargetFailureBackoff[index])
	a.targetFailures[failureKey] = state
	return state
}

// vaneTargetFailureFresh is the age bound for per-target loss/stall
// evidence: the same 7-day window as the node profiles. A record older than
// that is expired evidence, not a reputation — it must be dropped at restore,
// ignored at seed, and pruned from the live map, so a (target, node) pair
// that was lossy weeks ago stops excluding the node forever.
func vaneTargetFailureFresh(now, at time.Time) bool {
	// A stamp in the future is the newest evidence there is, not the
	// oldest: clock skew (or a caller passing a later `now`, as tests do)
	// must not make fresh evidence look stale.
	return !at.IsZero() && !vaneTargetFailureStale(now, at)
}

// vaneTargetFailureStale is the negative of freshness with the same 7-day
// window. A zero stamp is NOT stale: an in-memory record created by a direct
// test/emergency path has no age yet, and treating it as expired would drop the
// first observation. Only a real past stamp older than the window is stale.
func vaneTargetFailureStale(now, at time.Time) bool {
	return !at.IsZero() && now.Sub(at) >= vaneProfileAgeReset
}

// clearTargetFailureLocked drops the live record and its learning mirror
// (#313 PR-E 39). Deleting only the live row left the persisted loss/stall
// verdict for seedStateFromLearning to resurrect on the next observation,
// undoing the improved verdict that cleared it. Caller holds a.mu and
// a.learning.mu.
func (a *Vane) clearTargetFailureLocked(key vaneTargetKey, member vaneMemberLease) {
	delete(a.targetFailures, vaneTargetFailureKey{target: key, member: member})
	a.learning.deleteTargetLocked(key.transport, key.targetScope, key.port, member.name, member.identity, a.clock.Now())
}

// feedLoss folds one cumulative loss sample into the EMA. The first sample
// becomes the estimate directly; later samples decay with the sample count so
// early evidence weighs more and the estimate stabilizes over time. Values
// clamp to [0, 1]; NaN and Inf are rejected as no-sample.
func (s *vaneTargetFailureState) feedLoss(sample float64, now time.Time) {
	if math.IsNaN(sample) || math.IsInf(sample, 0) {
		return
	}
	if sample < 0 {
		sample = 0
	} else if sample > 1 {
		sample = 1
	}
	if s.lossSamples == 0 {
		s.lossEMA = sample
	} else {
		alpha := vaneLossAlphaBase / (1 + vaneLossAlphaDecay*float64(s.lossSamples))
		s.lossEMA += alpha * (sample - s.lossEMA)
	}
	s.lossSamples = vaneSaturatingAddInt64(s.lossSamples, 1)
	s.lastObservedAt = now
}

// recordLoss folds one flow's cumulative loss observation into
// the flow's target record (round5 item 2). Observation only: the failure
// fields (streak, blockUntil, lastFailureAt) are never touched, so an
// observation record never blocks a member or changes its pick score. The
// challenger guard rails of both the race and the baseline path do read the
// EMA (lossDegraded) to keep a lossy node out of the challenger set. Small transfers
// stay out (a few kilobytes of loss ratio is noise), unsupported reads count
// as unsupported instead of fabricating a sample, and the recording runs
// regardless of the racing mode — the shadow data must not stop with it.
func (a *Vane) recordLoss(flow *vaneFlow, observation vaneConnectionCloseObservation, now time.Time) {
	if flow == nil || observation.TotalReadBytes < a.flow.minBytes {
		return
	}
	if !observation.LossSupported {
		a.diagnostics.record(vaneDiagnosticRecord{
			kind: "loss-unsupported", target: flow.target, bucket: flow.targetKey.target,
			port: flow.port, from: flow.candidate,
		})
		return
	}
	failureKey := vaneTargetFailureKey{
		target: flow.targetStateKey,
		member: vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch},
	}
	a.mu.Lock()
	state := a.targetFailures[failureKey]
	state = a.seedStateFromLearning(flow, state)
	state = a.discardStaleTargetEvidenceLocked(state, now)
	state.feedLoss(observation.LossRate, now)
	a.targetFailures[failureKey] = state
	a.pruneTargetStateLocked(now)
	// RELOAD-FENCE: the push below writes the shared learning store the
	// reload successor seeds from, so it needs the learning lock and a live
	// group — a retired group's late close observation must not pollute the
	// successor. The fence check and the write share this lock acquisition,
	// so the generation bump (which takes the same lock) cannot slip
	// between them. The group-local targetFailures update above is
	// unaffected: it is this group's own record, not shared state.
	snapshot := a.targetSnapshot(flow, state)
	a.learning.mu.Lock()
	if a.sharedStateWritableLocked() {
		a.learning.pushTargetLocked(snapshot, now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
	a.diagnostics.record(vaneDiagnosticRecord{
		kind: "loss-sample", target: flow.target, bucket: flow.targetKey.target,
		port: flow.port, from: flow.candidate,
	})
}

// vaneStallSignature reports the header-then-stall signature: the flow wrote
// payload, saw its first response, and then stayed silent until settlement —
// no byte read after the response snapshot and a quiet tail of at least
// vaneStallMinAge. A client that keeps reading (or gives up before the
// window) does not match. This is distinct from churn, which only recognizes
// short connections.
func vaneStallSignature(observation vaneConnectionCloseObservation, closedAt time.Time) bool {
	return observation.WrotePayload && observation.ResponseRecorded &&
		observation.TotalReadBytes == observation.ResponseBytes &&
		closedAt.Sub(observation.ResponseAt) >= vaneStallMinAge
}

// stallRate returns the suspected-stall ratio once at least
// vaneStallMinAttempts settled attempts exist; below that the ratio is
// meaningless and reads as zero. The clamp guards a future caller against
// suspected exceeding attempts (stalls are observed while the connection is
// alive, attempts only count at settlement).
func (s *vaneTargetFailureState) stallRate() float64 {
	if s.attemptCount < vaneStallMinAttempts {
		return 0
	}
	rate := float64(s.suspectedStallCount) / float64(s.attemptCount)
	if rate < 0 {
		return 0
	}
	if rate > 1 {
		return 1
	}
	return rate
}

// lossDegraded reports whether the smoothed retransmission ratio is bad enough
// to step away from this challenger. No extra sample floor: the EMA is already
// smoothed, and excluding the challenger is fail-safe — the flow simply stays
// where it is instead of moving to something worse.
func (s *vaneTargetFailureState) lossDegraded(now time.Time) bool {
	// AGE: a record older than the profile window is expired evidence; the read
	// path must not keep excluding a node on it (#306 P2-13).
	return s.lossSamples > 0 && s.lossEMA > vaneLossDegradedThreshold && !vaneTargetFailureStale(now, s.lastObservedAt)
}

// stallFrequent reports whether this challenger stalls often enough to be
// cooled down for a while. stallRate already applies the minimum-attempt
// floor, so no second gate is needed here.
func (s *vaneTargetFailureState) stallFrequent(now time.Time) bool {
	// AGE: same 7-day window as lossDegraded — stale stall counts stop parking a
	// member (#306 P2-13).
	return s.stallRate() > vaneStallFrequentThreshold && !vaneTargetFailureStale(now, s.lastObservedAt)
}

// recordStall counts one flow settlement (round5 item 3):
// AttemptCount always, SuspectedStallCount when the header-stall signature
// matched. Observation only, same record as the loss EMA, same racing-mode
// independence.
func (a *Vane) recordStall(flow *vaneFlow, observation vaneConnectionCloseObservation, now time.Time) {
	if flow == nil {
		return
	}
	stalled := vaneStallSignature(observation, now)
	failureKey := vaneTargetFailureKey{
		target: flow.targetStateKey,
		member: vaneMemberLease{name: flow.candidate, identity: flow.identity, epoch: flow.nodeEpoch},
	}
	a.mu.Lock()
	state := a.targetFailures[failureKey]
	state = a.seedStateFromLearning(flow, state)
	state = a.discardStaleTargetEvidenceLocked(state, now)
	state.attemptCount = vaneSaturatingAddInt64(state.attemptCount, 1)
	if stalled {
		state.suspectedStallCount = vaneSaturatingAddInt64(state.suspectedStallCount, 1)
	}
	state.lastObservedAt = now
	a.targetFailures[failureKey] = state
	a.pruneTargetStateLocked(now)
	// RELOAD-FENCE: same as recordLoss — the shared-store push is fenced
	// under the learning lock; the group-local update above is not.
	snapshot := a.targetSnapshot(flow, state)
	a.learning.mu.Lock()
	if a.sharedStateWritableLocked() {
		a.learning.pushTargetLocked(snapshot, now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
	a.diagnostics.record(vaneDiagnosticRecord{
		kind: "stall-attempt", target: flow.target, bucket: flow.targetKey.target,
		port: flow.port, from: flow.candidate,
		totalBytes: observation.TotalReadBytes, age: observation.Age,
	})
	if stalled {
		a.diagnostics.record(vaneDiagnosticRecord{
			kind: "stall-suspected", reason: "header-stall", target: flow.target,
			bucket: flow.targetKey.target, port: flow.port, from: flow.candidate,
		})
	}
}

// targetSnapshot renders the live record's telemetry for the learning
// mirror (round6 item 3). Only observation fields — never streak, blockUntil
// or lastFailureAt.
func (a *Vane) targetSnapshot(flow *vaneFlow, state vaneTargetFailureState) vanePersistedTarget {
	return vanePersistedTarget{
		Transport:           flow.targetStateKey.transport.String(),
		TargetScope:         flow.targetStateKey.targetScope,
		Port:                flow.targetStateKey.port,
		Candidate:           flow.candidate,
		Identity:            flow.identity,
		LossEMA:             state.lossEMA,
		LossSamples:         state.lossSamples,
		AttemptCount:        state.attemptCount,
		SuspectedStallCount: state.suspectedStallCount,
		LastObservedAt:      state.lastObservedAt,
	}
}

// discardStaleTargetEvidenceLocked drops the loss/stall counters of a record
// whose evidence aged past the 7-day window before new evidence is folded in
// (#306 P2-13). Without it the first fresh sample inherits a weeks-old count:
// feedLoss's decaying alpha keeps the old verdict, and the stall ratio keeps its
// attempts, so the node stays excluded on evidence nobody can see any more. A
// zero lastObservedAt is a brand-new record, not stale, so this is a no-op for
// it. Called with a.mu held.
func (a *Vane) discardStaleTargetEvidenceLocked(state vaneTargetFailureState, now time.Time) vaneTargetFailureState {
	if !vaneTargetFailureStale(now, state.lastObservedAt) {
		return state
	}
	state.lossEMA = 0
	state.lossSamples = 0
	state.attemptCount = 0
	state.suspectedStallCount = 0
	state.lastObservedAt = time.Time{}
	return state
}

// seedStateFromLearning starts a empty live record from the restored
// learning copy (round6 item 3). A record holding any data — even a single
// attempt — is never overwritten. Called with a.mu held.
func (a *Vane) seedStateFromLearning(flow *vaneFlow, state vaneTargetFailureState) vaneTargetFailureState {
	if state.lossSamples != 0 || state.attemptCount != 0 {
		return state
	}
	seed, ok := a.learning.seedTarget(
		flow.targetStateKey.transport,
		flow.targetStateKey.targetScope, flow.targetStateKey.port,
		flow.candidate, flow.identity,
	)
	if !ok {
		return state
	}
	// EXPIRE: a seed older than the node-profile window is expired evidence,
	// not a reputation. Seeding it would resurrect a weeks-old loss/stall
	// verdict with a full sample count, and feedLoss's decaying alpha would
	// then barely move it with fresh evidence.
	if !vaneTargetFailureFresh(a.clock.Now(), seed.LastObservedAt) {
		return state
	}
	state.lossEMA = seed.LossEMA
	state.lossSamples = seed.LossSamples
	state.attemptCount = seed.AttemptCount
	state.suspectedStallCount = seed.SuspectedStallCount
	state.lastObservedAt = seed.LastObservedAt
	return state
}

func (a *Vane) recordTargetEvidenceLocked(key vaneTargetKey, member vaneMemberLease, bitsPerSecond float64, degraded bool, now time.Time) {
	if bitsPerSecond <= 0 || math.IsNaN(bitsPerSecond) || math.IsInf(bitsPerSecond, 0) || !a.memberLeaseCurrentLocked(member) {
		return
	}
	a.targetEvidence[vaneTargetEvidenceKey{target: key, member: member}] = vaneTargetEvidence{
		bitsPerSecond: bitsPerSecond,
		observedAt:    now,
		degraded:      degraded,
	}
}

func (a *Vane) recordTargetEvidence(key vaneTargetKey, member vaneMemberLease, bitsPerSecond float64, degraded bool) {
	if bitsPerSecond <= 0 {
		return
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.recordTargetEvidenceLocked(key, member, bitsPerSecond, degraded, now)
	a.pruneTargetStateLocked(now)
	a.mu.Unlock()
}

func (a *Vane) targetEvidenceLocked(key vaneTargetKey, member vaneMemberLease, now time.Time) (float64, bool, bool) {
	record, ok := a.targetEvidence[vaneTargetEvidenceKey{target: key, member: member}]
	if !ok || record.observedAt.IsZero() || now.Sub(record.observedAt) > vaneTargetEvidenceTTL || !a.memberLeaseCurrentLocked(member) {
		return 0, false, false
	}
	return record.bitsPerSecond, true, record.degraded
}

// targetCapabilityLocked is the read side of the §12.3 per-target capability
// observation (§A): the real-traffic throughput this (target, candidate) pair
// last delivered at settlement. Expired means no evidence — never a downgrade
// to the node-level capability cache. Record-only in this batch; the second
// step (ranking per-target capability above the node-level cache) wires this
// into selection once shadow data justifies it.
func (a *Vane) targetCapabilityLocked(key vaneTargetKey, member vaneMemberLease, now time.Time) (float64, bool) {
	record, ok := a.targetFailures[vaneTargetFailureKey{target: key, member: member}]
	if !ok || record.capSamples == 0 || !vaneEvidenceFresh(record.capAt, now, vaneTargetEvidenceTTL) || !a.memberLeaseCurrentLocked(member) {
		return 0, false
	}
	return record.capBPS, true
}

func (a *Vane) takeTargetSelectionLocked(key vaneTargetKey, target string, candidates []vaneRankedProxy, allowCapped bool, now time.Time, claimHandoff bool) (C.Proxy, *vaneHandoffToken, string) {
	if a.switchMode != vaneSwitchLive {
		return nil, nil, ""
	}
	a.pruneHandoffsLocked(now)
	// IDLE-SOCKET: materialize any weak-handoff debt recorded by an expiry or
	// discard just above, so the old node is benched before this pick ranks
	// candidates. The production caller (pickInternalDecision) holds both a.mu
	// and a.learning.mu.
	a.applyWeakHandoffDebtsLocked()
	// Keep target memory across temporary health, RTT and cooldown exclusions.
	// The complete candidate snapshot distinguishes those from removed members.
	find := func(member vaneMemberLease) (C.Proxy, bool) {
		if !a.memberLeaseCurrentLocked(member) {
			return nil, false
		}
		for i := range candidates {
			candidate := &candidates[i]
			if candidate.name != member.name || candidate.identity != member.identity {
				continue
			}
			if _, blocked := a.targetMemberBlockedLocked(key, member, now); blocked {
				return nil, true
			}
			if !a.selectionCandidateUsableLocked(candidate, vaneTransportTCP, target, key.port, now, allowCapped, true) {
				return nil, true
			}
			return candidate.proxy, false
		}
		return nil, false
	}

	if lease, ok := a.targetHandoffs[key]; ok {
		if lease.expiresAt.After(now) {
			if proxy, transient := find(lease.to); proxy != nil {
				var token *vaneHandoffToken
				if claimHandoff && !lease.claimed && a.claimHandoffLocked(lease.token, now) {
					lease.claimed = true
					a.targetHandoffs[key] = lease
					token = lease.token
					if lease.weakTrigger && a.sharedStateWritableLocked() {
						// IDLE-SOCKET: the client did reconnect, so the stall was
						// real. Charge the rest the commit held back.
						a.coolNodeLocked(lease.from.name, now.Add(vaneSwitchAwayCooldown), true)
						lease.weakTrigger = false
						a.targetHandoffs[key] = lease
						// The full rest is paid now, so no later termination of this
						// handoff may charge it again.
						if pending := a.pendingHandoffLocked(lease.token); pending != nil {
							pending.weakCharged = true
						}
					}
				}
				return proxy, token, "handoff"
			} else if !transient {
				a.discardHandoffLocked(lease.token, "member-removed")
				delete(a.targetHandoffs, key)
			}
		} else {
			a.discardHandoffLocked(lease.token, "lease-expired")
			delete(a.targetHandoffs, key)
		}
	}
	if preference, ok := a.targetPreferences[key]; ok {
		if preference.expiresAt.After(now) {
			if proxy, transient := find(preference.to); proxy != nil {
				return proxy, nil, "preference"
			} else if !transient {
				delete(a.targetPreferences, key)
			}
		} else {
			delete(a.targetPreferences, key)
		}
	}
	return nil, nil, ""
}

func (a *Vane) commitTargetHandoff(plan vaneReconnectPlan) string {
	memberHealthy := false
	var challengerProxy C.Proxy
	proxies := a.GetProxies(false)
	for _, proxy := range proxies {
		if proxy.Name() == plan.challenger && vaneProxyPersistentIdentity(proxy) == plan.challengerIdentity && proxy.AliveForTestUrl(a.testURL) {
			memberHealthy = true
			challengerProxy = proxy
			break
		}
	}
	if !memberHealthy {
		return "challenger-unhealthy"
	}
	release, current := a.lockVaneIdentities(map[string]string{
		plan.current:    plan.identity,
		plan.challenger: plan.challengerIdentity,
	})
	if !current {
		return "stale-node-identity"
	}
	defer release()

	now := a.clock.Now()
	// CHAIN-01: capability evidence is read before a.mu; no path may hold
	// racingRuntime.mu together with a.mu (see snapshotFreshCapabilities).
	capSnapshot := a.snapshotFreshCapabilities(now)
	defer releaseVaneFreshCapabilities(capSnapshot)
	a.mu.Lock()
	a.learning.mu.Lock()
	defer func() {
		a.learning.mu.Unlock()
		a.mu.Unlock()
	}()
	if a.closed {
		return "group-closed"
	}
	if a.learningGeneration != a.learning.generation || plan.generation != a.learningGeneration {
		return "stale-generation"
	}
	currentState := a.nodes[plan.current]
	if currentState == nil || currentState.identity != plan.identity || currentState.epoch != plan.nodeEpoch {
		return "stale-node-identity"
	}
	challengerState := a.ensureProxyNodeLocked(challengerProxy, now)
	if challengerState == nil || challengerState.identity != plan.challengerIdentity {
		return "stale-node-identity"
	}
	if plan.challengerEpoch != 0 && challengerState.epoch != plan.challengerEpoch {
		return "stale-node-identity"
	}
	key := plan.targetStateKey
	if key.targetScope == "" {
		return "invalid-target"
	}
	a.pruneFlowStateLocked(now)
	a.pruneTargetStateLocked(now)
	// HASH-PIN: the flow-commit path must honor the same pin decision as
	// pick. Switching a pinned scope away from its pinned node is undone by
	// the next pick, so the family would cycle A→B→A every cooldown period.
	// Refuse before touching budget or cooldown; plans from prepare were
	// already refused there, but the race path commits without preparing.
	if a.hashPinnedCurrentLocked(plan.target, plan.port, plan.current, proxies, plan.metadata, now) {
		return "hash-pinned"
	}
	// LATENCY-CAP: same guard as commitReconnectDetailed. prepare waives the
	// cap only for a fully capped pool (capFallback); otherwise a challenger
	// still above the hard cap at commit is refused before any budget,
	// cooldown or hint.
	if !plan.capFallback && vaneLatencyHardCapped(a.vaneSnapshotForLocked(plan.challenger, plan.challengerIdentity, now)) {
		return "challenger-latency-capped"
	}
	if now.Sub(plan.preparedAt) > a.flow.hintTTL {
		return "plan-expired"
	}
	// §E: valve plans skip the observation window they are re-evaluating (no
	// valve plan reaches the target commit today, but the flag rides the shared
	// plan). LEDGER-BUDGET: the budget applies to every plan.
	if reason := a.ledgerThrottleReasonLocked(plan.targetKey, budgetKeyForTarget(plan.target, plan.port), plan.currentBPS < vaneStarvingBPS, plan.skipReconnectCooldown || plan.currentBPS < vaneStarvingBPS, now); reason != "" {
		return reason
	}
	to := vaneMemberLease{name: plan.challenger, identity: plan.challengerIdentity, epoch: challengerState.epoch}
	// RACE-01: the race (or the on+knownGood path) may have admitted this
	// challenger minutes ago. If the target itself has since produced fresh
	// evidence below the original bar, refuse before touching budget/cooldown.
	// RESCUE: same rule as the reconnect commit — demand gates the current flow,
	// not the challenger that rescues it.
	requiredBPS := plan.currentBPS * a.flow.challengerRatio
	if targetBPS, fresh, degraded := a.targetEvidenceLocked(key, to, now); fresh && (degraded || targetBPS < requiredBPS) {
		return "challenger-evidence-degraded"
	}
	// A capability-cache win carries no target-scoped evidence and is therefore
	// not vetoed here; that evidence priority is intentional, not a bug.
	if _, blocked := a.targetMemberBlockedLocked(key, to, now); blocked {
		return "candidate-cooldown"
	}
	dialKey := vaneCooldownKey{transport: vaneTransportTCP, target: plan.target, port: plan.port, candidate: plan.challenger, identity: plan.challengerIdentity}
	if a.cooldownUntilLocked(dialKey, now, false).After(now) {
		return "candidate-cooldown"
	}
	if a.nodeCoolingForIdentityLocked(plan.challenger, plan.challengerIdentity, now) {
		return "challenger-slow-cooldown"
	}
	// CHAIN-01: the challenger must still have fresh evidence above the close
	// bar across all tiers. A race winner below the 5 Mbps slow line is vetoed
	// on purpose (do not cut a flow to a node that is still slow); a
	// target-evidence winner passes through the target tier here.
	if reason := a.checkChallengerEvidenceLocked(plan, capSnapshot, now); reason != "" {
		return reason
	}
	from := vaneMemberLease{name: plan.current, identity: plan.identity, epoch: plan.nodeEpoch}
	// SWITCH-AWAY: the node we leave is not a candidate for five minutes on
	// every target, which is what makes A->B->A impossible. A weak trigger
	// rests it only for the reconnect window and takes no switch debt: an
	// idle socket must not bench a healthy node (IDLE-SOCKET).
	commitReason := ""
	if plan.weakTrigger {
		commitReason = "unconfirmed"
		a.coolNodeLocked(plan.current, now.Add(vaneWeakSwitchAwayCooldown), false)
	} else {
		a.coolNodeLocked(plan.current, now.Add(vaneSwitchAwayCooldown), true)
	}
	token := a.diagnostics.recordReconnectCommit(vaneDiagnosticRecord{
		kind:       "handoff-committed",
		reason:     commitReason,
		handoffID:  plan.raceID,
		leaseID:    vaneRaceLeaseID(plan.generation, plan.raceID),
		target:     plan.target,
		bucket:     plan.targetKey.target,
		port:       plan.port,
		from:       plan.current,
		to:         plan.challenger,
		bps:        plan.currentBPS,
		totalBytes: plan.totalBytes,
		age:        plan.age,
		lowWindows: plan.lowWindows,
	})
	if token == nil {
		// RACE-07: the handoff lease is also the reconnect target and the
		// settlement entry point, so a missing diagnostics token must not turn
		// into a failed commit. Synthesize the token locally instead; the same
		// environment condition is tolerated on the baseline path.
		token = &vaneHandoffToken{
			id:          plan.raceID,
			leaseID:     vaneRaceLeaseID(plan.generation, plan.raceID),
			target:      plan.target,
			bucket:      plan.targetKey.target,
			port:        plan.port,
			from:        plan.current,
			to:          plan.challenger,
			previousBPS: plan.currentBPS,
		}
	}
	token.targetKey = key
	token.fromLease = from
	token.toLease = to
	a.registerHandoffLocked(token, now.Add(vaneHandoffTTL), plan.weakTrigger)
	a.targetHandoffs[key] = vaneHandoffLease{
		id:          token.id,
		key:         key,
		from:        from,
		to:          to,
		expiresAt:   now.Add(vaneHandoffTTL),
		updatedAt:   now,
		token:       token,
		weakTrigger: plan.weakTrigger,
	}
	// The insert above is the one target-state write that never pruned
	// (#313 PR-E 38): at the cap it left targetHandoffs sitting at
	// limit+1 until some unrelated path pruned. Prune now; the over-cap
	// length opens the prune gate, and the new lease is the newest.
	a.pruneTargetStateLocked(now)
	a.noteSwitchLocked(plan.targetKey, budgetKeyForTarget(plan.target, plan.port), plan.challenger, now)
	// A new commit may have superseded a prior weak handoff for this target,
	// recording its old-node debt above; materialize it now while both locks
	// are held.
	a.applyWeakHandoffDebtsLocked()
	return ""
}

// vaneVerdictWindow uses the measured segment, not the connection lifetime.
// Observations without a segment duration are internal aggregate observations.
func vaneVerdictWindow(sample vaneThroughputObservation) time.Duration {
	if sample.Duration > 0 {
		return sample.Duration
	}
	return sample.Age
}

func (a *Vane) settleTargetHandoff(token *vaneHandoffToken, member vaneMemberLease, sample vaneThroughputObservation) bool {
	// Inconclusive windows must leave the lease available for the first real
	// verdict, just as observe retains its flow token until then.
	if token == nil || token.targetKey.targetScope == "" || sample.BitsPerSecond <= 0 ||
		sample.untrusted || sample.synthetic || vaneVerdictWindow(sample) < vaneMinVerdictWindow {
		return false
	}
	now := a.clock.Now()
	// RESCUE: a handoff counts as a gain when it beats the flow it replaced,
	// not when it already reaches demand.
	required := token.previousBPS * a.flow.challengerRatio
	// RESCUE-FLOOR: the settlement asks "did the landing beat the flow it
	// replaced", so its floor is the absolute rescue line (5M), not the
	// configured low line. Using the configured line here made a 6-9 Mbps
	// landing count as no-gain while the flow it replaced ran at 1 bps, and
	// no-gain cools that node for thirty minutes.
	if required < float64(vaneDefaultLowThroughputBPS) {
		required = float64(vaneDefaultLowThroughputBPS)
	}
	kind := "handoff-no-gain"
	a.mu.Lock()
	// RELOAD-FENCE: a no-gain verdict cools the node state shared with the
	// reload successor, so settlement takes the learning lock (a.mu ->
	// learning.mu, the pick order) and a retired group settles nothing.
	a.learning.mu.Lock()
	unlock := func() {
		a.learning.mu.Unlock()
		a.mu.Unlock()
	}
	if !a.sharedStateWritableLocked() {
		a.discardHandoffLocked(token, "stale-generation")
		unlock()
		return false
	}
	if a.claimedHandoffLocked(token, now) == nil || token.toLease != member {
		unlock()
		return false
	}
	if !a.takePendingHandoffLocked(token) {
		unlock()
		return false
	}
	// §A: read the existing capability sample count before the branch — an
	// improved verdict clears the failure record, and the count must survive.
	capKey := vaneTargetFailureKey{target: token.targetKey, member: member}
	capPrev := a.targetFailures[capKey]
	prevCapSamples := capPrev.capSamples
	// AGE (#306 P2-13 review): lastObservedAt below is about to be restamped, so
	// stale loss/stall evidence must be discarded first instead of riding along
	// with the fresh capability sample. A stale capability count also restarts.
	prevCapStale := vaneTargetFailureStale(now, capPrev.lastObservedAt)
	a.recordTargetEvidenceLocked(token.targetKey, member, sample.BitsPerSecond, false, now)
	// B.7: the verdict uses the same signal set as the low-window line. An
	// improved verdict pins a preference and keeps the reconnect cooldown, so a
	// node that is merely fast must not win one. The health signals are trusted
	// only once the first window has enough delivered bytes: a fresh socket's
	// cumulative retransmission ratio is noise, and no-gain writes a 30-minute
	// slow cooldown for the very node we just switched to.
	signalOK := sample.TotalBytes >= a.flow.minBytes && sample.Delivered
	improved := sample.BitsPerSecond >= required &&
		(!signalOK || !sample.LossSupported || sample.LossRate <= vaneDefaultHighLossRate) &&
		(!signalOK || !sample.LatencySupported || sample.Latency <= vaneDefaultHighLatency)
	if improved {
		a.targetPreferences[token.targetKey] = vaneTargetPreference{
			to: member, expiresAt: now.Add(vaneTargetPreferenceTTL), updatedAt: now,
		}
		a.clearTargetFailureLocked(token.targetKey, member)
		// LANDING-CLEAR: the switch landed well, so the verify marker that
		// penalizeSlowLanding arms must be dropped. Without this the marker
		// survived until the vaneVerifyPenaltyWindow expired, and any low
		// window in between cooled the node we had just proven fast for ten
		// minutes.
		a.clearLandingLocked(vaneFlowKey{target: token.targetKey.targetScope, port: token.targetKey.port}, member.name)
		kind = "handoff-improved"
	} else {
		// PREFERENCE-SCOPE: only drop the preference this member owns. The old
		// unconditional delete let one no-gain landing erase a preference another
		// member had already proven — the same asymmetry the improved and no-gain
		// clears fixed elsewhere in this file.
		if preference, ok := a.targetPreferences[token.targetKey]; ok && preference.to == member {
			delete(a.targetPreferences, token.targetKey)
		}
		ledgerKey := vaneFlowKey{target: token.targetKey.targetScope, port: token.targetKey.port}
		a.coolNodeLocked(member.name, now.Add(a.flow.slowCooldown), false)
		// §D / NO-GAIN-BUDGET: the handoff did not help, so this target may be
		// re-evaluated at once instead of waiting out the vaneSwitchThrottle
		// observation window. Only that window is lifted: count and windowFrom
		// stay, so the switch budget keeps counting (deleting the record used
		// to hand a thrashing target a fresh budget on every no-gain). The
		// verify marker for this member goes too - the slow cooldown above
		// already judged the landing, and a second penalty would only extend
		// it. The node cooldown keeps this same candidate out of the pool.
		if ledger, ok := a.ledger[ledgerKey]; ok {
			ledger.lastSwitch = time.Time{}
			a.ledger[ledgerKey] = ledger
		}
		a.clearLandingLocked(ledgerKey, member.name)
	}
	// §A: fold the settlement's real-traffic sample into the (target, member)
	// record — the per-target capability observation, record-only for now.
	// Written after the improved/no-gain branch because an improved verdict
	// clears the failure record first (the sample count was read above and is
	// carried over; the failure fields are not); small transfers stay out
	// (same minBytes gate as the sample path). The record is created
	// observation-only if it does not exist, which can never block (zero
	// streak/blockUntil), and lastObservedAt keeps the LRU eviction from
	// treating a cap-only record as the oldest.
	if sample.TotalBytes >= a.flow.minBytes {
		state := a.targetFailures[capKey]
		state = a.discardStaleTargetEvidenceLocked(state, now)
		if prevCapStale {
			prevCapSamples = 0
		}
		state.capBPS = sample.BitsPerSecond
		state.capAt = now
		state.capSamples = vaneSaturatingAddInt64(prevCapSamples, 1)
		state.lastObservedAt = now
		a.targetFailures[capKey] = state
	}
	a.pruneTargetStateLocked(now)
	unlock()
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:        kind,
		handoffID:   token.id,
		leaseID:     token.leaseID,
		target:      token.target,
		bucket:      token.bucket,
		port:        token.port,
		from:        token.from,
		to:          token.to,
		bps:         sample.BitsPerSecond,
		previousBPS: token.previousBPS,
		totalBytes:  sample.TotalBytes,
		age:         sample.Age,
	})
	return true
}

func (a *Vane) failTargetHandoff(token *vaneHandoffToken, reason string, hard bool) bool {
	now := a.clock.Now()
	a.mu.Lock()
	a.learning.mu.Lock()
	defer a.mu.Unlock()
	defer a.learning.mu.Unlock()
	if !a.sharedStateWritableLocked() {
		a.discardHandoffLocked(token, "stale-generation")
		return false
	}
	if a.claimedHandoffLocked(token, now) == nil || !a.takePendingHandoffLocked(token) {
		return false
	}
	if preference, ok := a.targetPreferences[token.targetKey]; ok && preference.to == token.toLease {
		delete(a.targetPreferences, token.targetKey)
	}
	if hard {
		a.recordTargetFailureLocked(token.targetKey, token.toLease, now)
	}
	a.pruneTargetStateLocked(now)
	a.recordHandoffOutcome(token, "handoff-failed", reason)
	return true
}

func (a *Vane) discardTargetHandoff(token *vaneHandoffToken) {
	a.mu.Lock()
	a.discardHandoffLocked(token, "discarded")
	a.mu.Unlock()
}

func (a *Vane) refreshTargetPreference(key vaneTargetKey, member vaneMemberLease, bitsPerSecond float64) {
	if a.switchMode != vaneSwitchLive || bitsPerSecond <= 0 {
		return
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.recordTargetEvidenceLocked(key, member, bitsPerSecond, false, now)
	// PREFERENCE-TTL (audit 2026-11-26): the verdict's ten minutes start at the
	// settlement and do not slide. Renewing on every fast window kept a
	// preference alive for as long as any flow in the family ran well, so one
	// optimistic verdict could pin a slow node for an unbounded stretch. The
	// window below only retires a preference whose node lost its lease; the
	// deadline itself is left alone so a bad landing genuinely ages out.
	if preference, ok := a.targetPreferences[key]; ok && preference.to == member && !a.memberLeaseCurrentLocked(member) {
		delete(a.targetPreferences, key)
	}
	a.pruneTargetStateLocked(now)
	a.mu.Unlock()
}

func (a *Vane) invalidateTargetPreference(key vaneTargetKey, member vaneMemberLease) {
	if a.switchMode != vaneSwitchLive {
		return
	}
	a.mu.Lock()
	if preference, ok := a.targetPreferences[key]; ok && preference.to == member {
		delete(a.targetPreferences, key)
	}
	a.mu.Unlock()
}

func (a *Vane) pruneTargetStateLocked(now time.Time) {
	// Time-gate the scan (#257), but treat a negative delta as "gate open":
	// a backward wall-clock jump (NTP correction) makes now.Sub(targetPrunedAt)
	// negative, which would otherwise starve the scan — and the trimTargetMap
	// capacity trim inside it — until the clock catches up. A table over the
	// cap also opens the gate, so the bound holds under insert bursts; the
	// length checks are O(1) and the scan itself re-trims to the cap.
	if d := now.Sub(a.targetPrunedAt); d >= 0 && d < vaneTargetPruneInterval &&
		len(a.targetHandoffs) <= vaneTargetStateLimit &&
		len(a.targetPreferences) <= vaneTargetStateLimit &&
		len(a.targetEvidence) <= vaneTargetStateLimit &&
		len(a.targetFailures) <= vaneTargetStateLimit {
		return
	}
	a.targetPrunedAt = now
	a.pruneHandoffsLocked(now)
	for key, lease := range a.targetHandoffs {
		if !lease.expiresAt.After(now) || !a.memberLeaseCurrentLocked(lease.to) || !a.memberLeaseCurrentLocked(lease.from) {
			a.discardHandoffLocked(lease.token, "stale-lease")
			delete(a.targetHandoffs, key)
		}
	}
	for key, preference := range a.targetPreferences {
		if !preference.expiresAt.After(now) || !a.memberLeaseCurrentLocked(preference.to) {
			delete(a.targetPreferences, key)
		}
	}
	for key, evidence := range a.targetEvidence {
		if evidence.observedAt.IsZero() || now.Sub(evidence.observedAt) > vaneTargetEvidenceTTL || !a.memberLeaseCurrentLocked(key.member) {
			delete(a.targetEvidence, key)
		}
	}
	for key := range a.targetFailures {
		if !a.memberLeaseCurrentLocked(key.member) {
			delete(a.targetFailures, key)
			continue
		}
		// EXPIRE: loss/stall evidence older than the node-profile window is
		// dropped, not kept. The freshest stamp decides: an observation-only
		// record ages on lastObservedAt, a failure record on lastFailureAt.
		// Expiry needs a date: a record with no stamp at all cannot be
		// shown to be old (live writers always stamp, so undated records
		// are hand-built), and a stamp in the future is the newest
		// evidence, not the oldest — neither is deleted here.
		value := a.targetFailures[key]
		freshest := value.lastObservedAt
		if value.lastFailureAt.After(freshest) {
			freshest = value.lastFailureAt
		}
		if !freshest.IsZero() && now.Sub(freshest) >= vaneProfileAgeReset {
			delete(a.targetFailures, key)
		}
	}
	trimTargetMap(a.targetHandoffs, vaneTargetStateLimit, func(value vaneHandoffLease) time.Time { return value.updatedAt })
	// Evicted leases cannot leave an outstanding measurement owner behind.
	a.pruneHandoffsLocked(now)
	trimTargetMap(a.targetPreferences, vaneTargetStateLimit, func(value vaneTargetPreference) time.Time { return value.updatedAt })
	if len(a.targetEvidence) > vaneTargetStateLimit {
		type entry struct {
			key     vaneTargetEvidenceKey
			time    time.Time
			keyText string
		}
		entries := make([]entry, 0, len(a.targetEvidence))
		for key, value := range a.targetEvidence {
			entries = append(entries, entry{key: key, time: value.observedAt, keyText: fmt.Sprint(key)})
		}
		sort.Slice(entries, func(i, j int) bool {
			if !entries[i].time.Equal(entries[j].time) {
				return entries[i].time.Before(entries[j].time)
			}
			return entries[i].keyText < entries[j].keyText
		})
		for i := 0; i < len(entries)-vaneTargetStateLimit; i++ {
			delete(a.targetEvidence, entries[i].key)
		}
	}
	if len(a.targetFailures) > vaneTargetStateLimit {
		type entry struct {
			key     vaneTargetFailureKey
			time    time.Time
			keyText string
		}
		entries := make([]entry, 0, len(a.targetFailures))
		for key, value := range a.targetFailures {
			// item 2 (round5), eviction-timestamp choice (b): observation
			// records evict by observation freshness, not first-out by their
			// zero lastFailureAt.
			trimTime := value.lastFailureAt
			if value.lastObservedAt.After(trimTime) {
				trimTime = value.lastObservedAt
			}
			entries = append(entries, entry{key: key, time: trimTime, keyText: fmt.Sprint(key)})
		}
		sort.Slice(entries, func(i, j int) bool {
			if !entries[i].time.Equal(entries[j].time) {
				return entries[i].time.Before(entries[j].time)
			}
			return entries[i].keyText < entries[j].keyText
		})
		for i := 0; i < len(entries)-vaneTargetStateLimit; i++ {
			delete(a.targetFailures, entries[i].key)
		}
	}
}

func trimTargetMap[K comparable, V any](values map[K]V, limit int, timestamp func(V) time.Time) {
	if len(values) <= limit {
		return
	}
	type entry struct {
		key     K
		time    time.Time
		keyText string
	}
	entries := make([]entry, 0, len(values))
	for key, value := range values {
		entries = append(entries, entry{key: key, time: timestamp(value), keyText: fmt.Sprint(key)})
	}
	// Equal timestamps must not leave the outcome to map iteration order:
	// the key text decides deterministically.
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].time.Equal(entries[j].time) {
			return entries[i].time.Before(entries[j].time)
		}
		return entries[i].keyText < entries[j].keyText
	})
	for i := 0; i < len(entries)-limit; i++ {
		delete(values, entries[i].key)
	}
}
