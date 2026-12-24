package outboundgroup

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

const (
	// 10-point scale: 0.5 here equals the old 0.05 cost margin.
	vaneDefaultSwitchMargin = 0.5
	vaneDefaultCooldown     = 30 * time.Second
	vaneDefaultStateTTL     = 24 * time.Hour
	vaneDefaultMaxStates    = 1024
	// vaneMaximumMaxStates bounds max-states (#313 PR-E 34/58, PR-F 76):
	// each state is a full node profile, and the 2 MiB payload cannot
	// persist more than a few thousand anyway. 16x the default leaves real
	// headroom while keeping a typo from parking unbounded profiles in
	// memory; 65536 was the looser alternate ceiling for the archive, but
	// the stricter profile bound is the one that actually protects a
	// small-memory router.
	vaneMaximumMaxStates     = 16384
	vaneDefaultMaxCooldowns  = 4096
	vaneMaximumConfigSeconds = int((365 * 24 * time.Hour) / time.Second)
)

type VaneOption struct {
	Families  []string `group:"families,omitempty"`
	HashRules []string `group:"hash-rules,omitempty"`
	// The numeric knobs below are pointers, not values: an explicit 0 is a
	// meaningful setting (switch on any improvement, no cooldown, retain
	// nothing, no demand floor, trigger off), and only an ABSENT key takes
	// the default. A plain zero value could not tell the two apart, so 0
	// silently became the default — the bug this fixes.
	SwitchMargin           *float64       `group:"switch-margin,omitempty"`
	TargetCooldown         *int           `group:"target-cooldown,omitempty"`
	StateTTL               *int           `group:"state-ttl,omitempty"`
	MaxStates              *int           `group:"max-states,omitempty"`
	Exploration            bool           `group:"exploration,omitempty"`
	ExplorationInterval    int            `group:"exploration-interval,omitempty"`
	GrayFailureObservation bool           `group:"gray-failure-observation,omitempty"`
	Reconnect              bool           `group:"reconnect,omitempty"`
	ReconnectDomains       []string       `group:"reconnect-domains,omitempty"`
	DemandBPS              *vaneBandwidth `group:"demand-bps,omitempty"`
	LowThroughputBPS       *vaneBandwidth `group:"low-throughput-bps,omitempty"`
	Vane                   *bool          `group:"vane,omitempty"`
	RacingURL              string         `group:"racing-url,omitempty"`
	// Remain collects every config key no VaneOption field consumed, so a
	// typo'd key can be rejected at construction instead of silently
	// running on defaults. It also catches the GroupCommonOption keys
	// (name, type, proxies, ...), which the parser filters out via
	// vaneKnownOptionKeys before rejecting.
	Remain map[string]any `group:",remain"`
}

type vaneTransport uint8

const (
	vaneTransportTCP vaneTransport = iota
	vaneTransportUDP
)

type vaneNodeState struct {
	name     string
	identity string
	epoch    uint64
	tcp      vaneMetrics
	udp      vaneMetrics
	// lastObservedAt is durable retention metadata. It is not selection
	// evidence and restoring it must never refresh the node's lifetime.
	lastObservedAt time.Time
	// B.3 cumulative TCP loss counters across every closed socket. The per
	// window ratio says "this flow is lossy now"; these say "this node is
	// lossy". Durable: a restart must not erase a node's reputation.
	cumulSent    uint64
	cumulRetrans uint64
	// cumulAt ages the pair out after vaneProfileAgeReset: a node that was
	// lossy weeks ago must not carry the label forever.
	cumulAt time.Time
	// C batch node profile counters. They are durable with a 7 day age reset:
	// a lifetime peak must not become a permanent label.
	successCount    uint64
	failureCount    uint64
	countersAt      time.Time
	maxDownloadRate float64
	maxRateAt       time.Time
	totalDuration   time.Duration
	durationCount   uint64
	downloadTotal   uint64
	totalsAt        time.Time
	// D batch: node-level RTT EMA fed by observed TCP throughput windows only
	// (a node that carried no observed flow keeps an invalid estimate, which
	// scores neutral).
	latencyMs      float64
	latencySamples uint64
	latencyAt      time.Time
	// switchAway counts how often a flow was switched away from this node
	// without it serving a full term (SWITCH-SCORE). Unlike cooldown, which
	// expires, this is a reputation that good service erodes.
	switchAway int
	// switchAwayAt is the debt's own stamp (#313 PR-E 28/85): the 7-day
	// window runs from the last switch away, not from lastObservedAt,
	// which ensure/observe restamp on every pick and would keep an old
	// debt alive for as long as the node is merely seen. Zero with a
	// positive debt is a legacy/hand-built row and falls back to
	// lastObservedAt until the next switch stamps it.
	switchAwayAt time.Time
	// cooldown is the single node-level penalty of the simplified kernel (v3).
	// It replaces slowCooldowns and the per-target reconnects: when a
	// flow is switched away from this node, the node rests for at least
	// vaneSwitchAwayCooldown, and longer once the debt grows.
	cooldown time.Time
}

// vaneProfileAgeReset is how long a profile counter stays meaningful. Older
// counters are dropped so an old peak cannot pin a node forever.
const vaneProfileAgeReset = 7 * 24 * time.Hour

// vaneCumulDecayTauSeconds is the time constant of the cumulative-loss decay.
// Seven days keeps the effective window the same order as vaneProfileAgeReset,
// which drops the pair outright once it expires.
const vaneCumulDecayTauSeconds = 7 * 24 * 3600

// vaneFutureStampTolerance absorbs small clock skew. A stamp further in the
// future than this is corrupt and the record is dropped; one inside the window
// is kept and booked as a ZERO elapsed interval. Every consumer must do the
// same: the decay layer never moves its origin backwards (see
// TestVaneMetricsDecayAndValidity/MET-03), and the profile/cumul restore and
// live paths keep the value with a zero interval instead of dropping it. The
// old zero-tolerance rule on those paths was wrong: a one-second rollback made
// a field read as missing, restore skipped it, and the next persist wrote the
// zero value back — silently losing a full 7-day window (#299).
const vaneFutureStampTolerance = 5 * time.Minute

// vaneFreshness reports whether a profile/cumul stamp is usable evidence at
// now: present, no further in the future than the clock-skew tolerance, and no
// older than the profile window. The live paths and the restore paths must use
// this one predicate — they disagreed before #299. The decay-layer restore
// gate checks the same tolerance (vaneFutureStampTolerance) without the age
// window: an old decay layer is harmless because it decays to nothing, but a
// far-future stamp would freeze it at full weight.
func vaneFreshness(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now.Add(vaneFutureStampTolerance)) && now.Sub(at) < vaneProfileAgeReset
}

// vaneEvidenceFresh is vaneFreshness with a caller-supplied TTL: a timestamped
// measurement is usable evidence at now only when it is present, no further in
// the future than the clock-skew tolerance, and no older than ttl. The future
// guard matters: a rolled-back or forged stamp would otherwise make
// now.Sub(at) negative and keep "fresh" forever (targetCapabilityLocked and the
// latency staleness check both used a bare now.Sub until #307 P2-7).
func vaneEvidenceFresh(at, now time.Time, ttl time.Duration) bool {
	return !at.IsZero() && !at.After(now.Add(vaneFutureStampTolerance)) && now.Sub(at) <= ttl
}

// vaneFutureStamped reports whether at is further in the future than the
// clock-skew tolerance. Freshness checks written as a bare now.Sub(at) < ttl
// read a far-future stamp as a negative age and keep it "fresh" until the
// wall clock catches up (#270 item 22: capability, liveness and paced
// verdicts all did this, while profile/cumul evidence already went through
// vaneFreshness). Callers with their own comparison shape add this guard
// instead of re-deriving the tolerance.
func vaneFutureStamped(at, now time.Time) bool {
	return at.After(now.Add(vaneFutureStampTolerance))
}

func (s *vaneNodeState) recordSample(now time.Time, success bool) {
	// AGE-RESET: counters stamped a full window ago are expired evidence,
	// exactly as restoreVaneProfile drops them. Folding a new sample onto
	// them would resurrect the old totals at full confidence instead of
	// starting fresh — the same restamping bug recordMaxRate already fixed
	// for the peak.
	if !s.profileFresh(now, s.countersAt) {
		s.successCount, s.failureCount = 0, 0
	}
	// The debt ages on its own stamp (#313 PR-E 28/85), independent of the
	// counters and of lastObservedAt restamps.
	s.expireSwitchAway(now)
	if success {
		s.successCount = vaneSaturatingAdd(s.successCount, 1)
		// SWITCH-SCORE: a node that serves pays its debt back one step at a
		// time, so a single bad minute does not label it forever.
		if s.switchAway > 0 {
			s.switchAway--
			if s.switchAway == 0 {
				s.switchAwayAt = time.Time{}
			}
		}
	} else {
		s.failureCount = vaneSaturatingAdd(s.failureCount, 1)
	}
	s.countersAt = now
}

// switchAwayOfLocked reports a node's switch-away debt (SWITCH-SCORE).
// Callers hold a.mu and a.learning.mu (pick's ranking loop holds both).
// The identity guard keeps the debt with the exact endpoint that earned it:
// when a provider reload swaps in a new endpoint under the same name, a.nodes
// may still hold the previous identity's state, and its debt must not count
// against the new endpoint (#258).
func (a *Vane) switchAwayOfLocked(name, identity string, now time.Time) int {
	state := a.nodes[name]
	if state == nil || state.identity != identity {
		// LEARNING-ONLY (#270 item 50): a restored node that has not served
		// this generation yet lives only in the learning store. A committing
		// pick binds it into a.nodes through the snapshot read, but a
		// read-only pick (Now/Unwrap/UI) must not mutate state, so it never
		// binds — and the tie-break read a debt of zero for exactly the
		// nodes whose metrics it could see through the learning fallback.
		// Read the same row the snapshot read would, under the same
		// stateTTL/future-stamp guards, without binding or deleting it.
		state = a.learning.nodes[vaneLearningNodeKey(name, identity)]
		if state == nil || state.identity != identity ||
			state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) ||
			now.Sub(state.lastObservedAt) >= a.stateTTL {
			return 0
		}
	}
	// AGE (#313 PR-E 28/85): the debt is reputation with a 7-day window from
	// its own stamp; lastObservedAt restamps must not renew it.
	return state.switchAwayDebt(now)
}

// switchAwayStamp is the instant the debt's age runs from: its own stamp, or
// lastObservedAt for a legacy row that predates the stamp.
func (s *vaneNodeState) switchAwayStamp() time.Time {
	if !s.switchAwayAt.IsZero() {
		return s.switchAwayAt
	}
	return s.lastObservedAt
}

// switchAwayDebt reads the debt without mutating: expired reads as zero.
func (s *vaneNodeState) switchAwayDebt(now time.Time) int {
	if s == nil || s.switchAway <= 0 {
		return 0
	}
	// An undated debt (no stamp, no lastObservedAt) cannot be shown old;
	// live writers always stamp, so this is a hand-built row only.
	if stamp := s.switchAwayStamp(); !stamp.IsZero() && !vaneFreshness(stamp, now) {
		return 0
	}
	return s.switchAway
}

// expireSwitchAway clears an expired debt in place before a writer restamps
// anything, so the stale strikes cannot ride along with fresh evidence.
func (s *vaneNodeState) expireSwitchAway(now time.Time) {
	if s != nil && s.switchAwayDebt(now) == 0 && s.switchAway > 0 {
		s.switchAway = 0
		s.switchAwayAt = time.Time{}
	}
}

func (s *vaneNodeState) recordMaxRate(now time.Time, bitsPerSecond float64) {
	if bitsPerSecond <= 0 || math.IsNaN(bitsPerSecond) || math.IsInf(bitsPerSecond, 0) {
		return
	}
	// MAX-RATE-AGE: the stamp belongs to the peak, not to the latest window.
	// Restamping it on every sample kept a one-off peak alive for as long as
	// the node carried traffic, so the 7-day reset never fired.
	if !s.profileFresh(now, s.maxRateAt) || bitsPerSecond > s.maxDownloadRate {
		s.maxDownloadRate = bitsPerSecond
		s.maxRateAt = now
	}
}

func (s *vaneNodeState) profileFresh(now time.Time, at time.Time) bool {
	// A stamp slightly in the future is skew, not a reason to drop the field:
	// see vaneFutureStampTolerance (#299).
	return vaneFreshness(at, now)
}

// vaneSaturatingAdd keeps a durable counter at or below
// vaneLearningMaximumCounter instead of wrapping uint64 on the increment after
// the ceiling. It is the live-path half of the same cap restore enforces.
func vaneSaturatingAdd(current, delta uint64) uint64 {
	return vaneSaturatingAddCapped(current, delta, vaneLearningMaximumCounter)
}

// vaneSaturatingAddCapped is vaneSaturatingAdd with an explicit ceiling, so a
// durable counter with a different bound (the download total) shares one
// implementation instead of repeating the comparison (#304).
func vaneSaturatingAddCapped(current, delta, maximum uint64) uint64 {
	if current >= maximum || delta >= maximum-current {
		return maximum
	}
	return current + delta
}

// vaneSaturatingAddInt64 is the signed flavour for the target telemetry
// counters (loss samples, attempts, suspected stalls), which restore rejects
// above the same ceiling: a MaxInt64 row seeded into live state would wrap
// negative on the next increment (#304).
func vaneSaturatingAddInt64(current, delta int64) int64 {
	maximum := int64(vaneLearningMaximumCounter)
	if current >= maximum || delta >= maximum-current {
		return maximum
	}
	return current + delta
}

// vaneLearningMaximumCounterInt is the shared counter ceiling in int form.
// 1<<40 is not representable as int on 32-bit builds (go vet: constant
// overflows int), where the effective counter ceiling is math.MaxInt (#304).
func vaneLearningMaximumCounterInt() int {
	ceiling := int64(vaneLearningMaximumCounter)
	if ceiling > int64(math.MaxInt) {
		return math.MaxInt
	}
	return int(ceiling)
}

// vaneCounterToInt narrows a durable int64 counter to the live int without the
// silent int64→int truncation a plain conversion causes on 32-bit builds. The
// restore already rejects counts above vaneLearningMaximumCounter; this only
// clamps the (positive) remainder to what int can hold on this GOARCH (#306
// P2-11).
func vaneCounterToInt(value int64) int {
	if value < 0 {
		return 0
	}
	if maximum := int64(vaneLearningMaximumCounterInt()); value > maximum {
		return int(maximum)
	}
	return int(value)
}

// vaneSaturatingAddInt is the int flavour for the node switch-away debt and the
// jitter sample count, which persist as int and are restored under the same
// ceiling (#304). On 32-bit builds the ceiling is math.MaxInt.
func vaneSaturatingAddInt(current, delta int) int {
	maximum := vaneLearningMaximumCounterInt()
	if current >= maximum || delta >= maximum-current {
		return maximum
	}
	return current + delta
}

// vaneMaximumTotalDuration caps the booked connection-duration total
// (#313 PR-E 57): 1e12 ms (~31 years) is the same ceiling restore enforces,
// far above any 7-day window's real total, and keeps the live accumulator
// and its persisted millisecond form far from int64 overflow.
const vaneMaximumTotalDuration = time.Duration(vaneLearningMaximumCounter) * time.Millisecond

func vaneSaturatingAddDuration(current, delta time.Duration) time.Duration {
	if delta <= 0 {
		return current
	}
	if current >= vaneMaximumTotalDuration || delta >= vaneMaximumTotalDuration-current {
		return vaneMaximumTotalDuration
	}
	return current + delta
}

// cumulLossRate is the node's decayed TCP retransmission ratio. ok is false
// when nothing was ever sent: no evidence, never "zero loss".
func (s *vaneNodeState) cumulLossRate(now time.Time) (float64, bool) {
	if s == nil || s.cumulSent == 0 || !s.profileFresh(now, s.cumulAt) {
		return 0, false
	}
	return math.Min(float64(s.cumulRetrans)/float64(s.cumulSent), 1), true
}

// vaneNodeControlState is generation-local policy state. None of these
// fields may survive a reload or appear in the durable learning payload.
type vaneNodeControlState struct {
	// identity is the incarnation the throughput sample below belongs to.
	// A provider can rebind a display name to a different endpoint while the
	// row survives (refreshNodeIdentities drops it only on the next pick), so
	// reads compare identity instead of trusting the name: the old endpoint's
	// fresh sample must not promote the new one to knownGood.
	identity            string
	recentTCPThroughput vaneRecentThroughput
	lastExplored        [vaneExplorationScopeCount]uint64
	lastSeen            time.Time
}

type vaneRecentThroughput struct {
	bitsPerSecond float64
	observedAt    time.Time
}

func (s *vaneNodeState) metrics(transport vaneTransport) *vaneMetrics {
	if transport == vaneTransportUDP {
		return &s.udp
	}
	return &s.tcp
}

func (s *vaneNodeState) snapshot(transport vaneTransport, now time.Time) vaneMetricsSnapshot {
	snapshot := s.tcp.snapshot(now)
	if transport == vaneTransportUDP {
		snapshot = s.udp.snapshot(now)
	}
	snapshot.loss = s.lossEstimate(now)
	snapshot.latency = s.latencyEstimate(now)
	// CAP-REHAB: age the latency evidence here, where the clock is known.
	// vaneLatencyHardCapped has no clock of its own and must not hold a node
	// capped on a spike that nothing can refresh.
	snapshot.latencyStale = !s.latencyAt.IsZero() && !vaneEvidenceFresh(s.latencyAt, now, vaneEvidenceMaxAge)
	snapshot.success = s.successEstimate(now)
	snapshot.maxRate = s.maxRateEstimate(now)
	snapshot.duration = s.durationEstimate(now)
	snapshot.downloadTotal = s.downloadTotalEstimate(now)
	return snapshot
}

// vaneCumulConfidenceBytes is the byte volume at which the cumulative loss
// ratio earns full confidence (#313 PR-E 37): the old 1000-segment scale at a
// typical 1460-byte MSS. The counters are bytes now (see vaneTCPStats), so
// the scale moves with the unit instead of saturating on the first socket.
const vaneCumulConfidenceBytes = 1000 * 1460

func (s *vaneNodeState) lossEstimate(now time.Time) vaneMetricEstimate {
	rate, ok := s.cumulLossRate(now)
	if !ok {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{
		value:      rate,
		evidence:   float64(s.cumulSent),
		confidence: vaneClamp(float64(s.cumulSent)/vaneCumulConfidenceBytes, 0, 1),
		valid:      true,
	}
}

// latencyEstimate is the node's throughput-window RTT (log milliseconds). Only
// flows feed it, so a node that was never a target scope stays invalid
// and scores the neutral missing cost instead of "zero latency".
func (s *vaneNodeState) latencyEstimate(now time.Time) vaneMetricEstimate {
	if !s.profileFresh(now, s.latencyAt) || s.latencySamples == 0 || s.latencyMs <= 0 {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{
		value:      math.Log(s.latencyMs),
		evidence:   float64(s.latencySamples),
		confidence: vaneClamp(float64(s.latencySamples)/10, 0, 1),
		valid:      true,
	}
}

func (s *vaneNodeState) successEstimate(now time.Time) vaneMetricEstimate {
	if !s.profileFresh(now, s.countersAt) {
		return vaneMetricEstimate{}
	}
	total := s.successCount + s.failureCount
	if total == 0 {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{
		value:      vaneClamp(float64(s.successCount)/float64(total), 0, 1),
		evidence:   float64(total),
		confidence: vaneClamp(float64(total)/10, 0, 1),
		valid:      true,
	}
}

func (s *vaneNodeState) maxRateEstimate(now time.Time) vaneMetricEstimate {
	if !s.profileFresh(now, s.maxRateAt) || s.maxDownloadRate <= 0 {
		return vaneMetricEstimate{}
	}
	// Same convention as the throughput dimension: the cost curve expects log BPS.
	return vaneMetricEstimate{value: math.Log(s.maxDownloadRate), evidence: 1, confidence: 1, valid: true}
}

func (s *vaneNodeState) durationEstimate(now time.Time) vaneMetricEstimate {
	if !s.profileFresh(now, s.totalsAt) || s.durationCount == 0 {
		return vaneMetricEstimate{}
	}
	average := float64(s.totalDuration) / float64(s.durationCount) / float64(time.Second)
	return vaneMetricEstimate{
		value:      average,
		evidence:   float64(s.durationCount),
		confidence: vaneClamp(float64(s.durationCount)/10, 0, 1),
		valid:      true,
	}
}

func (s *vaneNodeState) downloadTotalEstimate(now time.Time) vaneMetricEstimate {
	// DOWNLOAD-TOTAL-SMOOTH (#253): only zero bytes is "unmeasured". The old
	// 1 MiB gate made everything under 1 MiB fall back to the neutral missing
	// cost (5.0/10) and then jump to ~0.1/10 the instant a node crossed 1 MiB.
	// Any positive total now feeds the smooth vaneDownloadTotalCost curve, whose
	// low end equals the missing cost, so the transition across 1 MiB is
	// continuous and measuring a little can never rank a node below unmeasured.
	if !s.profileFresh(now, s.totalsAt) || s.downloadTotal == 0 {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{value: math.Log10(float64(s.downloadTotal)), evidence: 1, confidence: 1, valid: true}
}

type vaneAnchorKey struct {
	transport vaneTransport
}

// vaneAnchor is the transport's stable baseline exit. It records the
// incarnation (name + persistent identity), not just the name: a provider
// rebind that reuses the name for a different endpoint must not inherit
// the anchor — the new endpoint has not earned the baseline, exploration
// must not treat it as the stable choice, and its cooldown must not block
// the anchor from moving (#270 item 47). An empty identity is the
// identity-less convention used across the group (sticky, cooldowns): it
// matches by name alone.
type vaneAnchor struct {
	name     string
	identity string
}

// matches reports whether (name, identity) is the anchor's incarnation.
func (anchor vaneAnchor) matches(name, identity string) bool {
	return anchor.name == name && (anchor.identity == "" || anchor.identity == identity)
}

// vaneStickyChoice is the single per-target state of the simplified kernel
// (v3): one 60s stickiness so a burst of connections to the same host keeps
// one exit. Switch throttling lives in the ledger, not here.
type vaneStickyChoice struct {
	name      string
	identity  string
	expiresAt time.Time
}

type vaneCooldownKey struct {
	transport vaneTransport
	target    string
	port      uint16
	candidate string
	identity  string
}

type vaneRankedProxy struct {
	proxy C.Proxy
	vaneCandidateScore
	identity               string
	cooldownUntil          time.Time
	evidenceCoverageMicros int64
	parts                  vaneScoreParts
	hardCapped             bool
	healthy                bool
}

type vanePickDecision struct {
	proxy                    C.Proxy
	identity                 string
	nodeEpoch                uint64
	reportedAliveAtSelection bool
	handoff                  *vaneHandoffToken
	exploration              *vaneExplorationToken
	// fence reports why a pick could not serve live traffic: the group was
	// closed, or a reload superseded its learning generation. The UI pick
	// keeps reading proxy (EmptyFallback) from it, but a dial must fail with
	// the matching sentinel instead of falling through to the compatible
	// direct fallback (P2-14). vanePickNoFence means the decision is valid.
	fence vanePickFence
}

// vanePickFence distinguishes the two ways a reachable group can no longer
// serve a fresh connection, so the dial paths return the precise sentinel
// (errVaneClosed vs errVaneStaleGroup) instead of collapsing both into one.
type vanePickFence uint8

const (
	vanePickNoFence vanePickFence = iota
	vanePickClosedFence
	vanePickStaleFence
)

type Vane struct {
	*GroupBase

	disableUDP         bool
	testURL            string
	expectedStatus     string
	rules              []vaneFamilyRule
	hashRules          []vaneFamilyRule
	switchMargin       int64 // 10-point scale micro-units (2_000_000 == 2.0).
	targetCooldown     time.Duration
	stateTTL           time.Duration
	maxStates          int
	clock              vaneClock
	flow               vaneFlowConfig
	racing             vaneRacingConfig
	switchMode         vaneSwitchMode
	racingRuntime      vaneRacingRuntime
	exploration        vaneExplorationConfig
	explorationSince   time.Time
	diagnostics        *vaneDiagnostics
	gray               *vaneGrayObserver
	learning           *vaneLearningState
	learningGeneration uint64
	activationMu       sync.Mutex
	learningActivated  bool

	mu              sync.Mutex
	closed          bool
	nodes           map[string]*vaneNodeState
	stickiness      map[vaneTargetKey]vaneStickyChoice
	stickySweptAt   time.Time
	nodeControls    map[string]*vaneNodeControlState
	nodeIdentities  map[string]string
	anchors         map[vaneAnchorKey]vaneAnchor
	cooldowns       map[vaneCooldownKey]time.Time
	hints           map[vaneFlowKey]vaneHint
	ledger          map[vaneFlowKey]vaneSwitchLedger
	budget          map[vaneFlowKey]vaneSwitchBudget
	targetHandoffs  map[vaneTargetKey]vaneHandoffLease
	pendingHandoffs map[uint64]*vanePendingHandoff
	// weakHandoffDebts holds old-node incarnations whose weak commit terminated
	// without a confirming claim, so the full switch-away rest is still owed
	// (IDLE-SOCKET). The deletion paths run under heterogeneous lock contexts, so
	// the debt is only recorded under a.mu here and materialized later, under
	// a.mu + a.learning.mu, by applyWeakHandoffDebtsLocked. Guarded by a.mu.
	weakHandoffDebts  map[vaneWeakHandoffDebtKey]int
	targetPreferences map[vaneTargetKey]vaneTargetPreference
	targetEvidence    map[vaneTargetEvidenceKey]vaneTargetEvidence
	targetFailures    map[vaneTargetFailureKey]vaneTargetFailureState
	// targetPrunedAt time-gates pruneTargetStateLocked (#257): the scan is
	// O(table size) under a.mu on every settlement, so it runs at most once
	// per vaneTargetPruneInterval unless a table exceeds its cap. Guarded
	// by a.mu.
	targetPrunedAt time.Time
	// §E: the per-target valve throttle — a target re-runs its prepare at most
	// once per vaneValveThrottle, regardless of how many flows ask.
	// Guarded by a.mu.
	valveLastRun       map[vaneTargetKey]time.Time
	explorationScopes  [vaneExplorationScopeCount]vaneExplorationScopeState
	explorationOrdinal uint64

	churnMu sync.Mutex
	churn   map[vaneChurnKey]*vaneChurnState
	// churnPrunedAt throttles the O(n) churn table sweep (see pruneChurnLocked).
	churnPrunedAt time.Time

	// Per-node live flow counts are kept on their own lock —
	// the counter churns per connection while a.mu guards selection state.
	flowsMu     sync.Mutex
	activeFlows map[string]int
	// §2.4: the live flows (for the stall watchdog) and the once-guard
	// for its single ticker goroutine. Guarded by flowsMu; the goroutine
	// stops with racingRuntime.ctx on Close.
	flowSet      map[*vaneFlow]struct{}
	watchdogOnce sync.Once
	// watchdogMu guards watchdogDone: the tick goroutine's exit signal that
	// Close waits on (bounded) so a close leaves no residual tick (#268).
	watchdogMu   sync.Mutex
	watchdogDone chan struct{}
	// livenessThisTick counts the VERIFY-STALL handshakes of the current
	// watchdog tick. It is shared by the tick's worker pool, so it is an
	// atomic instead of a plain counter.
	livenessThisTick atomic.Int32
	// identityMu serializes refreshNodeIdentities installs. The pick path
	// re-reads the current pool under it, so a snapshot taken before a
	// provider reload can never install over the newer one. Lock order:
	// identityMu -> getProxiesMutex / a.mu; nothing takes it under a.mu.
	identityMu       sync.Mutex
	identitySnapshot []C.Proxy
	identityValues   []string
	identityCount    int
	// beforeDeliverHook, when set by tests, runs just before a dialed
	// connection is handed to the caller, so the close-during-delivery
	// window can be exercised deterministically. Nil in production.
	beforeDeliverHook func()
}

func NewVane(option GroupCommonOption, vaneOption VaneOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Vane, error) {
	if emptyFallback == nil {
		return nil, errors.New("empty fallback proxy not exist")
	}

	rules, err := parseVaneFamilyRules(vaneOption.Families)
	if err != nil {
		return nil, err
	}
	hashRules, err := parseVaneHashRules(vaneOption.HashRules)
	if err != nil {
		return nil, err
	}
	// Resolve geodata matchers here, not on the selection path: the first
	// GEOSITE/GEOIP match would otherwise parse the database while holding
	// a.mu+learning.mu (and the same for hash rules). The loader caches the
	// result, so this moves a one-off parse off the hot lock.
	prewarmVaneGeoRules(rules)
	prewarmVaneGeoRules(hashRules)

	switchMargin := vaneDefaultSwitchMargin
	if vaneOption.SwitchMargin != nil {
		switchMargin = *vaneOption.SwitchMargin
	}
	if switchMargin < 0 || switchMargin > 10 || math.IsNaN(switchMargin) {
		return nil, fmt.Errorf("switch-margin must be between 0 and 10")
	}

	targetCooldown, err := vaneDurationOption("target-cooldown", vaneOption.TargetCooldown, vaneDefaultCooldown)
	if err != nil {
		return nil, err
	}
	stateTTL, err := vaneDurationOption("state-ttl", vaneOption.StateTTL, vaneDefaultStateTTL)
	if err != nil {
		return nil, err
	}
	maxStates := vaneDefaultMaxStates
	if vaneOption.MaxStates != nil {
		maxStates = *vaneOption.MaxStates
	}
	if maxStates < 0 || maxStates > vaneMaximumMaxStates {
		return nil, fmt.Errorf("max-states must be between 0 and %d", vaneMaximumMaxStates)
	}
	exploration, err := newVaneExplorationConfig(vaneOption.Exploration, vaneOption.ExplorationInterval)
	if err != nil {
		return nil, err
	}
	flowCfg, err := newVaneFlowConfig(vaneOption)
	if err != nil {
		return nil, err
	}
	// reconnect-domains GEOSITE categories are matched inside the pick lock by
	// targetScopeKey; warm them here too, not only the family/hash rules (#254).
	prewarmVaneGeoSites(flowCfg.geoSites)
	racing, err := newVaneRacingConfig(vaneOption)
	if err != nil {
		return nil, err
	}
	group := newVaneWithClock(option, emptyFallback, providers, rules, switchMargin, targetCooldown, stateTTL, maxStates, vaneSystemClock{})
	group.hashRules = hashRules
	group.flow = flowCfg
	group.racing = racing
	group.switchMode = vaneSwitchModeFor(vaneOption)
	group.exploration = exploration
	group.gray = newVaneGrayObserver(vaneOption.GrayFailureObservation, group.clock, group.diagnostics)
	return group, nil
}

func newVaneWithClock(
	option GroupCommonOption,
	emptyFallback C.Proxy,
	providers []P.ProxyProvider,
	rules []vaneFamilyRule,
	switchMargin float64,
	targetCooldown time.Duration,
	stateTTL time.Duration,
	maxStates int,
	clock vaneClock,
) *Vane {
	if clock == nil {
		clock = vaneSystemClock{}
	}
	group := &Vane{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.Vane,
			Hidden:         option.Hidden,
			Icon:           option.Icon,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			EmptyFallback:  emptyFallback,
			Providers:      providers,
		}),
		disableUDP:        option.DisableUDP,
		testURL:           option.URL,
		expectedStatus:    option.ExpectedStatus,
		rules:             rules,
		switchMargin:      int64(switchMargin*1_000_000 + 0.5),
		targetCooldown:    targetCooldown,
		stateTTL:          stateTTL,
		maxStates:         maxStates,
		clock:             clock,
		flow:              defaultVaneFlowConfig(),
		racing:            vaneRacingConfig{},
		switchMode:        vaneSwitchLive,
		racingRuntime:     newVaneRacingRuntime(),
		explorationSince:  clock.Now().UTC(),
		diagnostics:       newVaneDiagnostics(option.Name, clock),
		anchors:           make(map[vaneAnchorKey]vaneAnchor),
		stickiness:        make(map[vaneTargetKey]vaneStickyChoice),
		cooldowns:         make(map[vaneCooldownKey]time.Time),
		hints:             make(map[vaneFlowKey]vaneHint),
		ledger:            make(map[vaneFlowKey]vaneSwitchLedger),
		budget:            make(map[vaneFlowKey]vaneSwitchBudget),
		targetHandoffs:    make(map[vaneTargetKey]vaneHandoffLease),
		targetPreferences: make(map[vaneTargetKey]vaneTargetPreference),
		targetEvidence:    make(map[vaneTargetEvidenceKey]vaneTargetEvidence),
		targetFailures:    make(map[vaneTargetFailureKey]vaneTargetFailureState),
		valveLastRun:      make(map[vaneTargetKey]time.Time),
		nodes:             make(map[string]*vaneNodeState),
		nodeControls:      make(map[string]*vaneNodeControlState),
		nodeIdentities:    make(map[string]string),
		churn:             make(map[vaneChurnKey]*vaneChurnState),
		activeFlows:       make(map[string]int),
		flowSet:           make(map[*vaneFlow]struct{}),
	}
	group.gray = newVaneGrayObserver(false, clock, group.diagnostics)
	group.racingRuntime.reprobeNextAt = clock.Now().Add(vaneReprobeInitialDelay)
	learning := newVaneLearningState(option.Name, clock, nil, stateTTL, maxStates)
	group.attachLearningState(learning, learning.generation)
	group.refreshNodeIdentities(group.GetProxies(false))
	return group
}

func (a *Vane) attachLearningState(learning *vaneLearningState, generation uint64) {
	if learning == nil {
		learning = newVaneLearningState(a.Name(), a.clock, nil, a.stateTTL, a.maxStates)
	}
	a.learning = learning
	a.learningGeneration = generation
}

type vaneLearningActivationEntry struct {
	group *Vane
	owner *vaneLearningState
}

type VaneLearningActivation struct {
	entries []vaneLearningActivationEntry
}

// PrepareVaneLearningStates performs persistence I/O before the tunnel
// publication lock is taken. It does not advance any active generation.
func PrepareVaneLearningStates(proxies map[string]C.Proxy) *VaneLearningActivation {
	batch := &VaneLearningActivation{}
	for _, proxy := range proxies {
		if vane, ok := proxy.Adapter().(*Vane); ok {
			vane.activationMu.Lock()
			activated := vane.learningActivated
			closed := vane.isClosed()
			vane.activationMu.Unlock()
			if !activated && !closed {
				owner := acquireVaneLearningState(vane.Name(), vane.clock, vane.stateTTL, vane.maxStates)
				batch.entries = append(batch.entries, vaneLearningActivationEntry{group: vane, owner: owner})
			}
		}
	}
	return batch
}

// Commit advances generations and attaches owners. Callers publish the proxy
// map under the same outer lock so routing cannot observe mismatched states.
func (b *VaneLearningActivation) Commit() {
	if b == nil {
		return
	}
	for _, entry := range b.entries {
		a := entry.group
		a.activationMu.Lock()
		// A group closed between Prepare and Commit must not be mounted:
		// activating would bump the shared learning generation and fence
		// the live successor group that already owns it, for a group that
		// will never serve. Close sets closed under activationMu, so this
		// check is serialized against it.
		if !a.learningActivated && !a.isClosed() {
			generation := activateVaneLearningState(entry.owner, a.stateTTL, a.maxStates)
			a.mu.Lock()
			a.attachLearningState(entry.owner, generation)
			a.learningActivated = true
			a.mu.Unlock()
		}
		a.activationMu.Unlock()
	}
}

// ActivateVaneLearningStates remains the direct activation entry point for
// tests and embedders that do not publish through tunnel.UpdateProxies.
func ActivateVaneLearningStates(proxies map[string]C.Proxy) {
	PrepareVaneLearningStates(proxies).Commit()
}

func vaneDurationOption(name string, seconds *int, fallback time.Duration) (time.Duration, error) {
	if seconds == nil {
		return fallback, nil
	}
	if *seconds < 0 {
		return 0, fmt.Errorf("%s must not be negative", name)
	}
	if *seconds > vaneMaximumConfigSeconds {
		return 0, fmt.Errorf("%s is too large", name)
	}
	return time.Duration(*seconds) * time.Second, nil
}

// errVaneClosed is returned when a dial arrives after the group was closed, so
// a stale reference cannot open a fresh connection through a dead group (#256).
var errVaneClosed = errors.New("vane group is closed")

// errVaneStaleGroup is returned when a dial reaches a group whose learning
// generation a reload already superseded, while the group itself is not yet
// closed (P2-14). Pick on such a group returns an empty decision whose proxy
// is the COMPATIBLE/compatible direct fallback; dialing it would leak a live
// connection straight out through the fallback and bypass the successor's
// routing. The dial paths therefore fence on the same generation predicate the
// pick/commit/settlement writers use and refuse with this error.
var errVaneStaleGroup = errors.New("vane group generation superseded")

// isClosed reports whether Close has run. a.mu is the only guard for a.closed.
// Both dial paths re-check it after the underlying dial returns: a Close that
// lands mid-dial must not hand out a live connection through a dead group
// (#256). Holding a.mu across the dial itself is not an option — the dial can
// block indefinitely, and Close needs a.mu to set the flag.
func (a *Vane) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// pickFenceLocked reports the fence reason while the caller holds a.mu then
// a.learning.mu — the order every writer uses, because learning.generation
// lives under the learning lock. Closed wins over stale so a close that also
// bumped the generation is reported as closed.
func (a *Vane) pickFenceLocked() vanePickFence {
	if a.closed {
		return vanePickClosedFence
	}
	if a.learningGeneration != a.learning.generation {
		return vanePickStaleFence
	}
	return vanePickNoFence
}

// pickFence reports the fence reason without the caller holding any lock. It
// is the same predicate as sharedStateWritableLocked, split into its two
// failure modes so a dial can tell errVaneClosed from errVaneStaleGroup.
func (a *Vane) pickFence() vanePickFence {
	a.mu.Lock()
	a.learning.mu.Lock()
	defer a.learning.mu.Unlock()
	defer a.mu.Unlock()
	return a.pickFenceLocked()
}

// dialDecisionFence returns the sentinel a dial path must fail with for a
// fenced pick decision. It also re-reads pickFence when the decision is the
// empty (EmptyFallback) one: emptyFenceDecision re-reads the fence after the
// pick locks are released, but a reload/close flip between that read (or the
// pick returning) and the dial consuming the decision is still not captured
// by decision.fence. The dial-side re-read narrows that window; only a flip
// between this read and the dial call itself remains. A live group's empty
// decision has no fence and still dials the fallback unchanged.
func (a *Vane) dialDecisionFence(decision vanePickDecision) error {
	switch decision.fence {
	case vanePickClosedFence:
		return errVaneClosed
	case vanePickStaleFence:
		return errVaneStaleGroup
	}
	if decision.proxy == a.EmptyFallback() {
		switch a.pickFence() {
		case vanePickClosedFence:
			return errVaneClosed
		case vanePickStaleFence:
			return errVaneStaleGroup
		}
	}
	return nil
}

// emptyDialPostFence re-checks the fence after an empty decision's dial
// returned a connection. dialDecisionFence's read ran before the dial; a
// reload/close that landed while the dial was in flight must not let the
// connection (or its post-dial bookkeeping) escape through a superseded or
// dead group. It returns the sentinel the caller must fail with, or nil when
// the group is still live or the decision was not the empty one.
func (a *Vane) emptyDialPostFence(decision vanePickDecision) error {
	if decision.proxy != a.EmptyFallback() {
		return nil
	}
	switch a.pickFence() {
	case vanePickClosedFence:
		return errVaneClosed
	case vanePickStaleFence:
		return errVaneStaleGroup
	}
	return nil
}

// emptyFenceDecision builds the EmptyFallback decision for a pick that has no
// usable candidate, tagging it with the current fence reason. Both the very
// early returns (disableUDP / empty member list, before the pick lock is
// taken) and the ranked-empty degrade (after the pick locks are released) can
// race a generation flip or close, so the fence is re-read here instead of
// yielding a plain empty decision a dial would happily turn into the direct
// fallback.
func (a *Vane) emptyFenceDecision() vanePickDecision {
	return vanePickDecision{proxy: a.EmptyFallback(), fence: a.pickFence()}
}

func (a *Vane) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	switch a.pickFence() {
	case vanePickClosedFence:
		return nil, errVaneClosed
	case vanePickStaleFence:
		return nil, errVaneStaleGroup
	}
	decision := a.pickDecision(ctx, metadata, vaneTransportTCP, true, true)
	if err := a.dialDecisionFence(decision); err != nil {
		return nil, err
	}
	proxy, handoff, exploration := decision.proxy, decision.handoff, decision.exploration
	identity, nodeEpoch := decision.identity, decision.nodeEpoch
	start := a.clock.Now()
	grayAttempt := a.gray.newAttempt(vaneGraySelection{
		candidate: decision.proxy.Name(), identity: identity, transport: vaneTransportTCP,
		reportedAliveAtSelect: decision.reportedAliveAtSelection,
	}, metadata)
	conn, err := proxy.DialContext(ctx, metadata)
	finished := a.clock.Now()
	if err == nil && a.isClosed() {
		// The group closed while this dial was in flight. The connection must
		// not escape through a dead group: settle the bookkeeping as neutral,
		// drop the connection, and report the close. Nothing below
		// may run — the post-dial observations would write shared learning
		// state for a dead group, and the wrapped conn would reach the caller.
		// (The handoff needs no action here: Close already cancelled every
		// handoff pending at close time, and pick's reload fence refuses to
		// claim a new one once closed, so decision.handoff is nil or already
		// cancelled on this path.)
		grayAttempt.settle("neutral")
		exploration.settle("exploration-neutral", "group-closed")
		if conn != nil {
			_ = conn.Close()
		}
		return nil, errVaneClosed
	}
	if err == nil {
		if postErr := a.emptyDialPostFence(decision); postErr != nil {
			// LINEARIZE-EMPTY: the empty decision's dial-side fence read ran
			// before the dial; a reload/close that landed in flight must not
			// leak the connection or its post-dial bookkeeping.
			grayAttempt.settle("neutral")
			exploration.settle("exploration-neutral", "empty-post-dial-fenced")
			if conn != nil {
				_ = conn.Close()
			}
			return nil, postErr
		}
	}
	if err != nil {
		neutral := vaneNeutralDialError(ctx, err)
		if neutral {
			grayAttempt.settle("neutral")
			exploration.settle("exploration-neutral", "dial-neutral")
		} else {
			grayAttempt.settle("failure")
			exploration.settle("exploration-failed", "dial-failed")
		}
		if handoff != nil && neutral {
			a.cancelHandoff(handoff, "dial-neutral")
		} else if handoff != nil && a.failTargetHandoff(handoff, "dial-failed", true) {
			a.diagnostics.record(vaneDiagnosticRecord{
				kind:        "handoff-dial-failed",
				reason:      "dial-failed",
				handoffID:   handoff.id,
				leaseID:     handoff.leaseID,
				target:      handoff.target,
				bucket:      handoff.bucket,
				port:        handoff.port,
				from:        handoff.from,
				to:          handoff.to,
				previousBPS: handoff.previousBPS,
			})
		}
		a.recordDialFailureEpoch(ctx, metadata, vaneTransportTCP, proxy, identity, nodeEpoch, err, finished)
		return nil, err
	}

	rawConn := conn
	deferredAvailability := N.NeedHandshake(conn)
	a.observeConnectEpochIdentity(proxy.Name(), identity, nodeEpoch, vaneTransportTCP, finished, vaneElapsed(start, finished))
	conn.AppendToChains(a)
	// P2-5 (#306): identity and nodeEpoch ride construction, so the flow is
	// never published to the stall watchdog with them zeroed and then written
	// lock-free. newVaneFlowWithIdentity sets both before trackFlow.
	activeFlow := newVaneFlowWithIdentity(a, proxy.Name(), metadata, identity, nodeEpoch, handoff)

	if deferredAvailability {
		conn = newFirstWriteVaneCallbackConn(conn, func(writeErr error) {
			now := a.clock.Now()
			if writeErr == nil {
				grayAttempt.settle("success")
				a.recordDialSuccessEpoch(metadata, vaneTransportTCP, proxy.Name(), identity, nodeEpoch, now)
				a.onDialSuccess()
				exploration.settle("exploration-succeeded", "first-write-succeeded")
				return
			}
			if activeFlow != nil && activeFlow.policyAborted() {
				grayAttempt.settle("neutral")
				exploration.settle("exploration-neutral", "policy-aborted")
				return
			}
			if vaneNeutralDialError(ctx, writeErr) {
				grayAttempt.settle("neutral")
				exploration.settle("exploration-neutral", "first-write-neutral")
				if activeFlow != nil {
					activeFlow.cancelHandoff("first-write-neutral")
				}
				return
			}
			if activeFlow != nil {
				activeFlow.failHandoff("first-write-failed")
			}
			exploration.settle("exploration-failed", "first-write-failed")
			grayAttempt.settle("failure")
			a.recordDialFailureEpoch(ctx, metadata, vaneTransportTCP, proxy, identity, nodeEpoch, writeErr, now)
		})
	} else {
		grayAttempt.settle("success")
		a.recordDialSuccessEpoch(metadata, vaneTransportTCP, proxy.Name(), identity, nodeEpoch, finished)
		a.onDialSuccess()
		exploration.settle("exploration-succeeded", "dial-succeeded")
	}

	var onWindow func(vaneThroughputObservation) vanePolicyAction
	if activeFlow != nil {
		onWindow = activeFlow.observe
	}
	var churnMetadata *C.Metadata
	if metadata != nil {
		churnMetadata = &C.Metadata{
			Type:    metadata.Type,
			Host:    metadata.RuleHost(),
			DstIP:   metadata.DstIP,
			DstPort: metadata.DstPort,
			NetWork: metadata.NetWork,
		}
	}
	controlled := newVaneControlledConnWithNative(conn, a.clock,
		func(elapsed time.Duration) {
			now := a.clock.Now()
			a.observeResponseEpochIdentity(proxy.Name(), identity, nodeEpoch, vaneTransportTCP, now, elapsed)
		},
		func(bitsPerSecond float64) {
			a.observeThroughputEpochIdentity(proxy.Name(), identity, nodeEpoch, vaneTransportTCP, a.clock.Now(), bitsPerSecond)
		},
		onWindow,
		func(observation vaneConnectionCloseObservation) {
			a.observeChurnClose(proxy.Name(), identity, churnMetadata, observation)
			a.gray.recordClose(vaneGraySelection{
				candidate: proxy.Name(), identity: identity, transport: vaneTransportTCP,
				reportedAliveAtSelect: decision.reportedAliveAtSelection,
			}, churnMetadata, observation)
			// B.3: fold this socket's raw segment counters into the node's
			// lifetime loss ratio. Unsupported reads book nothing.
			a.recordCumulativeLossIdentity(proxy.Name(), identity, nodeEpoch, observation)
			a.recordCloseProfileIdentity(proxy.Name(), identity, nodeEpoch, observation)
			if activeFlow != nil {
				activeFlow.settleHandoffOnClose(observation)
				// Passive loss and stall telemetry ride on
				// flow settlement regardless of the racing mode.
				now := a.clock.Now()
				a.recordLoss(activeFlow, observation, now)
				a.recordStall(activeFlow, observation, now)
				// Release the flow's per-node count once.
				activeFlow.releaseActiveFlowCount()
			}
		},
		func() {
			if activeFlow != nil {
				activeFlow.markClosed()
			}
		})
	if observed, ok := controlled.(*vaneObservedConn); ok {
		if a.switchMode == vaneSwitchLive {
			observed.enableDirectPolicy()
		}
		// Dry-run also observes undelivered windows; observe returns no action.
		if a.switchMode == vaneSwitchObserve {
			observed.enableShadowObserve()
		}
		if activeFlow != nil {
			activeFlow.setPolicySubmitter(observed.submitPolicyAction)
			activeFlow.setBacklogFunc(observed.pendingBacklog)
			// LAST-READ: the watchdog ages a silent window on the last byte
			// that arrived, not on the last qualified sample.
			activeFlow.setLastReadFunc(observed.lastReadStats)
			// §E: the switched-to flow counts empty windows on its own
			// connection; other connections on the same hint never arm it.
			observed.setOnEmptyWindow(activeFlow.noteEmptyWindow)
		}
	}
	if a.beforeDeliverHook != nil {
		a.beforeDeliverHook()
	}
	if a.isClosed() {
		// The group closed during post-dial bookkeeping, after the
		// mid-dial check. This final check is the delivery linearization
		// point: a Close after it races a delivered connection (which
		// stays usable, as in-flight connections always have), a Close
		// before it must not hand out a connection through a dead group
		// with a flow registered on a stopped watchdog. Close the raw
		// conn directly so no close observation is booked for a
		// connection that was never delivered.
		if activeFlow != nil {
			activeFlow.markClosed()
			activeFlow.cancelHandoff("group-closed")
			activeFlow.releaseActiveFlowCount()
		}
		if rawConn != nil {
			_ = rawConn.Close()
		}
		return nil, errVaneClosed
	}
	return controlled, nil
}

func (a *Vane) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	// Same closed gate as DialContext (#256): UDP had none, so a stale group
	// reference could open a fresh packet conn through a dead group.
	switch a.pickFence() {
	case vanePickClosedFence:
		return nil, errVaneClosed
	case vanePickStaleFence:
		return nil, errVaneStaleGroup
	}
	decision := a.pickDecision(ctx, metadata, vaneTransportUDP, true, true)
	if err := a.dialDecisionFence(decision); err != nil {
		return nil, err
	}
	proxy, exploration := decision.proxy, decision.exploration
	identity, nodeEpoch := decision.identity, decision.nodeEpoch
	start := a.clock.Now()
	grayAttempt := a.gray.newAttempt(vaneGraySelection{
		candidate: decision.proxy.Name(), identity: identity, transport: vaneTransportUDP,
		reportedAliveAtSelect: decision.reportedAliveAtSelection,
	}, metadata)
	packetConn, err := proxy.ListenPacketContext(ctx, metadata)
	finished := a.clock.Now()
	if err == nil && a.isClosed() {
		// Same mid-listen Close race as DialContext: drop the packet conn
		// instead of handing it out through a dead group (#256).
		grayAttempt.settle("neutral")
		exploration.settle("exploration-neutral", "group-closed")
		if packetConn != nil {
			_ = packetConn.Close()
		}
		return nil, errVaneClosed
	}
	if err == nil {
		if postErr := a.emptyDialPostFence(decision); postErr != nil {
			// Same mid-listen reload/close race as DialContext: an empty
			// decision must not hand out a packet conn after its fence flipped.
			grayAttempt.settle("neutral")
			exploration.settle("exploration-neutral", "empty-post-dial-fenced")
			if packetConn != nil {
				_ = packetConn.Close()
			}
			return nil, postErr
		}
	}
	if err != nil {
		neutral := vaneNeutralDialError(ctx, err)
		if neutral {
			grayAttempt.settle("neutral")
			exploration.settle("exploration-neutral", "listen-neutral")
		} else {
			grayAttempt.settle("failure")
			exploration.settle("exploration-failed", "listen-failed")
		}
		a.recordDialFailureEpoch(ctx, metadata, vaneTransportUDP, proxy, identity, nodeEpoch, err, finished)
		return nil, err
	}

	a.observeConnectEpochIdentity(proxy.Name(), identity, nodeEpoch, vaneTransportUDP, finished, vaneElapsed(start, finished))
	packetConn.AppendToChains(a)
	if a.beforeDeliverHook != nil {
		a.beforeDeliverHook()
	}
	if a.isClosed() {
		// Same delivery linearization point as DialContext.
		if packetConn != nil {
			_ = packetConn.Close()
		}
		return nil, errVaneClosed
	}
	return newFirstPacketWriteVaneCallbackConn(packetConn, func(writeErr error) {
		now := a.clock.Now()
		if writeErr == nil {
			grayAttempt.settle("success")
			a.recordDialSuccessEpoch(metadata, vaneTransportUDP, proxy.Name(), identity, nodeEpoch, now)
			a.onDialSuccess()
			exploration.settle("exploration-succeeded", "first-packet-succeeded")
			return
		}
		if vaneNeutralDialError(ctx, writeErr) {
			grayAttempt.settle("neutral")
			exploration.settle("exploration-neutral", "first-packet-neutral")
		} else {
			grayAttempt.settle("failure")
			exploration.settle("exploration-failed", "first-packet-failed")
		}
		a.recordDialFailureEpoch(ctx, metadata, vaneTransportUDP, proxy, identity, nodeEpoch, writeErr, now)
	}), nil
}

// displayProxy is the cheap read-only view behind Now/Unwrap/MarshalJSON.
// Those callers run per connection (the tunnel unwraps under its config
// read lock while matching rules) and per API listing, so they must not run
// the full ranking pick: that took a.mu + learning.mu, snapshotted every
// candidate's evidence and geo-matched the target, all while blocking a
// config reload behind the tunnel lock. The anchor is the node selection
// last committed to for the transport, which is what "now" means for the
// other group types; before any pick, or when the anchor left the pool or
// died, the first live compatible member stands in. The real dial path
// still ranks in full.
func (a *Vane) displayProxy(transport vaneTransport, touch bool) C.Proxy {
	if transport == vaneTransportUDP && a.disableUDP {
		return a.EmptyFallback()
	}
	proxies := a.GetProxies(touch)
	if len(proxies) == 0 {
		return a.EmptyFallback()
	}
	a.mu.Lock()
	anchorName := a.anchors[vaneAnchorKey{transport: transport}].name
	a.mu.Unlock()
	var firstCompatible, firstAlive C.Proxy
	for _, proxy := range proxies {
		if transport == vaneTransportUDP && !proxy.SupportUDP() {
			continue
		}
		if firstCompatible == nil {
			firstCompatible = proxy
		}
		if proxy.AliveForTestUrl(a.testURL) {
			if firstAlive == nil {
				firstAlive = proxy
			}
			if proxy.Name() == anchorName {
				return proxy
			}
		}
	}
	if firstAlive != nil {
		return firstAlive
	}
	if firstCompatible != nil {
		return firstCompatible
	}
	return a.EmptyFallback()
}

func (a *Vane) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	transport := vaneTransportTCP
	if metadata != nil && metadata.NetWork == C.UDP {
		transport = vaneTransportUDP
	}
	// Unwrap is used by rule and protocol inspection. It must not mutate
	// anchors, evidence, cooldowns or candidate freshness, and it runs
	// under the tunnel config read lock: the cheap display view only.
	return a.displayProxy(transport, touch)
}

func (a *Vane) Now() string {
	return a.displayProxy(vaneTransportTCP, false).Name()
}

func (a *Vane) SupportUDP() bool {
	if a.disableUDP {
		return false
	}
	for _, proxy := range a.GetProxies(false) {
		if proxy.SupportUDP() {
			return true
		}
	}
	return false
}

func (a *Vane) IsL3Protocol(metadata *C.Metadata) bool {
	transport := vaneTransportTCP
	if metadata != nil && metadata.NetWork == C.UDP {
		transport = vaneTransportUDP
	}
	if transport == vaneTransportUDP && a.disableUDP {
		return a.EmptyFallback().IsL3Protocol(metadata)
	}
	// Selection is dynamic, so any compatible member may carry the dial:
	// answering from one ranked pick was both expensive and racy. The DNS
	// caller only needs the conservative answer.
	for _, proxy := range a.GetProxies(false) {
		if transport == vaneTransportUDP && !proxy.SupportUDP() {
			continue
		}
		if proxy.IsL3Protocol(metadata) {
			return true
		}
	}
	return false
}

func (a *Vane) MarshalJSON() ([]byte, error) {
	all := make([]string, 0)
	for _, proxy := range a.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           a.Type().String(),
		"now":            a.Now(),
		"all":            all,
		"testUrl":        a.testURL,
		"expectedStatus": a.expectedStatus,
		"hidden":         a.Hidden(),
		"icon":           a.Icon(),
		"emptyFallback":  a.EmptyFallback().Name(),
	})
}

// VaneDiagnostics builds the API payload: the atomically published counters
// plus live Config and Runtime. The runtime half is stitched across a.mu +
// learning.mu, flowsMu, racingRuntime.mu, churnMu and the gray lock, so it is
// best-effort, not atomic — one read instant (now, captured before the
// counters load) judges every expiry, and RuntimeAt records it. Counters are
// as of UpdatedAt; Config and Runtime are as of RuntimeAt.
func (a *Vane) VaneDiagnostics() VaneDiagnosticsSnapshot {
	now := a.clock.Now()
	snapshot := a.diagnostics.snapshot()
	snapshot.Runtime.RuntimeAt = now
	racingURL := vaneRacingURLForDiagnostics(a.racing.url)
	// JSON shape: empty collections render as []/{} , never null, so a
	// reader needs no null case per field.
	if snapshot.Suppressions == nil {
		snapshot.Suppressions = make(map[string]uint64)
	}
	if snapshot.Rejections == nil {
		snapshot.Rejections = make(map[string]uint64)
	}
	if snapshot.ChurnSuppressions == nil {
		snapshot.ChurnSuppressions = make(map[string]uint64)
	}
	if snapshot.Counters.ProbeInvalidReasons == nil {
		snapshot.Counters.ProbeInvalidReasons = make(map[string]uint64)
	}
	snapshot.Runtime.ActiveFlows = make(map[string]int)
	snapshot.Runtime.ThroughputProfiles = make(map[string]VaneDiagnosticThroughputProfile)
	snapshot.Distributions = make(map[string]VaneDiagnosticDistribution)
	snapshot.Config = VaneDiagnosticConfig{
		FlowEnabled:                   a.flow.enabled,
		FlowDomains:                   append([]string{}, a.flow.domains...),
		SwitchMargin:                  float64(a.switchMargin) / 1_000_000,
		TargetCooldownMS:              a.targetCooldown.Milliseconds(),
		StateTTLMS:                    a.stateTTL.Milliseconds(),
		MaxStates:                     a.maxStates,
		DisableUDP:                    a.disableUDP,
		Families:                      vaneRenderRules(a.rules),
		HashRules:                     vaneRenderRules(a.hashRules),
		FlowRuleSets:                  append([]string{}, a.flow.ruleSets...),
		FlowGeoSites:                  append([]string{}, a.flow.geoSites...),
		LowThroughputBPS:              a.flow.lowThroughputBPS,
		LowWindows:                    a.flow.lowWindows,
		MaxLowWindows:                 a.flow.maxLowWindows,
		MinAgeMS:                      a.flow.minAge.Milliseconds(),
		MinBytes:                      a.flow.minBytes,
		DemandBPS:                     a.flow.demandBPS,
		BufferGuardMS:                 a.flow.bufferGuard.Milliseconds(),
		ReconnectCooldownMS:           a.flow.reconnectCooldown.Milliseconds(),
		SlowCooldownMS:                a.flow.slowCooldown.Milliseconds(),
		HintTTLMS:                     a.flow.hintTTL.Milliseconds(),
		HandoffTTLMS:                  vaneHandoffTTL.Milliseconds(),
		ReconnectBudget:               a.flow.budgetMax,
		BudgetWindowMS:                a.flow.budgetWindow.Milliseconds(),
		ChurnShadowEnabled:            true,
		ChurnWindowMS:                 vaneChurnWindow.Milliseconds(),
		ChurnLimit:                    vaneChurnLimit,
		ChurnMaxBytes:                 vaneChurnMaxDownloadBytes,
		ChurnMaxAgeMS:                 vaneChurnMaxLifetime.Milliseconds(),
		ExplorationEnabled:            a.exploration.enabled,
		ExplorationInterval:           int(a.exploration.interval),
		GrayFailureObservationEnabled: a.gray.isEnabled(),
		SwitchMode:                    a.switchMode.String(),
		RacingURL:                     racingURL,
		RacingBudgetBytesHour:         a.racing.budgetBytesHour,
	}

	a.mu.Lock()
	// Reload generations share canonical node profiles and cooldowns.
	a.learning.mu.Lock()
	snapshot.Runtime.Closed = a.closed
	snapshot.Runtime.LearningGeneration = a.learningGeneration
	for _, hint := range a.hints {
		if hint.expiresAt.After(now) {
			snapshot.Runtime.ActiveHints++
		}
	}
	// SWITCH-LEDGER: one live budget per host that has switched. The window is
	// the configured one, the same pruneFlowStateLocked applies.
	_, budgetWindow := a.ledgerBudgetLocked()
	for _, budget := range a.budget {
		if !budget.windowFrom.IsZero() && now.Sub(budget.windowFrom) < budgetWindow {
			snapshot.Runtime.ActiveBudgets++
		}
	}
	for _, state := range a.nodes {
		if state != nil && state.cooldown.After(now) {
			snapshot.Runtime.ActiveSlowCooldowns++
		}
	}
	for _, lease := range a.targetHandoffs {
		if lease.expiresAt.After(now) {
			snapshot.Runtime.ActiveHandoffLeases++
		}
	}
	for _, preference := range a.targetPreferences {
		if preference.expiresAt.After(now) {
			snapshot.Runtime.ActiveTargetPreferences++
		}
	}
	for key, failure := range a.targetFailures {
		// Runtime tallies judge the same freshness and membership the
		// selection reads do (#313 PR-E 30): a stale record or a member a
		// provider reload replaced is not a live target, however long the
		// map still holds it.
		if !a.memberLeaseCurrentLocked(key.member) {
			continue
		}
		if failure.blockUntil.After(now) {
			snapshot.Runtime.ActiveTargetCooldowns++
		}
		if failure.lossSamples > 0 && !vaneTargetFailureStale(now, failure.lastObservedAt) {
			snapshot.Runtime.LossTargets++
		}
		if failure.attemptCount > 0 && !vaneTargetFailureStale(now, failure.lastObservedAt) {
			snapshot.Runtime.StallTargets++
		}
		// Step 3 guard-rail tallies: pure reads of the same records.
		if failure.lossDegraded(now) {
			snapshot.Runtime.LossDegradedTargets++
		}
		if failure.stallFrequent(now) {
			snapshot.Runtime.StallFrequentTargets++
		}
		// §A: per-target capability observation tallies (record-only).
		if failure.capSamples > 0 && vaneEvidenceFresh(failure.capAt, now, vaneTargetEvidenceTTL) {
			snapshot.Runtime.TargetCapabilities++
			snapshot.Runtime.TargetCapabilitySamples += failure.capSamples
		}
	}
	// Copy the live per-node flow counts — never expose the
	// internal map's reference.
	a.flowsMu.Lock()
	for name, count := range a.activeFlows {
		snapshot.Runtime.ActiveFlows[name] = count
	}
	a.flowsMu.Unlock()
	// The passive throughput profile per node. Reads are pure — the
	// ring is copied, never trimmed. Only nodes with throughput samples appear.
	throughputProfiles := make(map[string]VaneDiagnosticThroughputProfile)
	for name, state := range a.nodes {
		if state == nil {
			continue
		}
		node := VaneDiagnosticThroughputProfile{}
		hasData := false
		if tcp := &state.tcp.profile; tcp.hasData() {
			node.TCP = vaneDiagnosticTransportProfile(tcp, now)
			hasData = true
		}
		if udp := &state.udp.profile; udp.hasData() {
			node.UDP = vaneDiagnosticTransportProfile(udp, now)
			hasData = true
		}
		if hasData {
			throughputProfiles[name] = node
		}
	}
	snapshot.Runtime.ThroughputProfiles = throughputProfiles
	// The node-pool distribution per scoring dimension. Values are gathered
	// here, under the same locks as the throughput profiles; the sort and
	// the percentile math run after the unlocks below, so the read never
	// holds a.mu for the computation.
	var distributionSnapshots []vaneMetricsSnapshot
	for _, state := range a.nodes {
		if state == nil {
			continue
		}
		distributionSnapshots = append(distributionSnapshots, vaneMergedNodeSnapshot(state, now))
	}
	if a.exploration.enabled {
		if !a.explorationSince.IsZero() {
			since := a.explorationSince
			snapshot.Runtime.ExplorationSince = &since
		}
		snapshot.Runtime.ExplorationScopes = make([]VaneDiagnosticExplorationScope, 0, vaneExplorationScopeCount)
		for index, state := range a.explorationScopes {
			transport := vaneExplorationScopeValues(index)
			nextIn := a.exploration.interval - state.sinceLastExploration
			snapshot.Runtime.ExplorationScopes = append(snapshot.Runtime.ExplorationScopes, VaneDiagnosticExplorationScope{
				Transport:             transport.String(),
				EligibleSelections:    state.eligibleSelections,
				ExplorationSelections: state.explorationSelections,
				SinceLastExploration:  state.sinceLastExploration,
				NextIn:                nextIn,
			})
		}
	}
	// Snapshot the learning pointer while a.mu is still held; Commit swaps it
	// under a.mu, so reading it after the unlock was a data race.
	learningState := a.learning
	a.learning.mu.Unlock()
	a.mu.Unlock()
	// Distributions are computed from the gathered snapshots only — no lock
	// is held for the sort.
	if len(distributionSnapshots) > 0 {
		snapshot.Distributions = vaneDistributionsFromSnapshots(distributionSnapshots)
	}
	a.racingRuntime.mu.Lock()
	for _, capability := range a.racingRuntime.capabilities {
		if vaneEvidenceFresh(capability.observedAt, now, vaneRacingCapabilityTTL) {
			snapshot.Runtime.CapabilityCache++
		}
	}
	// Rollover before reading: a snapshot taken in a new budget hour must
	// not report last hour's used bytes as this hour's spend just because
	// no probe has reserved since the boundary (#270 item 24).
	a.rolloverRaceBudgetLocked(now)
	if !a.racingRuntime.budget.startedAt.IsZero() {
		startedAt := a.racingRuntime.budget.startedAt
		snapshot.Runtime.RacingBudgetStartedAt = &startedAt
	}
	snapshot.Runtime.InFlightRaces = len(a.racingRuntime.inFlightTargets)
	snapshot.Runtime.RacingBudgetUsedBytes = a.racingRuntime.budget.used
	snapshot.Runtime.RacingBudgetReservedBytes = a.racingRuntime.budget.reserved
	snapshot.Runtime.RacingBudgetResets = a.racingRuntime.budgetResets
	snapshot.Runtime.RacingCapacityUsedBytes = a.racingRuntime.budget.capacityUsed
	snapshot.Runtime.RacingCapacityReservedBytes = a.racingRuntime.budget.capacityReserved
	snapshot.Runtime.RacingReprobeUsedBytes = a.racingRuntime.budget.reprobeUsed
	snapshot.Runtime.RacingReprobeReservedBytes = a.racingRuntime.budget.reprobeReserved
	a.racingRuntime.mu.Unlock()
	snapshot.Runtime.ActiveChurnStates = a.activeChurnStates(now)
	members := a.GetProxies(false)
	snapshot.Runtime.MemberCount = len(members)
	for _, member := range members {
		if member.AliveForTestUrl(a.testURL) {
			snapshot.Runtime.AliveMembers++
		}
	}
	snapshot.Runtime.Now = a.Now()
	if snapshot.GrayFailure.Series == nil {
		snapshot.GrayFailure.Series = []VaneDiagnosticGraySeries{}
	}
	snapshot.GrayFailure = a.gray.snapshot(snapshot.GrayFailure)
	if snapshot.GrayFailure.Series == nil {
		snapshot.GrayFailure.Series = []VaneDiagnosticGraySeries{}
	}
	if learningState != nil {
		snapshot.LearningPersistence = learningState.status()
	}
	return snapshot
}

func (a *Vane) Providers() []P.ProxyProvider { return a.providers }
func (a *Vane) Proxies() []C.Proxy           { return a.GetProxies(false) }

// vaneWatchdogCloseWait bounds how long Close waits for the stall ticker to
// exit after the racing context is canceled. The watchdog never takes a lock
// Close still holds, so this is a wait-for-exit; the bound only guards a
// pathological in-flight handshake (#268).
//
// The bound is per group: a reload closes groups serially, so a pathological
// reload of N groups could add up to N*2s. That is accepted -- once ctx is
// canceled the tick exits in well under a millisecond in practice.
const vaneWatchdogCloseWait = 2 * time.Second

// waitWatchdogQuiet waits up to timeout for the watchdog goroutine to exit.
// The timeout branch is covered by TestVaneWaitWatchdogQuietTimeout (no real
// stuck tick needed); the normal exit path by TestVaneCloseWaitsForWatchdog.
func (a *Vane) waitWatchdogQuiet(timeout time.Duration) {
	a.watchdogMu.Lock()
	done := a.watchdogDone
	a.watchdogMu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (a *Vane) Close() error {
	// activationMu serializes Close against activation Commit, so no
	// learning state is attached to a group that is already closed.
	a.activationMu.Lock()
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.activationMu.Unlock()
	a.cancelPendingHandoffs("group-closed")
	a.stopRacing()
	// The racing context is canceled above; wait (bounded) for the stall ticker
	// to actually exit so Close leaves no residual goroutine (#268). The
	// watchdog never takes a lock Close still holds, so this cannot deadlock.
	a.waitWatchdogQuiet(vaneWatchdogCloseWait)
	a.waitReprobeQuiet(vaneReprobeCloseWait)
	return nil
}

func (a *Vane) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	return a.GroupBase.URLTest(ctx, url, expectedStatus)
}

// vaneNodeStateLocked resolves the node state a selection path must use for
// (name, identity): the live binding only when it belongs to that exact
// identity, else the persisted learning entry for that (name, identity) pair,
// rejecting stamps that are corrupt (far in the future) or expired (stateTTL).
//
// IDENTITY: a provider can rebind a display name to a different endpoint.
// Reading a.nodes[name] without checking identity hands the new endpoint the
// old one's evidence (and, in prepare, promotes it to knownGood); the learning
// store is keyed by name+identity precisely so two incarnations never share
// state.
//
// commit carries the write side pick used to have inline: a stale learning
// entry is dropped and a fresh one is adopted into a.nodes. Read-only callers
// pass false and leave no trace.
//
// The caller holds a.mu and a.learning.mu.
func (a *Vane) vaneNodeStateLocked(name, identity string, now time.Time, commit bool) *vaneNodeState {
	state := a.nodes[name]
	if state != nil && state.identity != identity {
		state = nil
	}
	if state != nil {
		return state
	}
	key := vaneLearningNodeKey(name, identity)
	state = a.learning.nodes[key]
	if state == nil {
		return nil
	}
	if state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) || now.Sub(state.lastObservedAt) >= a.stateTTL {
		if commit {
			a.deleteLearningNodeLocked(key, state)
		}
		return nil
	}
	if commit {
		a.nodes[name] = state
	}
	return state
}

// vaneSnapshotForLocked is the single node-metrics read for every selection
// path (pick, prepare, hashPinned, race, reprobe): identity-checked live state
// with the learning fallback and the stateTTL/future-stamp guards. TCP is the
// default transport; UDP selection uses vaneSnapshotForTransportLocked.
func (a *Vane) vaneSnapshotForLocked(name, identity string, now time.Time) vaneMetricsSnapshot {
	return a.vaneSnapshotForTransportLocked(vaneTransportTCP, name, identity, now, false)
}

// vaneSnapshotForTransportLocked is vaneSnapshotForLocked for callers that
// select for a specific transport (pick) or that carry pick's write side
// (commit deletes expired learning entries and adopts fresh ones).
func (a *Vane) vaneSnapshotForTransportLocked(transport vaneTransport, name, identity string, now time.Time, commit bool) vaneMetricsSnapshot {
	state := a.vaneNodeStateLocked(name, identity, now, commit)
	if state == nil {
		return vaneMetricsSnapshot{}
	}
	return state.snapshot(transport, now)
}

// vaneCapPool tallies the hard-cap state of one candidate pool. pick, prepare
// and the race must all derive capFallback from the SAME pool — every healthy,
// transport-compatible candidate, including the current node and any candidate
// parked by cooldown or dropped by evidence admission. Deriving it from a
// filtered subset let prepare/race call a pool "fully capped" that pick, which
// ranks the whole pool, would never agree with — committing a hint pick then
// refused (#306 P2-1).
type vaneCapPool struct {
	capped   int
	uncapped int
}

func (p *vaneCapPool) add(hardCapped bool) {
	if hardCapped {
		p.capped++
	} else {
		p.uncapped++
	}
}

// fallback is the fail-open verdict: every candidate in the pool is hard-capped
// and there is at least one such candidate.
func (p vaneCapPool) fallback() bool {
	return p.capped > 0 && p.uncapped == 0
}

// vaneCapPoolForLocked censuses pick's pool for one transport. Callers hold
// a.mu (and learning.mu where the snapshots need it). It mirrors pick's health
// rule exactly: when no transport-compatible candidate is alive, pick treats
// every candidate as healthy, so the census does too.
func (a *Vane) vaneCapPoolForLocked(proxies []C.Proxy, transport vaneTransport, now time.Time) vaneCapPool {
	alive := make([]bool, len(proxies))
	hasAlive := false
	for i, proxy := range proxies {
		alive[i] = proxy.AliveForTestUrl(a.testURL)
		if transport != vaneTransportUDP || proxy.SupportUDP() {
			hasAlive = hasAlive || alive[i]
		}
	}
	var pool vaneCapPool
	for i, proxy := range proxies {
		if transport == vaneTransportUDP && !proxy.SupportUDP() {
			continue
		}
		if hasAlive && !alive[i] {
			continue
		}
		identity := vaneProxyPersistentIdentity(proxy)
		pool.add(vaneLatencyHardCapped(a.vaneSnapshotForTransportLocked(transport, proxy.Name(), identity, now, false)))
	}
	return pool
}

func (a *Vane) pick(metadata *C.Metadata, transport vaneTransport, touch, commit bool) C.Proxy {
	return a.pickInternalDecision(context.Background(), metadata, transport, touch, commit, false).proxy
}

func (a *Vane) pickDecision(ctx context.Context, metadata *C.Metadata, transport vaneTransport, touch, commit bool) vanePickDecision {
	return a.pickInternalDecision(ctx, metadata, transport, touch, commit, true)
}

func (a *Vane) pickInternalDecision(ctx context.Context, metadata *C.Metadata, transport vaneTransport, touch, commit, claimHandoff bool) vanePickDecision {
	proxies := a.GetProxies(touch)
	if commit {
		a.refreshNodeIdentitiesCurrent()
	}
	// disableUDP can no longer be folded into the compatible filter: the hash
	// pool below must be transport-independent, so UDP-incompatible nodes stay
	// in `compatible` and are skipped per-candidate inside the loop.
	if transport == vaneTransportUDP && a.disableUDP {
		return a.emptyFenceDecision()
	}
	if len(proxies) == 0 {
		return a.emptyFenceDecision()
	}
	// GetProxies returns the shared cached slice; pick only reads it. The
	// alive filter lives in the alive[] side table, not a filtered copy:
	// the candidate loop below walks every proxy and skips per-candidate.
	allProxies := proxies

	alive := make([]bool, len(allProxies))
	hasAlive := false
	for i, proxy := range allProxies {
		alive[i] = proxy.AliveForTestUrl(a.testURL)
		if transport != vaneTransportUDP || proxy.SupportUDP() {
			hasAlive = hasAlive || alive[i]
		}
	}

	now := a.clock.Now()
	target, port := vaneTarget(metadata)
	// TARGET-CAP-RANK: settlement wrote its capability record under the
	// flow's target-state key — the configured family/rule-set/geosite scope
	// when one claims the host, else the raw host itself. Rebuild that same
	// key once for the whole loop so the per-candidate read below aligns
	// with the writer. Non-family hosts take part too: their cap records are
	// keyed (rawHost, member), isolated per host, and only a host with an
	// actual settlement record ever reads one.
	targetCapKey := vaneTargetKey{transport: vaneTransportTCP, targetScope: vaneHostScope(target), port: port}
	if scoped, ok := a.targetScopeForKey(target, port); ok {
		targetCapKey = scoped
	}

	// PROBE-EVIDENCE-PICK: snapshot before a.mu — racingRuntime.mu must never
	// be nested inside it (see snapshotFreshCapabilities).
	capSnapshot := a.snapshotCapabilitiesForScoring(now)
	defer releaseVaneScoringCapabilities(capSnapshot)
	a.mu.Lock()
	a.learning.mu.Lock()
	// RELOAD-FENCE: refuse to write shared node state once the group is closed
	// or its learning generation was superseded. This is the SAME predicate the
	// cool / penalize / target-commit / racing paths use, so pick is no longer
	// the one write path that could mutate the canonical learning store after a
	// reload/close and pollute the next generation.
	if !a.sharedStateWritableLocked() {
		// Capture the fence while both locks are still held: pickFenceLocked
		// reads a.closed and a.learning.generation and its contract requires
		// the caller to hold them. Calling it after the unlocks below would
		// be a -race read against a concurrent Close / generation bump.
		fence := a.pickFenceLocked()
		a.learning.mu.Unlock()
		a.mu.Unlock()
		// STALE-DECISION: distinguish "no usable member" (an empty decision a
		// UI pick may keep) from "generation superseded" (a dial must not fall
		// through to the direct fallback) — and, further, from a closed group.
		// The dial paths read this fence and return errVaneClosed /
		// errVaneStaleGroup instead of dialing EmptyFallback (P2-14).
		return vanePickDecision{proxy: a.EmptyFallback(), fence: fence}
	}
	// WEAK-HANDOFF-DEBT: a weak commit's old-node rest was recorded by an
	// a.mu-only discard (cancel, close-settle, supersede) and is only
	// materialized inside the target-memory branch below, so a pinned or
	// UDP pick — which never reaches that branch — would re-select the
	// unrested node until the next watchdog tick. Apply the debt here,
	// before ranking, on every committing live pick. Read-only picks never
	// steer shared state, and observe mode never steers at all.
	if commit && a.switchMode == vaneSwitchLive {
		a.applyWeakHandoffDebtsLocked()
	}
	scoring := vaneScoringForLow(a.flow.lowThroughputBPS)
	ranked := make([]vaneRankedProxy, 0, len(allProxies))
	allCandidates := make([]vaneRankedProxy, 0, len(allProxies))
	var capped []vaneRankedProxy
	var capPool vaneCapPool
	for i, proxy := range allProxies {
		identity := vaneProxyPersistentIdentity(proxy)
		// SNAPSHOT-UNIFY: identity-checked live state with the learning
		// fallback and the stateTTL/future-stamp guards — one implementation
		// shared with prepare, hashPinned, race and reprobe.
		snapshot := a.vaneSnapshotForTransportLocked(transport, proxy.Name(), identity, now, commit)
		// PROBE-EVIDENCE-PICK: a node that went bad keeps its 7-day learning
		// score because every flow left it and no fresh samples arrive — the
		// 2026-11-28 outage (probe 0.15Mbps, pick tp=0.42, twice in a row).
		// CAPACITY-FROM-PROBES: a probe is the only throughput evidence that
		// measures the node. The passive estimate measures what the client
		// asked for (2026-12-02: 92% of all windows under 5Mbps), so it can
		// neither clear a node that went bad nor rank one that was never
		// picked for a big transfer. A timed probe measured the steady rate
		// and replaces the estimate in either direction; a cap-hit record only
		// proves a floor, so it may raise the estimate and never lower it.
		// Match by name+identity: the probed epoch goes stale after an
		// innocent promotion. Newer evidence supersedes older epochs,
		// including a cap-hit result that must not inherit an old demotion.
		// PROBE-GAP-DEMOTE: a record real traffic demoted is admission
		// evidence only — the app-limited window that lowered it is not a
		// steady-rate measurement — so it never sets the pick; the learned
		// estimate stands as if no fresh probe existed.
		latestCap, capFound := capSnapshot[vaneCapNameIdentity{name: proxy.Name(), identity: identity}]
		if capFound && !latestCap.demoted {
			// Throughput estimates use the same log(bit/s) scale as learned metrics.
			logBPS := vaneLogClamp(latestCap.bps, 8_192, 1_000_000_000)
			if !latestCap.capHit || !snapshot.throughput.valid || logBPS > snapshot.throughput.value {
				// PROBE-EVIDENCE-DECAY: the old cap switched off at the 10min
				// TTL hard edge, so a proven node's score jumped the moment
				// its record aged out and margin re-rankings oscillated
				// (2026-12-03 evening: p10=35M node lost within 5min of its
				// probe). Full strength through the fresh window, then a
				// linear fade over the second TTL until gone.
				//
				// PROBE-HINT (not a replacement): the probe reading is stored
				// as a HINT and the throughput dimension blends it with the
				// learned estimate by confidence. Overwriting the estimate
				// outright made the faded value decay towards the neutral
				// missing cost (0.60 -> a middling 4.0/10) instead of back to
				// what the node was learning, so an ageing slow probe washed
				// a proven-fast node's score to the middle of the scale.
				// A confidence of 0 means the record has no evidential value
				// left: it must not touch the estimate at all.
				//
				// CAPHIT-FLOOR (#299): a cap-hit only proves the line is AT
				// LEAST as fast as the bytes/time it managed before the byte
				// cap, so it is a floor on the rate — a ceiling on the cost.
				// The rate guard above is not enough: the hint is blended at
				// full confidence (a replacement), so a floor that passes it
				// can still price WORSE on the current curve and pull a
				// low-confidence learned estimate down (12 Mbps on a 20 Mbps
				// slow line prices at the bottom; any floor between the
				// learned rate and the unmeasured prior does the same on the
				// default curve). A floor may only raise the estimate, so
				// write it only when it actually lowers the cost.
				if confidence := vaneProbeEvidenceFreshness(now, latestCap.observedAt); confidence > 0 {
					hint := vaneMetricEstimate{value: logBPS, evidence: 1, confidence: confidence, valid: true}
					if !latestCap.capHit || vaneThroughputCostOf(scoring, logBPS) < vaneLearnedThroughputCost(scoring, snapshot) {
						snapshot.probeHint = hint
					}
				}
			}
		}
		// TARGET-CAP-RANK (§A read side): fold the real-traffic throughput
		// this (target, member) pair last delivered at settlement into the
		// pick's throughput dimension — a probe measures the node's steady
		// rate on its own line, a settlement measures what the media flow
		// actually got, so a streaming risk-control node (probe/latency/loss
		// healthy, real throughput ~0) keeps its probe-inflated score unless
		// this record pulls it down.
		//
		// Only fed through the probeHint slot, never by overwriting the
		// learned estimate: target capability is a HINT by the same argument
		// as probe capability. A settlement is one verdict on (target,
		// member); a low one may be the app limiting the flow, an idle
		// connection draining slack, or a node throttled by the service —
		// every reading is per-target and noisier than probes, so the
		// composite blends it with the learned estimate and fades it, and
		// one bad verdict cannot erase a month of healthy learning. It also
		// cannot accidentally clear a node: unlike a probe cap-hit, this is
		// an observed real throughput, which may legitimately be low.
		//
		// FRESHNESS (TARGET-CAP-VS-PROBE, #307 P2-6): a FRESH cap record
		// always outranks the probeHint, even a probe measured after it. The
		// cap is what this flow actually received on this target; a probe is
		// the race path's generic steady-rate sample on the node's own line
		// and cannot observe the target's risk control. The old rule let a
		// newer probe suppress a still-fresh cap and restored the throttled
		// node (a recorded 300 kbps stream resurfaced at the 50 Mbps probe).
		// "Fresh" is targetCapabilityLocked's own gate (capSamples>0, capAt
		// within vaneTargetEvidenceTTL, identity current), so an EXPIRED cap
		// record still yields to the probe exactly as before. A paused-player
		// misread heals itself: once playback resumes the next settlement
		// rewrites capAt.
		//
		// Key alignment with the settle writer: settleTargetHandoff writes
		// capKey = {target: token.targetKey} (the flow's target-state key,
		// same targetCapKey built above) and member = token.toLease (with
		// the epoch current at settlement). Match by name+identity and the
		// current epoch first, then fall back to the zero-epoch lease — that
		// branch only reaches records historically written with epoch 0,
		// since a real settlement always carries the epoch from its write
		// time.
		if targetCapKey.targetScope != "" {
			// The settle writer recorded member = token.toLease with the
			// epoch current at settlement; match that exact incarnation
			// first (the normal path — epochs only advance on a
			// learning-node rebuild, far outside the 10-minute evidence
			// window). A promotion voids the exact-incarnation match, so
			// fall back to the zero-epoch lease for records written before
			// the lease concept carried epochs.
			member := a.memberLeaseLocked(proxy.Name(), identity)
			lease := member
			capBPS, fresh := a.targetCapabilityLocked(targetCapKey, lease, now)
			if !fresh {
				lease = vaneMemberLease{name: proxy.Name(), identity: identity, epoch: 0}
				capBPS, fresh = a.targetCapabilityLocked(targetCapKey, lease, now)
			}
			if fresh {
				// targetCapabilityLocked already gates the record on fresh
				// capAt and capSamples>0. The evidence TTL equals the probe
				// TTL, so a fresh record grades at confidence 1 here (the
				// fade window never comes into play).
				//
				// TARGET-CAP-VS-PROBE (#307 P2-6): a fresh per-target
				// real-traffic cap ALWAYS outranks the probeHint, even one
				// measured AFTER it. The cap is what this very flow actually
				// received on this target; a probe is a generic steady-rate
				// sample that cannot see the target's risk control. The old
				// rule let a newer probe suppress the cap and restored the
				// throttled node the cap had demoted. A demoted probe remains
				// no probe evidence at all, so it still cannot veto the cap.
				logBPS := vaneLogClamp(capBPS, 8_192, 1_000_000_000)
				snapshot.probeHint = vaneMetricEstimate{value: logBPS, evidence: 1, confidence: 1, valid: true}
			}
		}
		key := vaneCooldownKey{transport: transport, target: target, port: port, candidate: proxy.Name(), identity: identity}
		until := a.cooldownUntilLocked(key, now, commit)
		// NODE-COOLDOWN-UDP: a switch-away or slow-landing cooldown rests the
		// node, not one transport. A UDP pick that ignored it went straight
		// back to the node TCP had just left, and rewrote the family's shared
		// sticky slot to it on every alternate pick.
		if flowUntil := a.cooldownUntilLockedWithCleanup(target, port, proxy.Name(), vaneProxyPersistentIdentity(proxy), now, commit); flowUntil.After(until) {
			until = flowUntil
		}
		parts := scoreVaneMetricsPartsWith(scoring, snapshot)
		// Computed before the literal: a candidate that goes to `capped` must
		// carry hardCapped into the pool too, otherwise the pin would happily
		// select a node the latency cap just excluded.
		hardCapped := vaneLatencyHardCapped(snapshot)
		candidate := vaneRankedProxy{
			proxy: proxy,
			vaneCandidateScore: vaneCandidateScore{
				name:        proxy.Name(),
				scoreMicros: parts.total,
				switchAway:  a.switchAwayOfLocked(proxy.Name(), identity, now),
			},
			identity:               identity,
			parts:                  parts,
			cooldownUntil:          until,
			evidenceCoverageMicros: vaneEvidenceCoverageMicros(snapshot, transport),
			hardCapped:             hardCapped,
			healthy:                !hasAlive || alive[i],
		}
		allCandidates = append(allCandidates, candidate)
		if hasAlive && !alive[i] {
			continue
		}
		if transport == vaneTransportUDP && !proxy.SupportUDP() {
			continue
		}
		capPool.add(hardCapped)
		if hardCapped {
			capped = append(capped, candidate)
			continue
		}
		ranked = append(ranked, candidate)
	}

	// The hard cap is fail-open only when every healthy, transport-compatible
	// candidate is capped. capPool is the single census shared with prepare and
	// the race (vaneCapPool); ranked/capped lengths are changed by the transport
	// filter and must not be used to infer the fallback state.
	capFallback := capPool.fallback()
	if len(ranked) == 0 {
		ranked = capped
	}
	// Without the UDP filter above, every candidate can be skipped (UDP pick,
	// no UDP-capable node), leaving both queues empty. Degrade instead of
	// indexing an empty slice.
	if len(ranked) == 0 {
		// The two locks taken above are still held here: release them before
		// degrading, or the whole group deadlocks silently.
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return a.emptyFenceDecision()
	}
	if commit && len(capped) > 0 {
		a.diagnostics.record(vaneDiagnosticRecord{
			kind: "latency-cap-excluded", target: target, port: port,
			transport:   transport.String(),
			occurrences: len(capped),
		})
	}

	sort.Sort(vaneRankedByScore(ranked))

	anchorKey := vaneAnchorKey{transport: transport}
	anchor := a.anchors[anchorKey]
	anchorCoolingAnywhere := false
	if anchor.name != "" {
		for _, candidate := range ranked {
			// ANCHOR-IDENTITY (#270 item 47): only the anchor's own
			// incarnation can be "the anchor cooling". A same-name rebind is
			// a different endpoint; its cooldown must not freeze the anchor
			// slot, and with no anchor incarnation in the pool the anchor is
			// free to move to this pick's winner below.
			if anchor.matches(candidate.name, candidate.identity) {
				anchorCoolingAnywhere = a.candidateCoolingLocked(transport, anchor.name, candidate.identity, now, commit) ||
					a.candidateCoolingLockedWithCleanup(anchor.name, candidate.identity, now, commit)
				break
			}
		}
	}
	ranked = vanePreferAvailable(ranked)

	// Rendezvous priorities depend only on the scope and each member's stable
	// identity. Filtering or removing another member cannot renumber a bucket.
	var pinned *vaneRankedProxy
	pinnedReason := ""
	if len(a.hashRules) > 0 {
		if rule, ok := matchVaneFamilyRule(metadata, a.hashRules); ok && rule.scope() != "" {
			pool := vaneHashCandidates(rule.scope(), allCandidates)
			for i := range pool {
				candidate := &pool[i]
				if a.hashCandidateUsableLocked(candidate, transport, target, port, now, capFallback, commit) {
					pinned = candidate
					pinnedReason = "direct"
					if i > 0 {
						pinnedReason = "failover"
					}
					break
				}
			}
			if commit && pinned != nil {
				a.diagnostics.record(vaneDiagnosticRecord{
					kind:      "hash-pinned",
					reason:    pinnedReason,
					target:    target,
					bucket:    rule.scope(),
					port:      port,
					from:      ranked[0].name,
					to:        pinned.name,
					transport: transport.String(),
				})
			}
		}
	}

	// HASH-PIN-MEDIA: target scope handoff runs after the pin, so an explicit
	// hash pin wins over it. A handoff token is claimed only when the operator
	// has not pinned this scope; otherwise the flow path would silently
	// override the pin on every reconnect inside the pinned rule set.
	if pinned == nil && commit && transport == vaneTransportTCP {
		if targetKey := a.flowStateKeyForTarget(target, port); targetKey.targetScope != "" {
			if selected, handoff, source := a.takeTargetSelectionLocked(targetKey, target, allCandidates, capFallback, now, claimHandoff); selected != nil {
				state := a.ensureProxyNodeLocked(selected, now)
				a.pruneLocked(now, proxies)
				a.learning.markDirtyLocked(now)
				decision := vanePickDecision{proxy: selected, identity: state.identity, nodeEpoch: state.epoch, reportedAliveAtSelection: hasAlive, handoff: handoff}
				a.learning.mu.Unlock()
				a.mu.Unlock()
				record := vaneDiagnosticRecord{
					kind:      "handoff-reconnect-selected",
					reason:    source,
					target:    target,
					bucket:    targetKey.targetScope,
					port:      port,
					to:        selected.Name(),
					transport: vaneTransportTCP.String(),
				}
				if handoff != nil {
					record.handoffID = handoff.id
					record.leaseID = handoff.leaseID
					record.from = handoff.from
					record.previousBPS = handoff.previousBPS
				}
				a.diagnostics.record(record)
				a.recordPickScoredCandidate("target-hint", transport, target, port, allCandidates, selected)
				return decision
			}
		}
		if hinted, handoff := a.takeHintLocked(target, port, allCandidates, capFallback, now, claimHandoff); hinted != nil {
			state := a.ensureProxyNodeLocked(hinted, now)
			a.pruneLocked(now, proxies)
			a.learning.markDirtyLocked(now)
			decision := vanePickDecision{proxy: hinted, identity: state.identity, nodeEpoch: state.epoch, reportedAliveAtSelection: hasAlive, handoff: handoff}
			a.learning.mu.Unlock()
			a.mu.Unlock()
			targetKey := a.targetScopeKey(target, port)
			record := vaneDiagnosticRecord{
				kind:   "handoff-selected",
				target: target,
				bucket: targetKey.target,
				port:   port,
				to:     hinted.Name(),
			}
			if handoff != nil {
				record.handoffID = handoff.id
				record.leaseID = handoff.leaseID
				record.from = handoff.from
				record.previousBPS = handoff.previousBPS
			}
			a.diagnostics.record(record)
			a.recordPickScoredCandidate("hint", transport, target, port, allCandidates, hinted)
			return decision
		}
	}
	// UDP-FAMILY-EXIT: a family shares one exit across transports, so a new
	// UDP session (QUIC to the same video CDN) follows the exit TCP just moved
	// the family to. The read is strictly passive: no handoff token is
	// claimed, no hint is consumed and no lease or preference is pruned —
	// those belong to the TCP reconnect and its settlement.
	if pinned == nil && commit && transport == vaneTransportUDP {
		if selected, source := a.peekTargetSelectionLocked(target, port, allCandidates, capFallback, now); selected != nil {
			state := a.ensureProxyNodeLocked(selected, now)
			a.pruneLocked(now, proxies)
			a.learning.markDirtyLocked(now)
			decision := vanePickDecision{proxy: selected, identity: state.identity, nodeEpoch: state.epoch, reportedAliveAtSelection: hasAlive}
			a.learning.mu.Unlock()
			a.mu.Unlock()
			a.recordPickScoredCandidate("target-"+source, transport, target, port, allCandidates, selected)
			return decision
		}
	}

	chosen := ranked[0]
	if pinned != nil {
		chosen = *pinned
	} else if stickyName, stickyIdentity, ok := a.stickyChoiceLocked(target, port, now); ok {
		// STICKY: a host keeps one exit for vaneStickyTTL so a burst of
		// connections to the same site does not fan out across the pool. The
		// sticky slot is per target (per family for configured families), so
		// unrelated sites no longer share one slot.
		// STICKY-IDENTITY: the name alone is not enough — a provider reload can
		// reuse it for a different endpoint, and the sticky record remembers
		// which endpoint it meant.
		for _, candidate := range ranked {
			if candidate.name == stickyName && !candidate.cooldownUntil.After(now) &&
				(stickyIdentity == "" || candidate.identity == stickyIdentity) {
				// STICKY-SCORE: holding the host must not cost throughput. When
				// the sticky node scores below the best candidate by more than
				// the margin, this pick follows the fastest node instead —
				// "last successful" alone would let a slow-but-alive node keep
				// the stream indefinitely.
				if ranked[0].scoreMicros-candidate.scoreMicros <= a.switchMargin {
					chosen = candidate
				}
				break
			}
		}
	}
	baseline := chosen
	var explorationSelection *vaneExplorationSelection
	// Exploring would pick another node on purpose, which is exactly what the
	// pin exists to prevent; unmatched traffic still explores normally.
	//
	// EXPLORATION-LIVE-GATE: an exploration switch is a deliberate routing
	// change. maybeSelectExplorationLocked only allocates one for a live
	// generation; in observe (shadow) mode it returns nil after recording
	// cadence, so chosen stays the anchor and no exploration token is built
	// (#306 shadow exploration — 待确认语义升 P2).
	if commit && pinned == nil {
		if selection := a.maybeSelectExplorationLocked(
			metadata, transport, now, target, port, ranked, baseline, anchor, anchorCoolingAnywhere, hasAlive,
		); selection != nil {
			explorationSelection = selection
			for _, candidate := range ranked {
				if candidate.name == selection.toCandidate {
					chosen = candidate
					break
				}
			}
		}
	}

	var selectedState *vaneNodeState
	if commit {
		selectedState = a.ensureProxyNodeLocked(chosen.proxy, now)
		// A target-scoped failure is a one-off bypass, not evidence that the
		// transport's healthy global anchor should change for every target. An
		// explicit exploration is an observation allocation, not an anchor vote.
		if explorationSelection == nil && pinned == nil && (!anchorCoolingAnywhere || anchor.name == "" || anchor.matches(chosen.name, chosen.identity)) {
			a.anchors[anchorKey] = vaneAnchor{name: chosen.name, identity: chosen.identity}
		}
		// STICKY-ANCHOR: sticky is per-target state and must not share the
		// global anchor's cooling guard. Every handoff cools the node it
		// leaves for 5–20 minutes; while that node was the anchor, no pick
		// wrote sticky, so family members fanned out across exits exactly
		// when they had just been moved together. Exploration and pins stay
		// excluded: neither is a vote for this target's exit.
		if explorationSelection == nil && pinned == nil {
			a.rememberStickyLocked(target, port, chosen.name, now)
		}
		// State liveness follows provider membership, not this selection's
		// temporary health or transport-compatible subset.
		a.pruneLocked(now, proxies)
		a.learning.markDirtyLocked(now)
	}
	if commit {
		a.recordPickScored(transport, target, port, chosen, ranked, anchor)
	}
	decision := vanePickDecision{proxy: chosen.proxy}
	decision.reportedAliveAtSelection = hasAlive
	if selectedState != nil {
		decision.identity = selectedState.identity
		decision.nodeEpoch = selectedState.epoch
	}
	if explorationSelection != nil {
		decision.exploration = a.diagnostics.recordExplorationSelection(*explorationSelection)
	}
	// Release both locks on the plain commit path; keeping a.mu and
	// learning.mu here would deadlock the next observe() on f.mu.
	a.learning.mu.Unlock()
	a.mu.Unlock()
	return decision
}

// recordPickScoredCandidate covers the early returns (target memory, hint,
// UDP family exit) that bypass the final ranking choice: without it a flow
// served from target memory logs nothing. It reports the candidate's own
// ranking parts — the exact score pick ranked it by, probeHint and
// target-cap folding included. Re-snapshotting the node state here scored
// a different snapshot on the same scale: the fresh snapshot carries no
// probeHint, so the diagnostic disagreed with the ranking score whenever
// probe or target-cap evidence was in play (#270 item 9).
func (a *Vane) recordPickScoredCandidate(reason string, transport vaneTransport, target string, port uint16, candidates []vaneRankedProxy, proxy C.Proxy) {
	identity := vaneProxyPersistentIdentity(proxy)
	for i := range candidates {
		candidate := &candidates[i]
		if candidate.name != proxy.Name() || candidate.identity != identity {
			continue
		}
		a.diagnostics.record(vaneDiagnosticRecord{
			kind: "pick-scored", reason: reason, target: target, port: port,
			transport: transport.String(),
			to:        candidate.name, scoreMicros: candidate.scoreMicros, scoreParts: candidate.parts.explain(),
			throughputMissing: candidate.parts.throughputMissing,
		})
		return
	}
}

// recordPickScored explains one committed pick: the winner, its weighted
// dimension contributions, and the raw best score when the anchor rule or a
// probe overrode it. A pick that stays on the transport's global anchor is not
// logged, so plain browsing stays quiet.
func (a *Vane) recordPickScored(transport vaneTransport, target string, port uint16, chosen vaneRankedProxy, ranked []vaneRankedProxy, anchor vaneAnchor) {
	if len(ranked) == 0 || anchor.matches(chosen.name, chosen.identity) {
		return
	}
	a.diagnostics.record(vaneDiagnosticRecord{
		kind: "pick-scored", target: target, port: port,
		transport: transport.String(),
		to:        chosen.name, scoreMicros: chosen.scoreMicros,
		bestMicros: ranked[0].scoreMicros, scoreParts: chosen.parts.explain(),
		throughputMissing: chosen.parts.throughputMissing,
	})
}

func (a *Vane) cooldownUntilLocked(key vaneCooldownKey, now time.Time, cleanup bool) time.Time {
	until := a.cooldowns[key]
	var legacy vaneCooldownKey
	hasLegacy := key.identity != ""
	if hasLegacy {
		legacy = key
		legacy.identity = ""
		if legacyUntil := a.cooldowns[legacy]; legacyUntil.After(until) {
			until = legacyUntil
		}
	}
	if !until.After(now) {
		if cleanup {
			if candidateUntil := a.cooldowns[key]; !candidateUntil.After(now) {
				delete(a.cooldowns, key)
			}
			if hasLegacy {
				if candidateUntil := a.cooldowns[legacy]; !candidateUntil.After(now) {
					delete(a.cooldowns, legacy)
				}
			}
		}
		return time.Time{}
	}
	return until
}

// vaneHashCandidates orders candidates by rendezvous hash. The score depends
// only on the rule scope and a member's stable identity, not pool length,
// provider order, health, or transport filters.
func vaneHashCandidates(scope string, candidates []vaneRankedProxy) []vaneRankedProxy {
	type rankedCandidate struct {
		candidate vaneRankedProxy
		digest    [sha256.Size]byte
	}

	ranked := make([]rankedCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		hashInput := make([]byte, 0, len(scope)+len(candidate.name)+len(candidate.identity)+24)
		appendPart := func(part string) {
			var length [8]byte
			binary.BigEndian.PutUint64(length[:], uint64(len(part)))
			hashInput = append(hashInput, length[:]...)
			hashInput = append(hashInput, part...)
		}
		appendPart(scope)
		appendPart(candidate.name)
		appendPart(candidate.identity)
		ranked = append(ranked, rankedCandidate{candidate: candidate, digest: sha256.Sum256(hashInput)})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].digest != ranked[j].digest {
			return string(ranked[i].digest[:]) > string(ranked[j].digest[:])
		}
		if ranked[i].candidate.name != ranked[j].candidate.name {
			return ranked[i].candidate.name < ranked[j].candidate.name
		}
		return ranked[i].candidate.identity < ranked[j].candidate.identity
	})
	ordered := make([]vaneRankedProxy, len(ranked))
	for i := range ranked {
		ordered[i] = ranked[i].candidate
	}
	return ordered
}

// selectionCandidateUsableLocked is the common guard for hash pins, target
// memory, and flow hints. Special selections must not bypass the ordinary
// target dial cooldown or the RTT cap's fail-open rule.
func (a *Vane) selectionCandidateUsableLocked(candidate *vaneRankedProxy, transport vaneTransport, target string, port uint16, now time.Time, allowCapped, commit bool) bool {
	if candidate == nil || candidate.proxy == nil || !candidate.healthy || (candidate.hardCapped && !allowCapped) {
		return false
	}
	if transport == vaneTransportUDP && !candidate.proxy.SupportUDP() {
		return false
	}
	if candidate.cooldownUntil.After(now) {
		return false
	}
	dialKey := vaneCooldownKey{
		transport: transport,
		target:    target,
		port:      port,
		candidate: candidate.name,
		identity:  candidate.identity,
	}
	if a.cooldownUntilLocked(dialKey, now, commit).After(now) {
		return false
	}
	// NODE-COOLDOWN-UDP: the node cooldown guards UDP selections as well.
	if a.candidateCoolingLockedWithCleanup(candidate.name, candidate.identity, now, commit) {
		return false
	}
	return true
}

func (a *Vane) hashCandidateUsableLocked(candidate *vaneRankedProxy, transport vaneTransport, target string, port uint16, now time.Time, allowCapped, commit bool) bool {
	return a.selectionCandidateUsableLocked(candidate, transport, target, port, now, allowCapped, commit)
}

// hashPinnedCurrentLocked reports whether the flow's current node is the
// hash-pinned choice for this target right now: the first usable member of
// the scope's rendezvous pool, in the same order and with the same usability
// guard pick uses. The caller holds a.mu and a.learning.mu (in that order):
// the unified snapshot read below falls back to the learning store, so a.mu
// alone is not enough. proxies is the group's current proxy list.
//
// A pinned scope has one exit by design. A flow switch away from the pinned
// node only cools it for five minutes, and the next connection pins straight
// back once the cooldown lapses — A→B→A every cooldown period, defeating
// the pin's stability guarantee. The flow-commit path must refuse what pick
// would immediately undo. Failover still works: when the pinned member is
// unhealthy, cooling or capped, the first usable member is someone else and
// the switch is allowed, exactly as a fresh pick would land elsewhere.
//
// PIN-PARITY: the candidate set and the cap fallback mirror pick's ranked
// pool exactly — unhealthy members are dropped whenever any healthy member
// exists, and the latency cap only fails open when every remaining candidate
// is capped. Counting an unhealthy, uncapped node as "uncapped" used to
// suppress the fail-open and unpin a scope whose healthy members were all
// capped, which pick would never do.
//
// metadata is the dial-side request when the caller has it. The hash rules can
// match on PROCESS / IN-NAME / IN-USER / DSCP / SRC, and a metadata rebuilt
// from target+port alone leaves those empty, so a RULE-SET keyed on them never
// matched here and the commit moved a flow pick considered pinned. Only the
// target/port fallback below is synthesized, and that fallback cannot match
// those identity-only rules (see the TODO).
func (a *Vane) hashPinnedCurrentLocked(target string, port uint16, current string, proxies []C.Proxy, metadata *C.Metadata, now time.Time) bool {
	if len(a.hashRules) == 0 || current == "" {
		return false
	}
	if metadata == nil {
		host := normalizeVaneTarget(target)
		var ip C.Metadata
		if addr, err := netip.ParseAddr(target); err == nil {
			ip.DstIP = addr
		}
		metadata = &C.Metadata{Host: host, DstIP: ip.DstIP, DstPort: port, NetWork: C.TCP}
		// TODO(PIN-METADATA): callers without dial metadata (tests, and plans
		// rebuilt outside a dial) cannot match PROCESS / IN-NAME / IN-USER /
		// DSCP rules. Production flows carry the original metadata on the flow
		// and through the plan, so they do match.
	}
	rule, ok := matchVaneFamilyRule(metadata, a.hashRules)
	if !ok || rule.scope() == "" {
		return false
	}
	// PIN-PARITY: pick ranks only healthy members when any member is alive;
	// an unhealthy node must not decide whether the cap fails open either.
	alive := make([]bool, len(proxies))
	hasAlive := false
	for i, proxy := range proxies {
		alive[i] = proxy.AliveForTestUrl(a.testURL)
		hasAlive = hasAlive || alive[i]
	}
	candidates := make([]vaneRankedProxy, 0, len(proxies))
	for i, proxy := range proxies {
		if hasAlive && !alive[i] {
			continue
		}
		identity := vaneProxyPersistentIdentity(proxy)
		// SNAPSHOT-UNIFY: same identity-checked read (with learning fallback)
		// pick uses, so a learning-only node is visible here too.
		snapshot := a.vaneSnapshotForLocked(proxy.Name(), identity, now)
		key := vaneCooldownKey{transport: vaneTransportTCP, target: target, port: port, candidate: proxy.Name(), identity: identity}
		until := a.cooldownUntilLocked(key, now, false)
		if flowUntil := a.cooldownUntilLockedWithCleanup(target, port, proxy.Name(), identity, now, false); flowUntil.After(until) {
			until = flowUntil
		}
		candidates = append(candidates, vaneRankedProxy{
			proxy:              proxy,
			vaneCandidateScore: vaneCandidateScore{name: proxy.Name()},
			identity:           identity,
			cooldownUntil:      until,
			hardCapped:         vaneLatencyHardCapped(snapshot),
			healthy:            !hasAlive || alive[i],
		})
	}
	if len(candidates) == 0 {
		return false
	}
	// The latency cap fails open only when every candidate is capped, same
	// as pick: a capped pin is still the pin when nothing else is uncapped.
	allowCapped := true
	for i := range candidates {
		if !candidates[i].hardCapped {
			allowCapped = false
			break
		}
	}
	pool := vaneHashCandidates(rule.scope(), candidates)
	for i := range pool {
		candidate := &pool[i]
		if a.hashCandidateUsableLocked(candidate, vaneTransportTCP, target, port, now, allowCapped, false) {
			return candidate.name == current
		}
	}
	return false
}

// peekTargetSelectionLocked is the read-only UDP view of the family's TCP
// target memory: the live handoff lease first, then the settled preference,
// in the same order takeTargetSelectionLocked uses. UDP-FAMILY-EXIT: the
// lease and preference keys are TCP keys on purpose — one family, one exit.
// Nothing is claimed or deleted here, and the guard runs with cleanup off so
// a UDP pick leaves no trace in TCP state. A preferred node that cannot carry
// UDP, is cooling or blocked simply yields nil and the pick falls back to the
// ordinary ranking. The caller holds a.mu.
func (a *Vane) peekTargetSelectionLocked(target string, port uint16, candidates []vaneRankedProxy, allowCapped bool, now time.Time) (C.Proxy, string) {
	if a.switchMode != vaneSwitchLive {
		return nil, ""
	}
	key := a.flowStateKeyForTarget(target, port)
	if key.targetScope == "" {
		return nil, ""
	}
	find := func(member vaneMemberLease) C.Proxy {
		if !a.memberLeaseCurrentLocked(member) {
			return nil
		}
		if _, blocked := a.targetMemberBlockedLocked(key, member, now); blocked {
			return nil
		}
		for i := range candidates {
			candidate := &candidates[i]
			if candidate.name != member.name || candidate.identity != member.identity {
				continue
			}
			if !a.selectionCandidateUsableLocked(candidate, vaneTransportUDP, target, port, now, allowCapped, false) {
				return nil
			}
			return candidate.proxy
		}
		return nil
	}
	if lease, ok := a.targetHandoffs[key]; ok && lease.expiresAt.After(now) {
		if proxy := find(lease.to); proxy != nil {
			return proxy, "handoff"
		}
	}
	if preference, ok := a.targetPreferences[key]; ok && preference.expiresAt.After(now) {
		if proxy := find(preference.to); proxy != nil {
			return proxy, "preference"
		}
	}
	return nil, ""
}

func (a *Vane) candidateCoolingLocked(transport vaneTransport, candidate, identity string, now time.Time, cleanup bool) bool {
	cooling := false
	for key, until := range a.cooldowns {
		if !until.After(now) {
			if cleanup {
				delete(a.cooldowns, key)
			}
			continue
		}
		if key.transport == transport && key.candidate == candidate && (identity == "" || key.identity == "" || key.identity == identity) {
			cooling = true
		}
	}
	return cooling
}

// vanePreferAvailable keeps score order when at least one candidate is not
// cooling down. If all candidates are cooling down, the earliest expiry wins;
// score and name remain deterministic tie breakers.
func vanePreferAvailable(ranked []vaneRankedProxy) []vaneRankedProxy {
	// Compact available candidates to the front in place, preserving score
	// order; the caller owns ranked and only reads the returned prefix.
	available := 0
	for _, candidate := range ranked {
		if candidate.cooldownUntil.IsZero() {
			ranked[available] = candidate
			available++
		}
	}
	if available > 0 {
		return ranked[:available]
	}
	sort.Sort(vaneRankedByCooldown(ranked))
	return ranked
}

// Typed sort interfaces instead of sort.Slice: no reflect swapper on the
// pick path, and no slices package (go.mod still targets go1.20).
type vaneRankedByScore []vaneRankedProxy

func (r vaneRankedByScore) Len() int      { return len(r) }
func (r vaneRankedByScore) Swap(i, j int) { r[i], r[j] = r[j], r[i] }
func (r vaneRankedByScore) Less(i, j int) bool {
	return compareVaneCandidateScores(r[i].vaneCandidateScore, r[j].vaneCandidateScore) < 0
}

type vaneRankedByCooldown []vaneRankedProxy

func (r vaneRankedByCooldown) Len() int      { return len(r) }
func (r vaneRankedByCooldown) Swap(i, j int) { r[i], r[j] = r[j], r[i] }
func (r vaneRankedByCooldown) Less(i, j int) bool {
	if !r[i].cooldownUntil.Equal(r[j].cooldownUntil) {
		return r[i].cooldownUntil.Before(r[j].cooldownUntil)
	}
	return compareVaneCandidateScores(r[i].vaneCandidateScore, r[j].vaneCandidateScore) < 0
}

func vaneTarget(metadata *C.Metadata) (string, uint16) {
	if metadata == nil {
		return "", 0
	}
	if host := strings.ToLower(strings.TrimSuffix(metadata.RuleHost(), ".")); host != "" {
		return host, metadata.DstPort
	}
	if metadata.DstIP.IsValid() {
		return metadata.DstIP.String(), metadata.DstPort
	}
	return "", metadata.DstPort
}

func vaneElapsed(start, end time.Time) time.Duration {
	if end.Before(start) {
		return 0
	}
	return end.Sub(start)
}

func vaneNeutralDialError(ctx context.Context, err error) bool {
	_ = ctx
	if errors.Is(err, C.ErrNotSupport) || errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	return false
}

func (a *Vane) recordDialFailureEpoch(ctx context.Context, metadata *C.Metadata, transport vaneTransport, proxy C.Proxy, identity string, nodeEpoch uint64, err error, now time.Time) {
	if vaneNeutralDialError(ctx, err) {
		return
	}
	a.mu.Lock()
	a.learning.mu.Lock()
	if !a.sharedStateWritableLocked() {
		// The group closed (or a reload superseded it) while this dial was
		// in flight. The caller still gets the dial error, but the failure
		// must not book shared node state or a cooldown from a retired
		// group — the same fence the success path's isClosed re-check and
		// the other settlement writers apply (#256).
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state := a.ensureNodeIdentityEpochLocked(proxy.Name(), identity, nodeEpoch, now)
	if state == nil {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state.metrics(transport).observeFailure(now, true)
	state.recordSample(now, false)
	a.learning.markDirtyLocked(now)
	if a.nodeIdentityIsCurrentLocked(proxy.Name(), identity) {
		target, port := vaneTarget(metadata)
		key := vaneCooldownKey{transport: transport, target: target, port: port, candidate: proxy.Name(), identity: identity}
		a.cooldowns[key] = now.Add(a.targetCooldown)
		a.pruneCooldownsLocked(now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
	a.onDialFailed(proxy.Type(), err, a.healthCheck)
}

func (a *Vane) recordDialSuccessEpoch(metadata *C.Metadata, transport vaneTransport, candidate, identity string, nodeEpoch uint64, now time.Time) {
	a.mu.Lock()
	a.learning.mu.Lock()
	if !a.sharedStateWritableLocked() {
		// Symmetric to recordDialFailureEpoch: a first-write success that
		// lands after Close/reload must not book the shared node-profile
		// sample; the cooldown map is this group's own, so the delete below
		// cannot reach a successor — the shared state is the node archive.
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now)
	if state == nil {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state.metrics(transport).observeFailure(now, false)
	state.recordSample(now, true)
	a.learning.markDirtyLocked(now)
	if a.nodeIdentityIsCurrentLocked(candidate, identity) {
		target, port := vaneTarget(metadata)
		delete(a.cooldowns, vaneCooldownKey{transport: transport, target: target, port: port, candidate: candidate, identity: identity})
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

func (a *Vane) nodeIdentity(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nodeIdentities[name]
}

func (a *Vane) observeConnectIdentity(candidate, identity string, transport vaneTransport, now time.Time, elapsed time.Duration) {
	a.observeConnectEpochIdentity(candidate, identity, 0, transport, now, elapsed)
}

func (a *Vane) observeConnectEpochIdentity(candidate, identity string, nodeEpoch uint64, transport vaneTransport, now time.Time, elapsed time.Duration) {
	a.mu.Lock()
	a.learning.mu.Lock()
	state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now)
	if state == nil {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state.metrics(transport).observeConnect(now, elapsed)
	a.learning.markDirtyLocked(now)
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

func (a *Vane) observeResponseIdentity(candidate, identity string, transport vaneTransport, now time.Time, elapsed time.Duration) {
	a.observeResponseEpochIdentity(candidate, identity, 0, transport, now, elapsed)
}

func (a *Vane) observeResponseEpochIdentity(candidate, identity string, nodeEpoch uint64, transport vaneTransport, now time.Time, elapsed time.Duration) {
	a.mu.Lock()
	a.learning.mu.Lock()
	state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now)
	if state == nil {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state.metrics(transport).observeResponse(now, elapsed)
	a.learning.markDirtyLocked(now)
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

func (a *Vane) observeThroughputIdentity(candidate, identity string, transport vaneTransport, now time.Time, bitsPerSecond float64) {
	a.observeThroughputEpochIdentity(candidate, identity, 0, transport, now, bitsPerSecond)
}

// recordCumulativeLossIdentity books one closed socket's segment counters on
// the node that carried it. LossSupported=false books nothing: no evidence is
// not zero loss.
func (a *Vane) recordCumulativeLossIdentity(candidate, identity string, nodeEpoch uint64, observation vaneConnectionCloseObservation) {
	if !observation.LossSupported || observation.SegsOut == 0 {
		return
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.learning.mu.Lock()
	if state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now); state != nil {
		if !state.cumulAt.IsZero() {
			elapsed := now.Sub(state.cumulAt)
			switch {
			case elapsed >= vaneProfileAgeReset:
				// Silent for a full window: the old counters are void, exactly
				// like the restore path.
				state.cumulSent, state.cumulRetrans = 0, 0
			case elapsed > 0:
				// Round, never truncate: booking happens once per closed socket,
				// so one-sided truncation erodes the counters by percent per day.
				// A clock rollback (elapsed < 0) falls through untouched.
				decay := math.Exp(-elapsed.Seconds() / vaneCumulDecayTauSeconds)
				state.cumulSent = uint64(math.Round(float64(state.cumulSent) * decay))
				state.cumulRetrans = uint64(math.Round(float64(state.cumulRetrans) * decay))
			}
		}
		state.cumulSent = vaneSaturatingAdd(state.cumulSent, observation.SegsOut)
		state.cumulRetrans = vaneSaturatingAdd(state.cumulRetrans, observation.RetransSegs)
		state.cumulAt = now
		a.learning.markDirtyLocked(now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

// recordLatencyIdentity folds one throughput window's RTT into the node's EMA
// (alpha 0.2, ~5 samples to converge). Unsupported reads never call it: no
// signal is not zero latency.
func (a *Vane) recordLatencyIdentity(candidate, identity string, nodeEpoch uint64, latency time.Duration) {
	now := a.clock.Now()
	millis := float64(latency.Milliseconds())
	if millis <= 0 {
		return
	}
	a.mu.Lock()
	a.learning.mu.Lock()
	// A flow is bound by name only; resolve the live identity/epoch here so
	// the sample lands on the current node record instead of a name-keyed ghost
	// that no selection ever reads.
	if identity == "" {
		if current := a.nodes[candidate]; current != nil {
			identity, nodeEpoch = current.identity, current.epoch
		}
	}
	if state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now); state != nil {
		// AGE-RESET: an EMA stamped a full window ago is expired evidence.
		// Folding a new sample into it (0.2*new + 0.8*old) would keep a
		// weeks-old RTT alive at 80% weight; a stale EMA restarts from the
		// new sample, exactly as restoreVaneProfile drops it.
		if !state.profileFresh(now, state.latencyAt) {
			state.latencyMs, state.latencySamples = 0, 0
		}
		if state.latencySamples == 0 {
			state.latencyMs = millis
		} else {
			state.latencyMs = 0.2*millis + 0.8*state.latencyMs
		}
		state.latencySamples = vaneSaturatingAdd(state.latencySamples, 1)
		state.latencyAt = now
		a.learning.markDirtyLocked(now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

// recordCloseProfileIdentity books duration and transferred bytes for the C
// batch. Dial failures never reach here (they have no close observation) and
// sockets shorter than a second say nothing about stability.
func (a *Vane) recordCloseProfileIdentity(candidate, identity string, nodeEpoch uint64, observation vaneConnectionCloseObservation) {
	if observation.Age < time.Second && observation.TotalReadBytes <= 0 {
		return
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.learning.mu.Lock()
	if state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now); state != nil {
		// AGE-RESET: totals stamped a full window ago are expired evidence.
		// Adding to them would make duration/download lifetime totals for
		// any node with traffic at least once per window, where restore
		// drops them outright — the live path and the restore path must age
		// the same way.
		if !state.profileFresh(now, state.totalsAt) {
			state.totalDuration, state.durationCount, state.downloadTotal = 0, 0, 0
		}
		if observation.Age >= time.Second {
			state.totalDuration = vaneSaturatingAddDuration(state.totalDuration, observation.Age)
			state.durationCount = vaneSaturatingAdd(state.durationCount, 1)
			state.totalsAt = now
		}
		if observation.TotalReadBytes > 0 {
			state.downloadTotal = vaneSaturatingAddCapped(state.downloadTotal,
				uint64(observation.TotalReadBytes), vaneLearningMaximumTotalBytes)
			state.totalsAt = now
		}
		a.learning.markDirtyLocked(now)
	}
	a.learning.mu.Unlock()
	a.mu.Unlock()
}

func (a *Vane) observeThroughputEpochIdentity(candidate, identity string, nodeEpoch uint64, transport vaneTransport, now time.Time, bitsPerSecond float64) {
	a.mu.Lock()
	a.learning.mu.Lock()
	state := a.ensureNodeIdentityEpochLocked(candidate, identity, nodeEpoch, now)
	if state == nil {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	state.metrics(transport).observeThroughput(now, bitsPerSecond)
	state.recordMaxRate(now, bitsPerSecond)
	var demoteLease vaneMemberLease
	if transport == vaneTransportTCP && a.nodeIdentityIsCurrentLocked(candidate, identity) {
		// IDENTITY: the sample belongs to this incarnation. Stamp it even when
		// the row already exists — ensureProxyNodeLocked can rebind a name
		// without dropping nodeControls, and a row still carrying the previous
		// identity must not keep serving the old sample to the new endpoint.
		control := a.ensureNodeControlLocked(candidate, now)
		control.identity = identity
		control.recentTCPThroughput = vaneRecentThroughput{bitsPerSecond: bitsPerSecond, observedAt: now}
		demoteLease = vaneMemberLease{name: candidate, identity: identity, epoch: nodeEpoch}
	}
	a.learning.markDirtyLocked(now)
	a.learning.mu.Unlock()
	a.mu.Unlock()
	if demoteLease.name != "" {
		a.demoteProbeCapabilityLease(demoteLease, bitsPerSecond, now)
	}
}

// PROBE-GAP: a race probe only proves a node can move bytes; it can read far
// higher than the node actually delivers on a real connection (a probe once
// claimed 38 Mbps on a node that then delivered 0.4 Mbps). When real traffic
// comes in at less than half the probe claim, lower the stored capability to
// what was actually observed, so later admissions stop trusting the probe.
// PROBE-GAP-DEMOTE: the window that triggers this may be application-limited
// (a rate-limited video, a light API connection), so it is admission evidence
// only. The record is marked demoted, which pick reads as "no fresh probe
// evidence", and its observedAt is kept: the record still expires with the
// original probe's TTL instead of being renewed by every slower window.
func (a *Vane) demoteProbeCapabilityLease(lease vaneMemberLease, observedBPS float64, now time.Time) {
	if a == nil || observedBPS <= 0 {
		return
	}
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	rec, ok := a.racingRuntime.capabilities[lease]
	if !ok {
		lease.epoch = 0
		rec, ok = a.racingRuntime.capabilities[lease]
	}
	// AGE-GUARD: a record older than the fresh TTL is no longer probe
	// evidence for admission, so real traffic must not rewrite it (that
	// would keep a stale claim alive under a demoted flag).
	if ok && !rec.observedAt.IsZero() && (vaneFutureStamped(rec.observedAt, now) || now.Sub(rec.observedAt) > vaneRacingCapabilityTTL) {
		return
	}
	if ok && rec.lowerBoundBPS > 2*observedBPS {
		rec.lowerBoundBPS = observedBPS
		rec.bytes = 0
		rec.capHit = false
		rec.demoted = true
		a.racingRuntime.capabilities[lease] = rec
	}
}

type vanePersistentIdentityProxy interface {
	PersistentIdentity() string
}

func vaneProxyPersistentIdentity(proxy C.Proxy) string {
	if proxy == nil {
		return ""
	}
	if identified, ok := proxy.(vanePersistentIdentityProxy); ok {
		return identified.PersistentIdentity()
	}
	return ""
}

// refreshNodeIdentitiesCurrent re-reads the live pool and installs its
// identities. The pick path uses this instead of refreshing from the
// snapshot it ranked: two concurrent picks could otherwise install in
// snapshot order reversed, the older pool deleting the newer pool's node
// state and resurrecting stale identities.
func (a *Vane) refreshNodeIdentitiesCurrent() {
	a.identityMu.Lock()
	defer a.identityMu.Unlock()
	a.installNodeIdentitiesLocked(a.GetProxies(false))
}

func (a *Vane) refreshNodeIdentities(proxies []C.Proxy) {
	a.identityMu.Lock()
	defer a.identityMu.Unlock()
	a.installNodeIdentitiesLocked(proxies)
}

// installNodeIdentitiesLocked runs under identityMu. The steady state on
// every dial is an unchanged pool: an element-wise compare against the
// installed snapshot copy proves it in O(n) without holding a.mu (the old
// fast path held a.mu for an O(n^2) duplicate-name scan on every dial).
// Duplicate names are safe here because the snapshot is the exact list the
// identity map was built from; the count check catches entries another
// path added to or removed from the map since.
func (a *Vane) installNodeIdentitiesLocked(proxies []C.Proxy) {
	if len(proxies) == len(a.identitySnapshot) {
		unchanged := true
		for i, proxy := range proxies {
			if proxy != a.identitySnapshot[i] || vaneProxyPersistentIdentity(proxy) != a.identityValues[i] {
				unchanged = false
				break
			}
		}
		if unchanged {
			a.mu.Lock()
			unchanged = len(a.nodeIdentities) == a.identityCount
			a.mu.Unlock()
			if unchanged {
				return
			}
		}
	}
	identities := make(map[string]string, len(proxies))
	for _, proxy := range proxies {
		identities[proxy.Name()] = vaneProxyPersistentIdentity(proxy)
	}
	a.mu.Lock()
	for name := range a.nodeIdentities {
		if _, exists := identities[name]; !exists {
			delete(a.nodeIdentities, name)
			delete(a.nodes, name)
			delete(a.nodeControls, name)
		}
	}
	for name, identity := range identities {
		if previous, exists := a.nodeIdentities[name]; exists && previous != identity {
			delete(a.nodes, name)
			delete(a.nodeControls, name)
		}
		a.nodeIdentities[name] = identity
	}
	a.mu.Unlock()
	a.identitySnapshot = append([]C.Proxy(nil), proxies...)
	a.identityValues = make([]string, len(proxies))
	for i, proxy := range proxies {
		a.identityValues[i] = vaneProxyPersistentIdentity(proxy)
	}
	a.identityCount = len(identities)
}

func (a *Vane) ensureProxyNodeLocked(proxy C.Proxy, now time.Time) *vaneNodeState {
	identity := vaneProxyPersistentIdentity(proxy)
	a.nodeIdentities[proxy.Name()] = identity
	return a.ensureNodeIdentityLocked(proxy.Name(), identity, now)
}

func (a *Vane) ensureNodeLocked(name string, now time.Time) *vaneNodeState {
	return a.ensureNodeIdentityLocked(name, a.nodeIdentities[name], now)
}

func (a *Vane) ensureNodeIdentityLocked(name, identity string, now time.Time) *vaneNodeState {
	return a.ensureNodeIdentityEpochLocked(name, identity, 0, now)
}

// ensureNodeIdentityEpochLocked binds current work when expectedEpoch is zero.
// Delayed callbacks may update only the exact incarnation selected by a flow.
func (a *Vane) ensureNodeIdentityEpochLocked(name, identity string, expectedEpoch uint64, now time.Time) *vaneNodeState {
	if state := a.nodes[name]; state != nil && state.identity == identity {
		if expectedEpoch != 0 && state.epoch != expectedEpoch {
			return nil
		}
		// AGE (#313 PR-E 28/85): restamping lastObservedAt must not revive
		// debt whose own stamp is already outside the 7-day window.
		state.expireSwitchAway(now)
		state.lastObservedAt = now
		a.ensureNodeControlLocked(name, now)
		return state
	}
	key := vaneLearningNodeKey(name, identity)
	state := a.learning.nodes[key]
	if state == nil {
		epoch := a.learning.nodeEpochs[key]
		if epoch == 0 {
			epoch = 1
			a.learning.nodeEpochs[key] = epoch
		}
		if expectedEpoch != 0 && expectedEpoch != epoch {
			return nil
		}
		state = &vaneNodeState{name: name, identity: identity, epoch: epoch, lastObservedAt: now}
		a.learning.nodes[key] = state
		a.learning.pruneNodeEpochsLocked()
	} else {
		if expectedEpoch != 0 && state.epoch != expectedEpoch {
			return nil
		}
		state.expireSwitchAway(now)
		state.lastObservedAt = now
	}
	// PERSIST (#306 P2-12 review): creating a durable learning row, advancing
	// its LastSeen or rebinding it to a.nodes must schedule a save. Otherwise a
	// node that only ever went through this path (a cooled node, a fresh
	// challenger) stayed out of the next snapshot until some unrelated writer
	// bumped the revision. Callers already hold a.mu and a.learning.mu.
	if a.learning.store != nil {
		a.learning.markDirtyLocked(now)
	}
	// A late callback for an identity that has already been replaced may append
	// durable evidence to its old record, but it must not rebind or recreate the
	// current generation's control state.
	if a.nodeIdentityIsCurrentLocked(name, identity) {
		a.nodes[name] = state
		a.ensureNodeControlLocked(name, now)
	}
	return state
}

func (a *Vane) deleteLearningNodeLocked(key string, state *vaneNodeState) {
	if state == nil {
		state = a.learning.nodes[key]
	}
	delete(a.learning.nodes, key)
	epoch := a.learning.nodeEpochs[key] + 1
	if epoch == 0 {
		epoch = 1
	}
	a.learning.nodeEpochs[key] = epoch
	a.learning.pruneNodeEpochsLocked()
	if state != nil && a.nodes[state.name] == state {
		delete(a.nodes, state.name)
		delete(a.nodeControls, state.name)
	}
}

func (a *Vane) nodeIdentityIsCurrentLocked(name, identity string) bool {
	current, exists := a.nodeIdentities[name]
	return exists && current == identity
}

func (a *Vane) ensureNodeControlLocked(name string, now time.Time) *vaneNodeControlState {
	if state := a.nodeControls[name]; state != nil {
		state.lastSeen = now
		return state
	}
	// Stamp the incarnation the row is created for. observeThroughputEpochIdentity
	// re-stamps it from the observation's own identity (the authoritative one
	// for the sample it writes); this covers rows created by other writers.
	state := &vaneNodeControlState{lastSeen: now, identity: a.nodeIdentities[name]}
	a.nodeControls[name] = state
	return state
}

// nodeControlThroughputLocked returns the node's real-traffic sample only for
// the incarnation named by identity. The row is keyed by display name and can
// outlive a provider rebind until the next refreshNodeIdentities, so a read
// that trusted the name alone handed the new endpoint the previous one's
// evidence: prepare promoted it to knownGood and commit accepted the plan.
// An identity mismatch reads as no sample.
func (a *Vane) nodeControlThroughputLocked(name, identity string) vaneRecentThroughput {
	state := a.nodeControls[name]
	if state == nil || state.identity != identity {
		return vaneRecentThroughput{}
	}
	return state.recentTCPThroughput
}

func (a *Vane) pruneLocked(now time.Time, active []C.Proxy) {
	if a.learningGeneration != a.learning.generation {
		return
	}
	// Fast path: nothing expired and under the cap (the steady state on
	// every dial) needs no active set at all. Building it costs a map plus
	// one string-concat key per active node on every pick.
	expired := false
	for _, state := range a.learning.nodes {
		if state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) ||
			now.Sub(state.lastObservedAt) >= a.stateTTL {
			expired = true
			break
		}
	}
	if !expired && len(a.learning.nodes) <= a.maxStates {
		return
	}
	activeKeys := make(map[string]struct{}, len(active))
	for _, proxy := range active {
		activeKeys[vaneLearningNodeKey(proxy.Name(), vaneProxyPersistentIdentity(proxy))] = struct{}{}
	}
	if expired {
		for key, state := range a.learning.nodes {
			if _, ok := activeKeys[key]; ok {
				continue
			}
			if state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) ||
				now.Sub(state.lastObservedAt) >= a.stateTTL {
				a.deleteLearningNodeLocked(key, state)
			}
		}
	}
	if len(a.learning.nodes) <= a.maxStates {
		return
	}

	type staleNode struct {
		key  string
		seen time.Time
	}
	stale := make([]staleNode, 0, len(a.learning.nodes))
	for key, state := range a.learning.nodes {
		if _, ok := activeKeys[key]; !ok {
			stale = append(stale, staleNode{key: key, seen: state.lastObservedAt})
		}
	}
	sort.Slice(stale, func(i, j int) bool {
		if !stale[i].seen.Equal(stale[j].seen) {
			return stale[i].seen.Before(stale[j].seen)
		}
		return stale[i].key < stale[j].key
	})
	for _, node := range stale {
		if len(a.learning.nodes) <= a.maxStates {
			break
		}
		state := a.learning.nodes[node.key]
		a.deleteLearningNodeLocked(node.key, state)
	}
}

func (a *Vane) pruneCooldownsLocked(now time.Time) {
	for key, until := range a.cooldowns {
		if !until.After(now) {
			delete(a.cooldowns, key)
		}
	}
	if len(a.cooldowns) <= vaneDefaultMaxCooldowns {
		return
	}
	type cooldown struct {
		key   vaneCooldownKey
		until time.Time
	}
	entries := make([]cooldown, 0, len(a.cooldowns))
	for key, until := range a.cooldowns {
		entries = append(entries, cooldown{key: key, until: until})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].until.Equal(entries[j].until) {
			return entries[i].until.Before(entries[j].until)
		}
		left := entries[i].key
		right := entries[j].key
		leftKey := strconv.Itoa(int(left.transport)) + "\x00" + left.target + "\x00" + strconv.Itoa(int(left.port)) + "\x00" + left.candidate
		rightKey := strconv.Itoa(int(right.transport)) + "\x00" + right.target + "\x00" + strconv.Itoa(int(right.port)) + "\x00" + right.candidate
		return leftKey < rightKey
	})
	for _, entry := range entries[:len(entries)-vaneDefaultMaxCooldowns] {
		delete(a.cooldowns, entry.key)
	}
}
