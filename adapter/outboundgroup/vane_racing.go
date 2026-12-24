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
	"github.com/metacubex/mihomo/log"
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
	// vaneRacingCompareWait is how long a qualifying time-hit waits for its
	// peer before the race decides. Both probes start together, so a peer
	// still running one window later is slower or stuck in its handshake.
	vaneRacingCompareWait = vaneRacingProbeDuration
	// Allow dial/TLS setup and the bounded download to finish within one probe.
	vaneRacingProbeTimeout = 8 * time.Second
	// vaneRacingMaxConcurrentRaces bounds how many races may run at once
	// across all targets. Per-target dedup (inFlightTargets) stops one target
	// racing twice; this cap stops independent targets from burning the probe
	// budget together. The old global inFlight bool did both jobs with one
	// flag and serialized every target behind a single race.
	vaneRacingMaxConcurrentRaces = 3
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
	// vaneRacingProbeMinEvidenceBytes is the smallest body a probe must read
	// for the derived rate to describe a sustained transfer rather than the
	// 100ms floor. A shorter read - a reservation truncated below a
	// distinguishable window, a small ContentLength clamp, or a slow header
	// followed by a body burst - spans only a floor window, so its "lower
	// bound" is an artifact of the floor and must not become a capability or
	// decide a race. It is the warmup plus the half-mebibyte tail that
	// vaneProbeSteadyRate already requires before it trusts a steady window.
	vaneRacingProbeMinEvidenceBytes = vaneRacingProbeWarmup + 512*1024
	// STAGED-PROBE: a wider, cheap preflight pool. Dial+TLS plus a bounded
	// Range request tells "reachable and starting fast" for a few hundred KB,
	// so a dead or slow-handshake candidate never reaches the full probe.
	vaneRacingPreflightCandidates = 8
	// vaneRacingPreflightMaxConcurrent bounds simultaneous preflight
	// dials. The pool stays eight wide for fairness, but firing all eight
	// dial+TLS handshakes at once bursts connection setup on the router
	// and the nodes for a filter whose whole point is being cheap
	// (#270 item 82); four at a time halves the burst and the second
	// wave still lands well inside the round deadline.
	vaneRacingPreflightMaxConcurrent = 4
	vaneRacingPreflightRangeBytes    = int64(512 * 1024)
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
	// vaneRacingPreflightTransferCap bounds the RTT-scaled transfer budget:
	// without it a 4s handshake would allow 32s of transfer, and the whole
	// preflight pool (which must finish before the race can start) would
	// stall for the better part of a minute.
	vaneRacingPreflightTransferCap = 12 * time.Second
	// vaneRacingRoundTimeout bounds one whole race round: the preflight pool,
	// the bounded full probes, the peer compare wait and any 416 retry all
	// share it. Without it a slow endpoint (or a 416 retry storm of up to four
	// extra preflights) could hold a race slot for over a minute. Sized just
	// above the worst normal round (~20s preflight + 8s probe + 2s compare) so
	// a slow-but-valid node still finishes.
	vaneRacingRoundTimeout = 32 * time.Second
	// vaneRacingCapacityBudgetDivisor splits the hourly probe budget so the
	// auxiliary capacity check can never starve the reconnect race: capacity
	// may spend at most 1/divisor of the hour, the rest stays available to
	// racing.
	vaneRacingCapacityBudgetDivisor = 4
	// vaneRacingProbeReadIdle bounds a single blocking body Read. A silently
	// stalled peer (zero bytes after the header) used to hold the probe until
	// the 8s connection deadline; with this a single stalled Read ends at one
	// probe window, so the measured window stays close to the real 2s.
	vaneRacingProbeReadIdle = vaneRacingProbeDuration
	// vaneRacingPreflightReadIdle bounds a single blocking preflight body Read.
	// A silently stalled body used to hold until the ≤12s transfer budget; with
	// this it ends at one idle window, while a peer that keeps trickling returns
	// sooner and the transfer budget still bounds the total (#255). It is a
	// literal, not an alias of vaneRacingProbeReadIdle, so tuning one window can
	// never silently retune the other; the two are equal by design.
	vaneRacingPreflightReadIdle = 2 * time.Second
	// vaneRacingMaxHeaderBytes caps how many bytes http.ReadResponse may pull
	// while parsing response headers. Go's textproto has its own ~10MB cap,
	// which is far more than a throughput probe needs from a hostile server.
	vaneRacingMaxHeaderBytes = int64(256 * 1024)
	// vaneRacingPreflight416MaxRetries bounds the shrinking-Range retries
	// after a 416: one initial request plus at most this many retries, so a
	// hostile endpoint cannot spin the preflight.
	vaneRacingPreflight416MaxRetries = 4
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
	liveness        vaneLivenessFunc
	capacity        vaneProbeFunc
}

type vaneProbeFunc func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult

// vanePreflightFunc is the cheap half of a probe: dial, TLS, and a bounded
// Range request. It exists so a wide candidate pool can be filtered before the
// full download probe spends its bytes.
type vanePreflightFunc func(context.Context, C.Proxy, *url.URL, int64) vanePreflightResult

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
	// hardCapped is true when the winner survived only through the LATENCY-CAP
	// fail-open (every candidate was capped). The plan carries it as
	// capFallback so commit does not re-reject the waived challenger.
	hardCapped bool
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
	// hardCapped marks a node whose live-window RTT EMA exceeds the pick
	// latency cap. Race must not hand a flow to a node pick would refuse.
	hardCapped bool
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
	// capacityUsed / capacityReserved track the capacity-check sub-budget, a
	// slice of the same hourly pool. Keeping them separate is what stops the
	// auxiliary capacity probes from starving the reconnect race (Vane #255):
	// capacity may only spend its slice, racing keeps the rest.
	capacityUsed     int64
	capacityReserved int64
	// reprobeUsed / reprobeReserved are the background re-probe slice of the
	// same pool, bounded for the same reason as capacity: filling in missing
	// node evidence must never starve a real reconnect race.
	reprobeUsed     int64
	reprobeReserved int64
}

type vaneRaceProbeCursor struct {
	member    vaneMemberLease
	updatedAt time.Time
}

// vaneBudgetKind identifies which sub-quota a reservation is charged to, so
// the ledger can refund the right counter when a reservation is abandoned.
type vaneBudgetKind uint8

const (
	vaneBudgetKindRace vaneBudgetKind = iota
	vaneBudgetKindCapacity
	vaneBudgetKindReprobe
)

// vaneBudgetTicket is the ownership handle a reservation returns. Callers pass
// it back to the matching settle (booking the bytes actually read) or to
// abandonReservations (releasing a probe the race gave up on). A zero id marks
// an unbacked ticket used only by unit tests of the settle math; it is released
// against budget.reserved directly, exactly as the old scalar API did.
type vaneBudgetTicket struct {
	bytes int64
	id    uint64
}

// vaneTicketBytes maps tickets to their reserved byte counts for callers that
// only care about the amounts (tests and diagnostics).
func vaneTicketBytes(tickets []vaneBudgetTicket) []int64 {
	if len(tickets) == 0 {
		return nil
	}
	out := make([]int64, len(tickets))
	for index, ticket := range tickets {
		out[index] = ticket.bytes
	}
	return out
}

// vaneBudgetReservation is one outstanding reservation in the ledger. at is
// real wall-clock time (not the injectable business clock) so the reaper ages a
// stuck reservation in the same units a real probe runs, independent of any
// test that advances the budget-hour clock by hours while a reservation is
// still conceptually in flight.
type vaneBudgetReservation struct {
	bytes int64
	kind  vaneBudgetKind
	at    time.Time
}

// vaneRacingReservationMaxAge bounds how long a reservation may stay open. A
// probe or preflight is always settled or abandoned within one race round, so
// anything older is an orphan whose goroutine died without settling. It is real
// wall-clock age: a genuine in-flight reservation - even one whose race spans a
// budget-hour rollover - is only seconds old, so the reaper never touches it,
// while a leaked reservation ages out and stops pinning the pool.
const vaneRacingReservationMaxAge = vaneRacingRoundTimeout + 2*vaneRacingProbeTimeout

type vaneRacingRuntime struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	// inFlightTargets tracks the targets with a race currently running, by the
	// task ID that owns the slot. Per-target dedup: the same target cannot
	// race twice at once. This replaces the old single inFlight bool, which
	// conflated dedup with bounding total probe usage and serialized every
	// target behind one race. Total concurrency is bounded separately by
	// vaneRacingMaxConcurrentRaces, so independent targets race independently
	// while probe resources stay capped. A slot and its task are always
	// created and released together under racingRuntime.mu (schedule and
	// finishRaceTask), so a slot can never outlive its race.
	inFlightTargets map[vaneTargetKey]uint64
	nextTaskID      uint64
	activeTasks     map[uint64]context.CancelFunc
	capabilities    map[vaneMemberLease]vaneCapabilityRecord
	noWinnerUntil   map[vaneTargetKey]time.Time
	probeCursors    map[vaneTargetKey]vaneRaceProbeCursor
	liveness        map[vaneLivenessKey]vaneLivenessState
	budget          vaneRacingBudget
	budgetResets    int64
	closed          bool
	// reservations is the budget ledger: every live reservation by ticket id.
	// It powers once-release (abandon deletes the entry, so a late settle can
	// only book used bytes, never deduct reserved a second time) and the
	// wall-clock reaper for orphaned reservations.
	reservations   map[uint64]vaneBudgetReservation
	reservationSeq uint64
	// livenessPending dedups in-flight async handshakes: a slow handshake for a
	// key is not started again by the next tick's workers while it runs. Each
	// mark carries a token proving which handshake owns it, so a handshake
	// whose mark expired and was replaced cannot record its late verdict or
	// delete the new owner's mark. An entry older than vaneLivenessPendingTTL
	// belongs to a handshake that never returned, so it is treated as absent
	// and replaced instead of starving the key forever.
	livenessPending    map[vaneLivenessKey]vaneLivenessClaim
	livenessPendingSeq uint64
	// Background re-probe scheduler state. Guarded by mu; the batch itself
	// runs outside the lock and reports completion through reprobeDone.
	reprobeNextAt       time.Time
	reprobeRunning      bool
	reprobeDone         chan struct{}
	reprobeBatchTimeout time.Duration
	reprobeLastAttempt  map[vaneMemberLease]time.Time
	// reprobeInFlight maps a member to the attempt token of the batch that owns
	// it. A batch that times out clears its own tokens; a late probe compares
	// its token and must neither delete a newer batch's mark nor overwrite its
	// capability evidence.
	reprobeInFlight   map[vaneMemberLease]uint64
	reprobeAttemptSeq uint64
	// capacityProbeTimeout / capacityAbandonGrace bound one capacity check. The
	// probe runs in its own goroutine; the collector stops waiting after
	// timeout+grace, abandons the reservation and lets the deferred collector
	// clear f.verifying, so a probe that ignores cancellation cannot pin the
	// flow's verification flag forever. Overridable in tests.
	capacityProbeTimeout time.Duration
	capacityAbandonGrace time.Duration
	// capacityFailAt is the per-node cooldown after an invalid capacity
	// probe (#270 item 80): without it every low flow on the same node
	// re-probed a node that just failed to answer, each time for free
	// when the failure read zero bytes. Keyed by name+identity like the
	// scoring capability index; entries expire with the cooldown.
	capacityFailAt map[vaneCapNameIdentity]time.Time
}

// vaneRacingURLForDiagnostics renders the racing endpoint for the diagnostics
// payload without its query string: a user-supplied endpoint may carry a
// token in the query, and the payload is served over the controller API.
// The path stays, plus a marker that a query exists, so the endpoint is
// still identifiable.
func vaneRacingURLForDiagnostics(endpoint *url.URL) string {
	if endpoint == nil {
		return ""
	}
	redacted := *endpoint
	if redacted.RawQuery != "" {
		redacted.RawQuery = ""
		redacted.ForceQuery = true
	}
	redacted.Fragment = ""
	redacted.RawFragment = ""
	redacted.User = nil
	return redacted.String()
}

func newVaneRacingConfig(option VaneOption) (vaneRacingConfig, error) {
	config := vaneRacingConfig{budgetBytesHour: vaneDefaultRacingBudgetMBHour * 1024 * 1024}
	rawURL := strings.TrimSpace(option.RacingURL)
	if rawURL == "" {
		rawURL = vaneDefaultRacingURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return vaneRacingConfig{}, fmt.Errorf("racing-url must be a complete HTTPS URL without userinfo")
	}
	parsed.Scheme = "https"
	if parsed.Fragment != "" || strings.Contains(rawURL, "#") {
		return vaneRacingConfig{}, fmt.Errorf("racing-url must not contain a fragment")
	}
	// The host must be a name or address a TLS dial can actually reach: an
	// out-of-range port, an underscore/space host or a malformed IP literal
	// used to load fine and then fail every probe as if the nodes were bad.
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return vaneRacingConfig{}, fmt.Errorf("racing-url port %q is out of range", port)
		}
	}
	if host := parsed.Hostname(); net.ParseIP(host) == nil {
		if _, valid := normalizeVaneDomain(host); !valid || strings.Contains(host, "_") {
			return vaneRacingConfig{}, fmt.Errorf("racing-url host %q is not a valid domain or IP address", host)
		}
	}
	if _, err := url.ParseQuery(parsed.RawQuery); err != nil {
		return vaneRacingConfig{}, fmt.Errorf("racing-url query is malformed: %w", err)
	}
	if raw := parsed.Query().Get("bytes"); raw != "" {
		if size, err := strconv.ParseInt(raw, 10, 64); err != nil || size <= 0 {
			return vaneRacingConfig{}, fmt.Errorf("racing-url bytes=%q must be a positive integer", raw)
		}
	}
	config.url = parsed
	// A short body caps what a probe can measure however fast the line is:
	// N bytes over the probe window is at most N*8/window bit/s.
	if size := vaneEndpointBytes(parsed); size > 0 && size < vaneRacingProbeByteCap {
		log.Warnln("Vane: racing-url bytes=%d caps every probe at about %.0f Mbps", size, float64(size*8)/vaneRacingProbeDuration.Seconds()/1e6)
	}
	config.probe = probeVaneCapability
	config.preflight = preflightVaneCandidate
	config.liveness = livenessVanePath
	config.capacity = probeVaneCapability
	return config, nil
}

func newVaneRacingRuntime() vaneRacingRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	return vaneRacingRuntime{
		ctx:                  ctx,
		cancel:               cancel,
		inFlightTargets:      make(map[vaneTargetKey]uint64),
		activeTasks:          make(map[uint64]context.CancelFunc),
		capabilities:         make(map[vaneMemberLease]vaneCapabilityRecord),
		noWinnerUntil:        make(map[vaneTargetKey]time.Time),
		probeCursors:         make(map[vaneTargetKey]vaneRaceProbeCursor),
		liveness:             make(map[vaneLivenessKey]vaneLivenessState),
		reservations:         make(map[uint64]vaneBudgetReservation),
		livenessPending:      make(map[vaneLivenessKey]vaneLivenessClaim),
		reprobeLastAttempt:   make(map[vaneMemberLease]time.Time),
		reprobeInFlight:      make(map[vaneMemberLease]uint64),
		capacityFailAt:       make(map[vaneCapNameIdentity]time.Time),
		reprobeBatchTimeout:  vaneReprobeBatchTimeout,
		capacityProbeTimeout: vaneRacingProbeTimeout,
		capacityAbandonGrace: vaneCapacityAbandonGrace,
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
	a.pruneRaceStateLocked(now)
	// Per-target dedup: this target already has a race running.
	if _, ok := a.racingRuntime.inFlightTargets[request.targetKey]; ok {
		a.racingRuntime.mu.Unlock()
		return false, "race-in-flight"
	}
	// Resource bound: independent targets race independently, but total
	// concurrent races stay capped so probes cannot burn the budget together.
	if len(a.racingRuntime.inFlightTargets) >= vaneRacingMaxConcurrentRaces {
		a.racingRuntime.mu.Unlock()
		return false, "race-concurrency-cap"
	}
	if until := a.racingRuntime.noWinnerUntil[request.targetKey]; until.After(now) {
		a.racingRuntime.mu.Unlock()
		return false, "no-winner-cooldown"
	}
	a.racingRuntime.nextTaskID++
	taskID := a.racingRuntime.nextTaskID
	a.racingRuntime.inFlightTargets[request.targetKey] = taskID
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
	// Only the owning task releases the target's slot: a newer race for the
	// same target cannot exist while this one holds it, but the check keeps a
	// stale finish from freeing a slot it does not own.
	if owner, ok := a.racingRuntime.inFlightTargets[request.targetKey]; ok && owner == taskID {
		delete(a.racingRuntime.inFlightTargets, request.targetKey)
	}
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
	// ROUND-DEADLINE: bound the whole round so a slow endpoint or a 416 retry
	// storm cannot hold a race slot for over a minute. Every phase (preflight
	// pool, full probes, compare wait, retries) runs on this ctx.
	roundCtx, roundCancel := context.WithTimeout(ctx, vaneRacingRoundTimeout)
	defer roundCancel()
	ctx = roundCtx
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
			callback(vaneRaceResult{request: request, taskID: taskID, winner: candidate.member, lowerBoundBPS: candidate.targetBPS, source: "target-evidence", hardCapped: candidate.hardCapped})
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
			callback(vaneRaceResult{request: request, taskID: taskID, winner: candidate.member, lowerBoundBPS: candidate.capabilityBPS, source: "capability-cache", hardCapped: candidate.hardCapped})
			return
		}
	}

	candidates = a.rotateRaceCandidates(request.targetKey, candidates, a.clock.Now())
	candidates, lastProbed = a.preflightRaceCandidatesWithCursor(ctx, candidates)
	if len(candidates) == 0 {
		a.recordRaceNoWinner(request, "preflight-failed", taskID)
		return
	}
	probeCandidates := firstRaceProbeCandidates(candidates)
	if len(probeCandidates) == 0 {
		a.recordRaceNoWinner(request, "cached-below-required", taskID)
		return
	}

	tickets := a.reserveRaceBudget(len(probeCandidates), a.clock.Now())
	if len(tickets) == 0 {
		a.diagnostics.record(vaneDiagnosticRecord{kind: "race-budget-denied", handoffID: taskID, target: request.target, bucket: request.targetKey.targetScope, port: request.port, from: request.current.name})
		a.recordRaceNoWinner(request, "budget-denied", taskID)
		return
	}
	probeCandidates = probeCandidates[:len(tickets)]
	lastProbed = probeCandidates[len(probeCandidates)-1].member

	type outcome struct {
		candidate vaneRaceCandidate
		result    vaneProbeResult
		ticket    vaneBudgetTicket
		startedAt time.Time
	}
	outcomes := make(chan outcome, len(probeCandidates))
	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()
	for index, candidate := range probeCandidates {
		ticket := tickets[index]
		go func(candidate vaneRaceCandidate, ticket vaneBudgetTicket) {
			probe := a.racing.probe
			if probe == nil {
				probe = probeVaneCapability
			}
			startedAt := a.clock.Now()
			result := probe(probeCtx, candidate.proxy, a.racing.url, ticket.bytes)
			a.settleRaceBudget(ticket, vaneProbeChargeBytes(ticket, result))
			outcomes <- outcome{candidate: candidate, result: result, ticket: ticket, startedAt: startedAt}
		}(candidate, ticket)
	}

	remaining := len(probeCandidates)
	// RACE-COMPARE: a time-bounded probe says nothing about a peer that is
	// still inside its own window — two time-hits finish at the same two
	// seconds, so completion order is handshake order, not speed. Hold the
	// first qualifying window result for one more window and keep the faster
	// lower bound. A cap-hit already outran what a window can measure, so it
	// decides at once.
	var best outcome
	bestSet := false
	var compare *time.Timer
	var compareC <-chan time.Time
	decide := false
	// bank books one finished probe's diagnostic and, when valid, its
	// capability record. validKind distinguishes a deciding probe
	// (race-probe-success) from a surplus one banked after the decision.
	bank := func(probed outcome, validKind string) {
		result := probed.result
		kind := "race-probe-invalid"
		if result.valid {
			kind = validKind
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
			to:         probed.candidate.member.name,
			bps:        result.lowerBoundBPS,
			totalBytes: result.bytes,
			age:        result.duration,
		})
		if result.valid && a.validateRaceWinner(request, probed.candidate.member) {
			a.racingRuntime.mu.Lock()
			a.recordCapabilityLocked(probed.candidate.member, vaneCapabilityRecord{
				lowerBoundBPS: result.lowerBoundBPS, bytes: result.bytes, capHit: result.capHit, observedAt: a.clock.Now(),
			}, probed.startedAt)
			a.racingRuntime.mu.Unlock()
		}
	}
	// bankCompleted drains probes that already finished into the channel
	// when the round ctx gives up. Their measurements were paid for;
	// dropping them unbanked re-probed the same nodes next round
	// (#270 item 26). Non-blocking: a probe still running is abandoned
	// as before, and no winner is decided here.
	bankCompleted := func() {
		for {
			select {
			case probed := <-outcomes:
				remaining--
				bank(probed, "race-probe-surplus")
			default:
				return
			}
		}
	}
	// absorb books one finished probe and reports whether the race can decide.
	absorb := func(probed outcome) bool {
		result := probed.result
		bank(probed, "race-probe-success")
		// The last outcome to land closes the race on whatever qualified before
		// it: an invalid peer arriving after a valid time-hit must not turn
		// that winner into "no qualified challenger".
		last := remaining == 0
		if !result.valid || result.lowerBoundBPS < request.requiredBPS {
			return last && bestSet
		}
		if !a.validateRaceWinner(request, probed.candidate.member) {
			stale = true
			a.recordRaceDiscardedStale(request, probed.candidate.member.name, taskID)
			return last && bestSet
		}
		if !bestSet || result.lowerBoundBPS > best.result.lowerBoundBPS {
			best, bestSet = probed, true
		}
		if remaining > 0 && !result.capHit && compare == nil {
			compare = time.NewTimer(vaneRacingCompareWait)
			compareC = compare.C
		}
		return last || result.capHit
	}
	for remaining > 0 {
		select {
		case <-ctx.Done():
			a.diagnostics.record(vaneDiagnosticRecord{kind: "race-canceled", reason: "group-canceled", handoffID: taskID, target: request.target, bucket: request.targetKey.targetScope, port: request.port, from: request.current.name})
			bankCompleted()
			a.abandonReservations(tickets)
			return
		case <-compareC:
			// The window closed; a peer landing on this very tick still counts.
			for remaining > 0 {
				select {
				case probed := <-outcomes:
					remaining--
					absorb(probed)
					continue
				default:
				}
				break
			}
			decide = true
		case probed := <-outcomes:
			remaining--
			decide = absorb(probed)
		}
		if !decide {
			continue
		}
		if compare != nil {
			compare.Stop()
		}
		probeCancel()
		noWinner = false
		a.recordRaceQualified(request, taskID, best.candidate.member, best.result.lowerBoundBPS, "probe")
		callback(vaneRaceResult{request: request, taskID: taskID, winner: best.candidate.member, lowerBoundBPS: best.result.lowerBoundBPS, source: "probe", hardCapped: best.candidate.hardCapped})
		for remaining > 0 {
			// The winner is already committed and probeCancel has fired;
			// draining only banks surplus measurements. A probe that
			// ignores cancellation must not hold the race slot past the
			// round deadline or group close — budget settlement happens
			// in the probe goroutine and the channel is buffered, so
			// abandoning the drain leaks neither.
			var drained outcome
			select {
			case <-ctx.Done():
				bankCompleted()
				a.abandonReservations(tickets)
				return
			case drained = <-outcomes:
			}
			remaining--
			// A probe that completed (cap-hit) before the winner fired
			// is a paid measurement: bank its capability instead of
			// re-probing the same node next round.
			bank(drained, "race-probe-surplus")
		}
		return
	}
	a.recordRaceNoWinner(request, "no-qualified-challenger", taskID)
}

// rotateRaceCandidates applies the target's identity-bound paid-probe cursor
// before preflight truncates the pool. Evidence fast paths run first, and the
// surviving full probes must not rotate a second time.
func (a *Vane) rotateRaceCandidates(target vaneTargetKey, candidates []vaneRaceCandidate, now time.Time) []vaneRaceCandidate {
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
	if start == 0 || start == len(candidates) {
		return candidates
	}
	rotated := make([]vaneRaceCandidate, 0, len(candidates))
	rotated = append(rotated, candidates[start:]...)
	return append(rotated, candidates[:start]...)
}

func firstRaceProbeCandidates(candidates []vaneRaceCandidate) []vaneRaceCandidate {
	selected := make([]vaneRaceCandidate, 0, vaneRacingMaxChallengers)
	for _, candidate := range candidates {
		if !candidate.capFresh {
			selected = append(selected, candidate)
			if len(selected) == vaneRacingMaxChallengers {
				break
			}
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
	scoring := vaneScoringForLow(a.flow.lowThroughputBPS)
	candidates := make([]vaneRaceCandidate, 0, len(proxies))
	a.mu.Lock()
	a.learning.mu.Lock()
	if request.generation != a.learningGeneration || request.generation != a.learning.generation || !a.memberLeaseCurrentLocked(request.current) {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return nil, "stale-generation"
	}
	// WEAK-HANDOFF-DEBT: materialize any deferred weak-handoff debt before
	// ranking race candidates, or the race could probe and crown the
	// unrested old node until the next pick or watchdog tick applied it.
	// Live only: an observe-mode race never steers shared state.
	if a.switchMode == vaneSwitchLive {
		a.applyWeakHandoffDebtsLocked()
	}
	// CENSUS: the race's cap fail-open must match pick's pool, not the probe
	// challenger subset filtered below (#306 P2-1). A capped winner is only
	// legitimate when every healthy candidate (current included) is capped.
	capPool := a.vaneCapPoolForLocked(proxies, vaneTransportTCP, now)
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
		snapshot := a.vaneSnapshotForLocked(proxy.Name(), identity, now)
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
		// Identity-gated like the commit-side gates: a cooldown recorded on the
		// endpoint a provider rebind replaced must not park the new incarnation.
		if state := a.nodes[member.name]; state != nil && (member.identity == "" || state.identity == member.identity) && state.cooldown.After(blockUntil) {
			blockUntil = state.cooldown
		}
		if a.nodeCoolingForIdentityLocked(member.name, member.identity, now) {
			commitBlocked = true
		}
		// Step 3: the loss and stall records stay observations — they only
		// filter or cool a challenger here and never write back to the failure
		// streak. The baseline path applies the same two guards in prepare
		// (TARGET-GUARDS); a frequent staller it skips lands here, parked.
		// Same lock (a.mu) and same read style as targetMemberBlockedLocked.
		if state, ok := a.targetFailures[vaneTargetFailureKey{target: request.targetKey, member: member}]; ok {
			if state.lossDegraded(now) {
				continue
			}
			// A frequent staller is not excluded: it is parked on its own
			// cooldown so an idle challenger wins the slot, while the
			// earliest-expiry fallback still recovers it when everyone cools.
			if state.stallFrequent(now) {
				if until := now.Add(vaneStallCooldown); until.After(blockUntil) {
					blockUntil = until
				}
			}
		}
		candidates = append(candidates, vaneRaceCandidate{
			proxy: proxy, member: member, targetBPS: targetBPS, targetFresh: targetFresh,
			scoreMicros: scoreVaneMetricsPartsWith(scoring, snapshot).total, blockUntil: blockUntil, commitBlocked: commitBlocked,
			delayZero: item.delay == 0, hardCapped: vaneLatencyHardCapped(snapshot),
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
		if ok && !capability.observedAt.IsZero() && !vaneFutureStamped(capability.observedAt, now) && now.Sub(capability.observedAt) <= vaneRacingCapabilityTTL {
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
	// LATENCY-CAP: pick refuses a node whose RTT EMA exceeds the hard cap,
	// but the race pool never checked it, so a 900ms node with a fast probe
	// (or a fresh capability record) could win the race and commit a handoff
	// pick would never choose — usually wasted at the claim guard, sometimes
	// landing the flow on the capped node. Filter capped challengers out of
	// the final pool, which covers both the probe and capability-cache
	// winner paths. capFallback must match pick's pool: if any healthy
	// candidate (current included) is uncapped, pick would never choose a
	// capped winner, so drop the capped ones here and refuse to race rather
	// than commit a hint pick would reject (#306 P2-1). When capPool.fallback()
	// is true every candidate is capped, so the fail-open pool stands.
	if !capPool.fallback() {
		uncapped := candidates[:0]
		for _, candidate := range candidates {
			if !candidate.hardCapped {
				uncapped = append(uncapped, candidate)
			}
		}
		candidates = uncapped
		if len(candidates) == 0 {
			return nil, "challengers-capped"
		}
	}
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
var vaneFreshCapabilityPool = sync.Pool{
	New: func() any {
		return make(map[vaneMemberLease]vaneFreshCapability, 32)
	},
}

// releaseVaneFreshCapabilities returns a fresh-capability snapshot map to
// the pool. The caller must not retain or read the map afterwards.
func releaseVaneFreshCapabilities(snapshot map[vaneMemberLease]vaneFreshCapability) {
	for key := range snapshot {
		delete(snapshot, key)
	}
	vaneFreshCapabilityPool.Put(snapshot)
}

func (a *Vane) snapshotFreshCapabilities(now time.Time) map[vaneMemberLease]vaneFreshCapability {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	fresh := vaneFreshCapabilityPool.Get().(map[vaneMemberLease]vaneFreshCapability)
	for member, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || vaneFutureStamped(record.observedAt, now) || now.Sub(record.observedAt) > vaneRacingCapabilityTTL {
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
// vaneCapNameIdentity keys the scoring capability index. Pick matches probe
// evidence by name+identity (the probed epoch goes stale after an innocent
// promotion), so the snapshot pre-selects the winning record per pair —
// newest observedAt, epoch breaks ties — instead of making every candidate
// scan the whole table.
type vaneCapNameIdentity struct {
	name     string
	identity string
}

type vaneScoringCapability struct {
	vaneFreshCapability
	epoch uint64
}

var vaneScoringCapabilityPool = sync.Pool{
	New: func() any {
		return make(map[vaneCapNameIdentity]vaneScoringCapability, 32)
	},
}

// releaseVaneScoringCapabilities returns a scoring snapshot map to the pool.
// The caller must not retain or read the map afterwards.
func releaseVaneScoringCapabilities(snapshot map[vaneCapNameIdentity]vaneScoringCapability) {
	for key := range snapshot {
		delete(snapshot, key)
	}
	vaneScoringCapabilityPool.Put(snapshot)
}

func (a *Vane) snapshotCapabilitiesForScoring(now time.Time) map[vaneCapNameIdentity]vaneScoringCapability {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	fresh := vaneScoringCapabilityPool.Get().(map[vaneCapNameIdentity]vaneScoringCapability)
	for member, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || vaneFutureStamped(record.observedAt, now) || now.Sub(record.observedAt) > 2*vaneRacingCapabilityTTL {
			continue
		}
		key := vaneCapNameIdentity{name: member.name, identity: member.identity}
		if current, ok := fresh[key]; ok &&
			(record.observedAt.Before(current.observedAt) ||
				(record.observedAt.Equal(current.observedAt) && member.epoch <= current.epoch)) {
			continue
		}
		fresh[key] = vaneScoringCapability{
			vaneFreshCapability: vaneFreshCapability{bps: record.lowerBoundBPS, capHit: record.capHit, observedAt: record.observedAt, demoted: record.demoted},
			epoch:               member.epoch,
		}
	}
	return fresh
}

// vaneProbeEvidenceFreshness grades probe evidence age: 1 through the fresh
// TTL, then a linear fade to 0 across one more TTL. The scoring path uses it
// as the estimate confidence so a proven node's advantage decays instead of
// vanishing at the TTL edge.
func vaneProbeEvidenceFreshness(now, observedAt time.Time) float64 {
	if vaneFutureStamped(observedAt, now) {
		return 0
	}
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

func (a *Vane) reserveRaceBudget(count int, now time.Time) []vaneBudgetTicket {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	return a.reserveRaceBudgetBytesLocked(count, vaneProbeLimitFor(a.racing.url), now)
}

// reserveRaceBudgetBytes reserves count reservations of per bytes each. The
// preflight stage uses a much smaller reservation than a full probe.
func (a *Vane) reserveRaceBudgetBytes(count int, per int64, now time.Time) []vaneBudgetTicket {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	return a.reserveRaceBudgetBytesLocked(count, per, now)
}

// vaneBudgetHourElapsed reports whether the hour boundary that startedAt's
// window sits in has lapsed by now. Truncate works on absolute (UTC) time, so
// the boundary is a UTC hour: in a whole-hour-offset zone (e.g. Asia/Shanghai,
// UTC+8) it coincides with the local calendar hour, and a window opened at
// 19:45 is spent once the clock passes 20:00; a half/quarter-hour-offset zone
// would see the reset offset from local midnight.
func vaneBudgetHourElapsed(startedAt, now time.Time) bool {
	if startedAt.IsZero() || !now.After(startedAt) {
		return false
	}
	start, end := startedAt.Truncate(time.Hour), now.Truncate(time.Hour)
	return end.After(start)
}

// Preserve outstanding reservations across rollover and conservatively charge
// a probe's entire result to its settlement hour, including any carry-in bytes.
// capacityReserved and reprobeReserved are outstanding reservations like
// reserved, so they carry over too: zeroing either let a cross-hour auxiliary
// settlement subtract from the new hour's reservations and over-allocate its
// sub-quota.
func (a *Vane) rolloverRaceBudgetLocked(now time.Time) {
	budget := &a.racingRuntime.budget
	if budget.startedAt.IsZero() {
		budget.startedAt = now
	} else if vaneBudgetHourElapsed(budget.startedAt, now) {
		budget.startedAt = now
		budget.used = 0
		budget.capacityUsed = 0
		budget.reprobeUsed = 0
		a.racingRuntime.budgetResets++
	}
	// A reservation whose goroutine died without settling would otherwise pin
	// its bytes forever (across every rollover, since reserved carries over on
	// purpose). Reap only wall-clock-stale orphans; a genuine in-flight
	// reservation is seconds old and survives the budget-hour rollover intact.
	a.reapStaleReservationsLocked()
}

// subFloorZero subtracts without underflowing the counter below zero.
func subFloorZero(value, subtract int64) int64 {
	if value >= subtract {
		return value - subtract
	}
	return 0
}

// reapStaleReservationsLocked releases reservations older than
// vaneRacingReservationMaxAge. Caller holds racingRuntime.mu.
func (a *Vane) reapStaleReservationsLocked() {
	if len(a.racingRuntime.reservations) == 0 {
		return
	}
	now := time.Now()
	for id, reservation := range a.racingRuntime.reservations {
		if reservation.at.IsZero() || now.Sub(reservation.at) <= vaneRacingReservationMaxAge {
			continue
		}
		a.releaseReservationLocked(reservation)
		delete(a.racingRuntime.reservations, id)
	}
}

// releaseReservationLocked refunds a reservation's bytes to the pool and its
// sub-quota WITHOUT booking used bytes: it is the abandon/reap path, where the
// measurement never happened (or its result was discarded), as opposed to a
// settle that books what the probe actually read.
func (a *Vane) releaseReservationLocked(reservation vaneBudgetReservation) {
	budget := &a.racingRuntime.budget
	budget.reserved = subFloorZero(budget.reserved, reservation.bytes)
	switch reservation.kind {
	case vaneBudgetKindCapacity:
		budget.capacityReserved = subFloorZero(budget.capacityReserved, reservation.bytes)
	case vaneBudgetKindReprobe:
		budget.reprobeReserved = subFloorZero(budget.reprobeReserved, reservation.bytes)
	}
}

// recordReservationLocked mints a ticket and records its ledger entry. Callers
// still adjust the reserved counters themselves so the reserve loops keep
// reading the same way they always did.
func (a *Vane) recordReservationLocked(bytes int64, kind vaneBudgetKind) vaneBudgetTicket {
	a.racingRuntime.reservationSeq++
	id := a.racingRuntime.reservationSeq
	if a.racingRuntime.reservations == nil {
		a.racingRuntime.reservations = make(map[uint64]vaneBudgetReservation)
	}
	a.racingRuntime.reservations[id] = vaneBudgetReservation{bytes: bytes, kind: kind, at: time.Now()}
	return vaneBudgetTicket{bytes: bytes, id: id}
}

func (a *Vane) reserveRaceBudgetBytesLocked(count int, per int64, now time.Time) []vaneBudgetTicket {
	if count <= 0 || per <= 0 {
		return nil
	}
	a.rolloverRaceBudgetLocked(now)
	budget := &a.racingRuntime.budget
	available := a.racing.budgetBytesHour - budget.used - budget.reserved
	minimum := vaneRacingMinimumReservation
	if per < minimum {
		minimum = per // A small endpoint needs only its advertised size.
	}
	limits := make([]vaneBudgetTicket, 0, count)
	for len(limits) < count && available >= minimum {
		limit := per
		if available < limit {
			limit = available
		}
		limits = append(limits, a.recordReservationLocked(limit, vaneBudgetKindRace))
		budget.reserved += limit
		available -= limit
	}
	return limits
}

// preflightRaceCandidatesWithCursor returns passing candidates in input order
// and the last funded member, so failed preflights also advance the next round.
// Each preflight reserves and settles its own bounded slice of the budget.
func (a *Vane) preflightRaceCandidatesWithCursor(ctx context.Context, candidates []vaneRaceCandidate) ([]vaneRaceCandidate, vaneMemberLease) {
	preflight := a.racing.preflight
	if preflight == nil || len(candidates) == 0 {
		return candidates, vaneMemberLease{}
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
		return candidates, vaneMemberLease{}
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
	tickets := a.reserveRaceBudgetBytes(len(pool), rangeBytes, a.clock.Now())
	if len(tickets) == 0 {
		return candidates, vaneMemberLease{}
	}
	pool = pool[:len(tickets)]
	type outcome struct {
		index int
		ok    bool
	}
	outcomes := make(chan outcome, len(pool))
	// Bounded dial concurrency (#270 item 82): the pool is eight wide,
	// but only vaneRacingPreflightMaxConcurrent handshakes run at once.
	sem := make(chan struct{}, vaneRacingPreflightMaxConcurrent)
	for index, candidate := range pool {
		ticket := tickets[index]
		go func(index int, c vaneRaceCandidate, ticket vaneBudgetTicket) {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				// Never dialed: no charge, no diagnostic, just report
				// not-passed so the collector can finish.
				a.settleRaceBudget(ticket, 0)
				outcomes <- outcome{index: index, ok: false}
				return
			}
			defer func() { <-sem }()
			result := preflight(ctx, c.proxy, a.racing.url, ticket.bytes)
			charge := result.bytes
			if !result.ok && result.bytes == 0 && result.reason != "canceled" {
				// Zero-byte failure floor, same rule as full probes
				// (#270 item 80).
				charge = vaneProbeChargeBytes(ticket, vaneProbeResult{reason: result.reason})
			}
			a.settleRaceBudget(ticket, charge)
			a.diagnostics.record(vaneDiagnosticRecord{
				kind: "preflight-probe", reason: result.reason,
				to: c.member.name, totalBytes: result.bytes,
			})
			outcomes <- outcome{index: index, ok: result.ok}
		}(index, candidate, ticket)
	}
	// BEST-FIRST-ORDER: the outcomes arrive in completion order, but the
	// caller picks the first two PASSING candidates for the full-speed
	// probe. Restoring the scored order here keeps the best candidates
	// under test instead of whichever two happened to finish first.
	passedFlags := make([]bool, len(pool))
	// ABANDON-ON-CANCEL: a preflight that ignores cancellation (stuck in
	// DialContext or a blocking Read) must not pin the race slot past the
	// round deadline or a cancel. Settlement runs in the probe goroutine
	// before its send and outcomes is buffered to len(pool), so dropping the
	// collection blocks neither that goroutine nor the budget release: the
	// reservation is settled when the probe finally returns, and a late send
	// lands in the buffer. A probe that never returns at all keeps its
	// reservation and its goroutine, but the race slot is still released.
	// Returning no candidates makes the caller record preflight-failed:
	// noWinner stays true (cooldown) and lastProbed stays empty, so the cursor
	// does not advance.
	for range pool {
		select {
		case <-ctx.Done():
			a.abandonReservations(tickets)
			return nil, vaneMemberLease{}
		case out := <-outcomes:
			if out.ok {
				passedFlags[out.index] = true
			}
		}
	}
	// SELECT-FAIRNESS: when ctx is already cancelled and outcomes is also
	// ready, select picks between the two cases at random, so the loop can
	// drain every outcome and hand a cancelled ctx to the caller — which would
	// then reserve a full probe round for a race that is already over. Check
	// once more after the collection so abandonment does not depend on which
	// case won; the result matches the ctx.Done() branch above.
	if ctx.Err() != nil {
		a.abandonReservations(tickets)
		return nil, vaneMemberLease{}
	}
	passed := make([]vaneRaceCandidate, 0, len(pool))
	for index, candidate := range pool {
		if passedFlags[index] {
			passed = append(passed, candidate)
		}
	}
	return passed, pool[len(pool)-1].member
}

// reserveCapacityBudgetBytes draws from a bounded slice of the same hourly
// pool (vaneRacingCapacityBudgetDivisor), so repeated low-throughput capacity
// probes cannot exhaust the budget the reconnect race needs. Bytes it spends
// still count against the shared used total; only the sub-quota is new.
func (a *Vane) reserveCapacityBudgetBytes(count int, per int64, now time.Time) []vaneBudgetTicket {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	budget := &a.racingRuntime.budget
	return a.reserveAuxiliaryBudgetBytesLocked(count, per, now, vaneRacingCapacityBudgetDivisor, vaneBudgetKindCapacity, &budget.capacityUsed, &budget.capacityReserved)
}

// reserveReprobeBudgetBytes is the background re-probe twin of the capacity
// reservation: missing-node evidence is useful, but it is auxiliary work and
// gets the same bounded slice so a real reconnect race keeps the rest of the
// hourly pool.
func (a *Vane) reserveReprobeBudgetBytes(count int, per int64, now time.Time) []vaneBudgetTicket {
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	budget := &a.racingRuntime.budget
	return a.reserveAuxiliaryBudgetBytesLocked(count, per, now, vaneReprobeBudgetDivisor, vaneBudgetKindReprobe, &budget.reprobeUsed, &budget.reprobeReserved)
}

func (a *Vane) reserveAuxiliaryBudgetBytesLocked(count int, per int64, now time.Time, divisor int64, kind vaneBudgetKind, used, reserved *int64) []vaneBudgetTicket {
	if count <= 0 || per <= 0 || divisor <= 0 {
		return nil
	}
	a.rolloverRaceBudgetLocked(now)
	budget := &a.racingRuntime.budget
	available := a.racing.budgetBytesHour - budget.used - budget.reserved
	quota := a.racing.budgetBytesHour / divisor
	if quota < per {
		// A tiny configured pool must still allow at least one check.
		quota = per
	}
	if auxiliaryAvailable := quota - *used - *reserved; auxiliaryAvailable < available {
		available = auxiliaryAvailable
	}
	// ALL-OR-NOTHING: auxiliary probes are compared against a threshold
	// (capacity: paced when bps >= 2x refBPS), so a truncated reservation is
	// not a weaker version of the same measurement — it is a different one.
	// A 512KiB burst timed against the 100ms floor reads as ~41.9Mbps without
	// being sustainable, and both consumers book a valid reading as a full
	// one (capacity sets measured/paced; re-probe writes a capability and
	// burns the 30-minute attempt cooldown). The race side may share a
	// truncated limit because every candidate is measured identically, but a
	// partial auxiliary window must not masquerade as a full one: fund the
	// whole per-probe window or nothing. per is already clamped to the
	// endpoint's advertised size (<= 2MiB), so a genuinely small endpoint
	// still gets its full window.
	limits := make([]vaneBudgetTicket, 0, count)
	for len(limits) < count && available >= per {
		limits = append(limits, a.recordReservationLocked(per, kind))
		budget.reserved += per
		*reserved += per
		available -= per
	}
	return limits
}

func (a *Vane) settleCapacityBudget(ticket vaneBudgetTicket, actual int64) {
	a.settleBudgetLocked(ticket, actual, vaneBudgetKindCapacity)
}

func (a *Vane) settleReprobeBudget(ticket vaneBudgetTicket, actual int64) {
	a.settleBudgetLocked(ticket, actual, vaneBudgetKindReprobe)
}

func (a *Vane) settleRaceBudget(ticket vaneBudgetTicket, actual int64) {
	a.settleBudgetLocked(ticket, actual, vaneBudgetKindRace)
}

// abandonReservations releases every still-open reservation in tickets without
// booking any used bytes. It is safe to pass the whole set a reserve call
// returned: settled tickets are already gone from the ledger, so only the ones
// an abandoned probe still holds are refunded. This is what makes a
// ctx.Done/deadline exit reclaim the budget immediately instead of waiting for
// each stuck goroutine to return - and because the entry is deleted here, a
// probe that finishes later books its used bytes without a second reserved
// deduction.
func (a *Vane) abandonReservations(tickets []vaneBudgetTicket) {
	if len(tickets) == 0 {
		return
	}
	a.racingRuntime.mu.Lock()
	defer a.racingRuntime.mu.Unlock()
	for _, ticket := range tickets {
		if ticket.id == 0 {
			continue
		}
		if reservation, ok := a.racingRuntime.reservations[ticket.id]; ok {
			a.releaseReservationLocked(reservation)
			delete(a.racingRuntime.reservations, ticket.id)
		}
	}
}

// settleBudgetLocked books one finished probe. It releases the reservation's
// reserved bytes and charges the bytes actually read to used (and the matching
// sub-quota). A zero-id ticket (tests) releases against budget.reserved
// directly. A ticket whose ledger entry is gone (already abandoned or reaped)
// must NOT deduct reserved again - that would steal from other live
// reservations - but the bytes really were transferred, so used still grows.
//
// HARD-CAP: that late charge must not breach the hourly pool. After abandon or
// reap the freed bytes can already be reserved again by another probe, so
// booking the old probe's full actual on top of them would let used exceed
// budgetBytesHour (and the sub-quota slice). The charge is therefore clamped
// to the headroom left after the release: budgetBytesHour - used - reserved,
// and the matching sub-quota headroom. For a live reservation the headroom is
// always at least its own reservation, so this is a no-op on the normal path;
// for an abandoned ticket it means a late probe can only spend what nobody
// else holds, and the invariant used+reserved <= limit holds on every path.
func (a *Vane) settleBudgetLocked(ticket vaneBudgetTicket, actual int64, kind vaneBudgetKind) {
	reserved := ticket.bytes
	if actual < 0 {
		actual = 0
	}
	if actual > reserved {
		actual = reserved
	}
	a.racingRuntime.mu.Lock()
	budget := &a.racingRuntime.budget
	a.rolloverRaceBudgetLocked(a.clock.Now())
	if ticket.id == 0 {
		budget.reserved = subFloorZero(budget.reserved, reserved)
		switch kind {
		case vaneBudgetKindCapacity:
			budget.capacityReserved = subFloorZero(budget.capacityReserved, reserved)
		case vaneBudgetKindReprobe:
			budget.reprobeReserved = subFloorZero(budget.reprobeReserved, reserved)
		}
	} else if reservation, ok := a.racingRuntime.reservations[ticket.id]; ok {
		budget.reserved = subFloorZero(budget.reserved, reservation.bytes)
		switch reservation.kind {
		case vaneBudgetKindCapacity:
			budget.capacityReserved = subFloorZero(budget.capacityReserved, reservation.bytes)
		case vaneBudgetKindReprobe:
			budget.reprobeReserved = subFloorZero(budget.reprobeReserved, reservation.bytes)
		}
		delete(a.racingRuntime.reservations, ticket.id)
	}
	actual = a.clampSettlementToHeadroomLocked(actual, kind, reserved)
	budget.used += actual
	switch kind {
	case vaneBudgetKindCapacity:
		budget.capacityUsed += actual
	case vaneBudgetKindReprobe:
		budget.reprobeUsed += actual
	}
	a.racingRuntime.mu.Unlock()
}

// clampSettlementToHeadroomLocked bounds one settlement charge by the bytes
// still unreserved in the hourly pool and, for auxiliary probes, in their
// sub-quota slice. Caller holds racingRuntime.mu.
func (a *Vane) clampSettlementToHeadroomLocked(actual int64, kind vaneBudgetKind, reserved int64) int64 {
	if actual <= 0 {
		return 0
	}
	limit := a.racing.budgetBytesHour
	if limit <= 0 {
		return actual
	}
	budget := &a.racingRuntime.budget
	headroom := limit - budget.used - budget.reserved
	switch kind {
	case vaneBudgetKindCapacity:
		if auxiliary := auxiliaryHeadroomLocked(limit, vaneRacingCapacityBudgetDivisor, reserved, budget.capacityUsed, budget.capacityReserved); auxiliary < headroom {
			headroom = auxiliary
		}
	case vaneBudgetKindReprobe:
		if auxiliary := auxiliaryHeadroomLocked(limit, vaneReprobeBudgetDivisor, reserved, budget.reprobeUsed, budget.reprobeReserved); auxiliary < headroom {
			headroom = auxiliary
		}
	}
	if headroom < 0 {
		headroom = 0
	}
	if actual > headroom {
		actual = headroom
	}
	return actual
}

// auxiliaryHeadroomLocked mirrors reserveAuxiliaryBudgetBytesLocked's slice
// sizing (including its tiny-pool floor of one full probe window) and returns
// how many bytes remain unreserved in that slice. Caller holds racingRuntime.mu.
func auxiliaryHeadroomLocked(limit, divisor, reserved, used, outstanding int64) int64 {
	if divisor <= 0 {
		return 0
	}
	quota := limit / divisor
	if quota < reserved {
		quota = reserved
	}
	headroom := quota - used - outstanding
	if headroom < 0 {
		return 0
	}
	return headroom
}

// recordCapabilityLocked banks one probe measurement unless a newer
// measurement already landed while this probe was running. A probe's
// result describes the window starting at measuredFrom, so a record
// observed after that instant is fresher evidence and must not be
// overwritten by the older window finishing late (#270 item 23: a
// background re-probe used to clobber a race measurement taken during
// its run, restamping the stale value as now). A future-stamped
// incumbent is corrupt evidence (item 22) and never blocks the write.
// Caller holds racingRuntime.mu; returns whether the record landed.
func (a *Vane) recordCapabilityLocked(member vaneMemberLease, record vaneCapabilityRecord, measuredFrom time.Time) bool {
	if existing, ok := a.racingRuntime.capabilities[member]; ok &&
		!existing.observedAt.IsZero() && existing.observedAt.After(measuredFrom) &&
		!vaneFutureStamped(existing.observedAt, record.observedAt) {
		return false
	}
	a.racingRuntime.capabilities[member] = record
	a.pruneCapabilitiesLocked(record.observedAt)
	return true
}

// vaneProbeFailureFloorBytes is the minimum charge for a failed probe
// that read no body bytes: roughly the dial + TLS handshake + headers it
// did move, which body-only accounting never sees. Sized so a dead node
// is bounded by the budget (a two-probe race round of pure failures
// costs 32KiB, ~2000 such rounds per 64MiB hour) without letting the
// floor itself distort the pool the way a 64KiB minimum would.
const vaneProbeFailureFloorBytes = int64(16 * 1024)

// vaneProbeChargeBytes is what a finished probe books against the budget:
// the bytes actually read, except that a failed probe that read nothing
// still pays vaneProbeFailureFloorBytes. Booking it at zero let a dead
// node be re-probed without bound (#270 item 80). The floor is capped by
// the ticket so a small endpoint never overpays. Canceled probes are
// exempt: the round was abandoned, not measured.
func vaneProbeChargeBytes(ticket vaneBudgetTicket, result vaneProbeResult) int64 {
	if result.valid || result.bytes > 0 || result.reason == "canceled" {
		return result.bytes
	}
	if ticket.bytes < vaneProbeFailureFloorBytes {
		return ticket.bytes
	}
	return vaneProbeFailureFloorBytes
}

func (a *Vane) pruneCapabilitiesLocked(now time.Time) {
	// CAPABILITY-FADE-WINDOW: records are kept for two TTLs so the pick
	// scorer can fade probe evidence gradually instead of dropping it at the
	// hard edge (2026-12-03 evening oscillation). Consumers that need "still
	// fresh" semantics check the TTL themselves — race candidate capping and
	// preflight unknown filtering do — so keeping fade-window records here
	// changes memory only, not freshness decisions.
	for key, record := range a.racingRuntime.capabilities {
		if record.observedAt.IsZero() || vaneFutureStamped(record.observedAt, now) || now.Sub(record.observedAt) > 2*vaneRacingCapabilityTTL {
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
// over the post-warmup window, so slow start does not drag it down. The tail
// is trusted once half a mebibyte follows the warmup: that is about what the
// 2MiB capacity check leaves, and timing that check over the whole read
// measured the ramp instead of the node (a 35Mbps high-RTT node read 7Mbps).
//
// A read that stopped earlier — the 2s probe window or the 8s probe timeout
// fired, or the remaining budget or a short endpoint left only a small byte
// limit — is deliberately timed over the whole read, slow start included, and
// therefore errs low, matching vaneProbeBoundDuration. The bytes left after
// the warmup on such a read are only one or two RTTs of burst; timing them
// alone would overstate the rate, and an overstated rate moves traffic onto a
// node that cannot sustain it, which is worse than understating a node's rate.
func vaneProbeSteadyRate(total, warmupTotal int64, elapsed, warmupElapsed time.Duration) (float64, time.Duration) {
	window := elapsed - warmupElapsed
	// A doubled total is the wrong test: warmup is recorded at the first
	// read past 1MiB, so a 2MiB-capped probe never reaches 2*warmupTotal.
	if warmupTotal <= 0 || total-warmupTotal < 512*1024 || window < vaneRacingProbeMinDuration {
		duration := vaneProbeBoundDuration(elapsed)
		return 8 * float64(total) / duration.Seconds(), duration
	}
	duration := vaneProbeBoundDuration(window)
	return 8 * float64(total-warmupTotal) / duration.Seconds(), duration
}

// vaneProbeEvidenceInsufficient reports whether a 2s time-hit window is too
// small to be a distinguishable throughput window while also having taken less
// than the measurement floor's worth of time. On the time-hit branch the read
// necessarily ran the full probe window, so in practice elapsed already exceeds
// vaneRacingProbeMinDuration and this returns false: a small body there is a
// slow node and its rate is a conservative lower bound (the formula divides by
// the whole read), which is safe evidence. The elapsed guard only catches a
// degenerate early window.
func vaneProbeEvidenceInsufficient(total int64, elapsed time.Duration) bool {
	return total < vaneRacingProbeMinEvidenceBytes && elapsed < vaneRacingProbeMinDuration
}

// vaneProbeCapEvidenceInsufficient reports whether a cap-hit or read-timeout
// measurement read too few bytes to describe a sustained transfer. Those two
// branches do NOT get the elapsed exemption above: they end on the byte limit
// (or a connection deadline) rather than on the 2s window, so a truncated
// reservation, a small ContentLength clamp, or a slow-header-then-body-burst
// can finish well past vaneRacingProbeMinDuration while still producing a
// 100ms-floor rate far above what the node sustains (512KiB over 189ms reads as
// ~22Mbps). Any body below vaneRacingProbeMinEvidenceBytes is therefore
// insufficient here — no capability, no instant win, no rate.
func vaneProbeCapEvidenceInsufficient(total int64) bool {
	return total < vaneRacingProbeMinEvidenceBytes
}

func preflightVaneCandidate(ctx context.Context, proxy C.Proxy, endpoint *url.URL, byteLimit int64) vanePreflightResult {
	return preflightVaneCandidateWithTLSConfig(ctx, proxy, endpoint, byteLimit, nil)
}

// preflightVaneCandidateWithTLSConfig lets tests pin the TLS trust pool;
// production callers pass nil for the default config.
func preflightVaneCandidateWithTLSConfig(ctx context.Context, proxy C.Proxy, endpoint *url.URL, byteLimit int64, tlsConfig *tls.Config) vanePreflightResult {
	if proxy == nil || endpoint == nil || endpoint.Scheme != "https" || byteLimit <= 0 {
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
	metadata := C.Metadata{NetWork: C.TCP, Type: C.INNER}
	if err := metadata.SetRemoteAddress(net.JoinHostPort(endpoint.Hostname(), strconv.Itoa(int(port)))); err != nil {
		return vanePreflightResult{reason: "invalid-address"}
	}
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName: endpoint.Hostname(),
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
	}

	rangeBytes := vanePreflightRangeFor(endpoint)
	if byteLimit < rangeBytes {
		rangeBytes = byteLimit
	}
	result, retryBytes := preflightVaneRange(ctx, proxy, metadata, endpoint, rangeBytes, tlsConfig)
	// A 416 body is not read. Retry on a fresh connection with a smaller Range
	// covered by the same reservation. The old single retry discarded the second
	// attempt's retryBytes, so a server that answered 416 without a Content-Range
	// header (where we can only guess rangeBytes/4) kept exceeding a tiny object
	// and a good small endpoint was failed. Loop a few shrinking steps instead.
	// Each phase has its own budget, so the retries run on the parent ctx.
	for attempts := 0; attempts < vaneRacingPreflight416MaxRetries && retryBytes > 0 && ctx.Err() == nil; attempts++ {
		rangeBytes = retryBytes
		result, retryBytes = preflightVaneRange(ctx, proxy, metadata, endpoint, rangeBytes, tlsConfig)
	}
	return result
}

// preflightVaneRange owns one connection. A nonzero second result suggests a
// smaller Range after a 416; the caller decides whether to retry.
func preflightVaneRange(ctx context.Context, proxy C.Proxy, metadata C.Metadata, endpoint *url.URL, rangeBytes int64, tlsConfig *tls.Config) (vanePreflightResult, int64) {
	dialCtx, cancelDial := context.WithTimeout(ctx, vaneRacingPreflightTimeout)
	defer cancelDial()
	conn, err := proxy.DialContext(dialCtx, &metadata)
	if err != nil {
		return vanePreflightResult{reason: "dial-error"}, 0
	}
	if conn == nil {
		return vanePreflightResult{reason: "nil-connection"}, 0
	}
	var body io.ReadCloser
	defer func() {
		// Close the connection first so Body.Close cannot drain past the cap.
		_ = conn.Close()
		if body != nil {
			_ = body.Close()
		}
	}()

	tlsConn := tls.Client(conn, tlsConfig)
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, vaneRacingPreflightTimeout)
	handshakeStarted := time.Now()
	err = tlsConn.HandshakeContext(handshakeCtx)
	cancelHandshake()
	if err != nil {
		return vanePreflightResult{reason: "tls-error"}, 0
	}
	handshakeElapsed := time.Since(handshakeStarted)
	if negotiated := tlsConn.ConnectionState().NegotiatedProtocol; negotiated != "" && negotiated != "http/1.1" {
		return vanePreflightResult{reason: "alpn-mismatch"}, 0
	}

	transferBudget := vaneRacingPreflightTimeout
	if scaled := handshakeElapsed * vaneRacingPreflightTransferRTTFactor; scaled > transferBudget {
		transferBudget = scaled
	}
	if transferBudget > vaneRacingPreflightTransferCap {
		transferBudget = vaneRacingPreflightTransferCap
	}
	probeCtx, cancel := context.WithTimeout(ctx, transferBudget)
	defer cancel()
	deadline, _ := probeCtx.Deadline()
	_ = conn.SetDeadline(deadline) // Some proxy connections rely on cancellation instead.
	stop := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stop()

	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return vanePreflightResult{reason: "request-error"}, 0
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=0-%d", rangeBytes-1))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "mihomo-vane-racing/1")
	request.Close = true
	started := time.Now()
	if err := request.Write(tlsConn); err != nil {
		return vanePreflightResult{reason: "write-error"}, 0
	}
	headerReader := &vaneBoundedHeaderReader{r: tlsConn, n: vaneRacingMaxHeaderBytes}
	response, err := http.ReadResponse(bufio.NewReader(headerReader), request)
	headerReader.n = -1 // headers parsed: stream the body unthrottled
	if err != nil {
		return vanePreflightResult{reason: "response-error"}, 0
	}
	body = response.Body
	if response.StatusCode == http.StatusRequestedRangeNotSatisfiable && rangeBytes > 1 {
		smaller := rangeBytes / 4
		if smaller == 0 {
			smaller = 1
		}
		if rawSize, ok := strings.CutPrefix(response.Header.Get("Content-Range"), "bytes */"); ok {
			if size, err := strconv.ParseInt(rawSize, 10, 64); err == nil && size >= 0 && size < rangeBytes {
				smaller = size
			}
		}
		return vanePreflightResult{reason: "non-2xx"}, smaller
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return vanePreflightResult{reason: "non-2xx"}, 0
	}
	// PREFLIGHT-READ-IDLE (#255): cap each blocking body Read at one idle
	// window. A silently stalled body ends near 2s instead of holding until the
	// ≤12s transfer budget; a peer that keeps trickling returns sooner, and the
	// same transfer budget still bounds the total.
	var read int64
	var readErr error
	buffer := make([]byte, 32*1024)
	for read < rangeBytes {
		_ = conn.SetReadDeadline(time.Now().Add(vaneRacingPreflightReadIdle))
		want := int64(len(buffer))
		if remaining := rangeBytes - read; remaining < want {
			want = remaining
		}
		n, err := body.Read(buffer[:want])
		if n == 0 && err == nil {
			// Mirror the full probe's zero-progress guard (#255 review): a reader
			// that keeps returning (0, nil) would otherwise spin until the
			// transfer budget. TLS http bodies never do this in practice, but the
			// guard makes the loop bounded on its own.
			return vanePreflightResult{reason: "zero-progress", bytes: read}, 0
		}
		read += int64(n)
		if err != nil {
			readErr = err
			break
		}
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return vanePreflightResult{reason: "read-error", bytes: read}, 0
	}
	if read == 0 {
		return vanePreflightResult{reason: "empty-body"}, 0
	}
	// A short successful response proves reachability, not throughput.
	if read >= vaneRacingPreflightMinRateBytes {
		minBPS := vaneRacingPreflightMinBPS
		if handshakeElapsed >= vaneRacingPreflightSlowHandshake {
			minBPS /= 2
		}
		if 8*float64(read)/vaneProbeBoundDuration(time.Since(started)).Seconds() < minBPS {
			return vanePreflightResult{reason: "slow-start", bytes: read}, 0
		}
	}
	return vanePreflightResult{ok: true, reason: "range", bytes: read}, 0
}

// vaneEndpointBytes is the body size a racing endpoint declares through its
// `bytes` query parameter; 0 when it declares nothing usable.
func vaneEndpointBytes(endpoint *url.URL) int64 {
	if endpoint == nil {
		return 0
	}
	raw := endpoint.Query().Get("bytes")
	if raw == "" {
		return 0
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		// Tell a broken endpoint declaration apart from "no declaration":
		// the fallback stays the full window either way.
		log.Debugln("Vane: racing-url bytes=%q is not a positive integer, using the full windows", raw)
		return 0
	}
	return parsed
}

// vaneProbeLimitFor caps a full probe at what the endpoint can serve. A body
// shorter than the window used to end every probe in early-eof, which reads as
// a failed node, while its reservation still held the full window.
func vaneProbeLimitFor(endpoint *url.URL) int64 {
	if size := vaneEndpointBytes(endpoint); size > 0 && size < vaneRacingProbeByteCap {
		return size
	}
	return vaneRacingProbeByteCap
}

// vanePreflightRangeFor clamps the preflight Range to what the endpoint
// advertises, so a racing-url smaller than the preflight window cannot make
// every preflight fail with an empty body.
func vanePreflightRangeFor(endpoint *url.URL) int64 {
	limit := vaneProbeLimitFor(endpoint)
	if limit > vaneRacingPreflightRangeBytes {
		limit = vaneRacingPreflightRangeBytes
	}
	return limit
}

// errVaneHeaderTooLarge is returned by vaneBoundedHeaderReader once the header
// budget is spent, so http.ReadResponse fails fast instead of buffering an
// unbounded header.
var errVaneHeaderTooLarge = errors.New("vane: probe response headers exceed limit")

// vaneBoundedHeaderReader caps how many bytes http.ReadResponse may pull while
// it parses response headers. Go's textproto caps headers at ~10MB, which is
// far more than a throughput probe needs; this tightens it to
// vaneRacingMaxHeaderBytes. Once the header phase is done the caller sets
// n = -1 so the body streams without a limit.
type vaneBoundedHeaderReader struct {
	r io.Reader
	n int64 // remaining header budget; < 0 means unbounded (body phase)
}

func (l *vaneBoundedHeaderReader) Read(p []byte) (int, error) {
	if l.n == 0 {
		return 0, errVaneHeaderTooLarge
	}
	if l.n > 0 && int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	if l.n > 0 {
		l.n -= int64(n)
	}
	return n, err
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
	var body io.ReadCloser
	defer func() {
		// Stop network reads before Body.Close can drain an unaccounted tail.
		_ = conn.Close()
		if body != nil {
			_ = body.Close()
		}
	}()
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
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return vaneProbeResult{reason: "write-timeout"}
		}
		return vaneProbeResult{reason: "write-error"}
	}
	headerReader := &vaneBoundedHeaderReader{r: tlsConn, n: vaneRacingMaxHeaderBytes}
	response, err := http.ReadResponse(bufio.NewReader(headerReader), request)
	headerReader.n = -1 // headers parsed: stream the body unthrottled
	if err != nil {
		if errors.Is(probeCtx.Err(), context.Canceled) {
			return vaneProbeResult{reason: "canceled"}
		}
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return vaneProbeResult{reason: "header-timeout"}
		}
		return vaneProbeResult{reason: "response-error"}
	}
	body = response.Body
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return vaneProbeResult{reason: "redirect-disallowed"}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return vaneProbeResult{reason: "non-2xx"}
	}
	// SHORT-BODY: a real file smaller than the window (and without a declared
	// bytes= param) ends in io.EOF before byteLimit, which used to read as a
	// failed node and silently disabled racing. Clamp the window to the
	// advertised body length so a short endpoint measures its real steady rate
	// instead of ending in early-eof.
	if response.ContentLength > 0 && response.ContentLength < byteLimit {
		byteLimit = response.ContentLength
	}
	started := time.Now()
	buffer := make([]byte, 32*1024)
	var total int64
	var warmupAt time.Time
	var warmupTotal int64
	for total < byteLimit {
		// PROBE-READ-IDLE: cap each blocking body Read at one probe window so a
		// silently stalled peer (zero bytes after the header) ends the window
		// near 2s instead of holding until the 8s connection deadline. A peer
		// that keeps trickling returns sooner and the window check below still
		// ends the probe on time.
		_ = conn.SetReadDeadline(time.Now().Add(vaneRacingProbeReadIdle))
		if time.Since(started) >= vaneRacingProbeDuration {
			if total == 0 {
				return vaneProbeResult{reason: "zero-bytes", duration: time.Since(started)}
			}
			warmupElapsed := time.Duration(0)
			if warmupTotal > 0 {
				warmupElapsed = warmupAt.Sub(started)
			}
			elapsed := time.Since(started)
			if vaneProbeEvidenceInsufficient(total, elapsed) {
				return vaneProbeResult{reason: "insufficient-window", bytes: total, duration: elapsed}
			}
			rate, duration := vaneProbeSteadyRate(total, warmupTotal, elapsed, warmupElapsed)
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
			elapsed := time.Since(started)
			if vaneProbeCapEvidenceInsufficient(total) {
				return vaneProbeResult{reason: "insufficient-window", bytes: total, duration: elapsed}
			}
			rate, duration := vaneProbeSteadyRate(total, warmupTotal, elapsed, warmupAt.Sub(started))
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
					if vaneProbeCapEvidenceInsufficient(total) {
						return vaneProbeResult{reason: "insufficient-window", bytes: total, duration: duration}
					}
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
