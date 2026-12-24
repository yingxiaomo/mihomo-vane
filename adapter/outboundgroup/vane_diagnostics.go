package outboundgroup

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

const (
	VaneDiagnosticsSchemaVersion = 3

	// vaneBaselineTokenIDBase offsets baseline reconnect token IDs far away
	// from the race task ID space (nextTaskID counts up from 1), so a stale
	// race settlement can never present an ID that matches a live baseline
	// lease. The offset only shapes the ID namespace; Sequence-derived IDs
	// remain purely a diagnostics display concern.
	vaneBaselineTokenIDBase = uint64(1) << 40
)

// VaneDiagnosticCounters contains cumulative Vane observations.
// Counters live in memory only: every NewVane starts them at zero, so a
// config reload or process restart resets them. They are observations only
// and never participate in selection.
type VaneDiagnosticCounters struct {
	Flows                  uint64 `json:"flows"`
	ThroughputSamples      uint64 `json:"throughputSamples"`
	ThroughputMissingPicks uint64 `json:"throughputMissingPicks"`
	LowThroughputSamples   uint64 `json:"lowThroughputSamples"`
	LowWindowsByLoss       uint64 `json:"lowWindowsByLoss"`
	LowWindowsByLatency    uint64 `json:"lowWindowsByLatency"`
	LatencyCapExcluded     uint64 `json:"latencyCapExcluded"`
	BufferCreditDeferrals  uint64 `json:"bufferCreditDeferrals"`
	ReconnectSuppressed    uint64 `json:"reconnectSuppressed"`
	ReconnectPrepared      uint64 `json:"reconnectPrepared"`
	ReconnectCommitted     uint64 `json:"reconnectCommitted"`
	ReconnectRejected      uint64 `json:"reconnectRejected"`
	HandoffSelections      uint64 `json:"handoffSelections"`
	HandoffMeasured        uint64 `json:"handoffMeasured"`
	HandoffDialFailed      uint64 `json:"handoffDialFailed"`
	ChurnCandidates        uint64 `json:"churnCandidates"`
	ChurnSuspected         uint64 `json:"churnSuspected"`
	ChurnResets            uint64 `json:"churnResets"`
	ExplorationSelections  uint64 `json:"explorationSelections"`
	ExplorationSucceeded   uint64 `json:"explorationSucceeded"`
	ExplorationFailed      uint64 `json:"explorationFailed"`
	ExplorationNeutral     uint64 `json:"explorationNeutral"`
	ProbeCount             uint64 `json:"probeCount"`
	ProbeSuccess           uint64 `json:"probeSuccess"`
	ProbeInvalid           uint64 `json:"probeInvalid"`
	ProbeCanceled          uint64 `json:"probeCanceled"`
	ProbeBytes             uint64 `json:"probeBytes"`
	WouldHandoff           uint64 `json:"wouldHandoff"`
	HandoffCommitted       uint64 `json:"handoffCommitted"`
	ReconnectSelected      uint64 `json:"reconnectSelected"`
	ReconnectPositive      uint64 `json:"reconnectPositive"`
	HandoffImproved        uint64 `json:"handoffImproved"`
	HandoffNoGain          uint64 `json:"handoffNoGain"`
	HandoffFailed          uint64 `json:"handoffFailed"`
	HandoffCancelled       uint64 `json:"handoffCancelled"`
	HandoffExpired         uint64 `json:"handoffExpired"`
	HandoffDiscarded       uint64 `json:"handoffDiscarded"`
	HandoffInsufficient    uint64 `json:"handoffInsufficient"`
	StallAliveEscalated    uint64 `json:"stallAliveEscalated"`
	// LongStallEscalated counts the token-less long-stall rescue: a live
	// path silent past the long line with no handoff token to rescue it.
	// It is distinct from StallAliveEscalated, which counts the
	// unmeasured-landing valve path — the two escalations must be told
	// apart in counters, not just in the log.
	LongStallEscalated     uint64 `json:"longStallEscalated"`
	RaceBudgetDenied       uint64 `json:"raceBudgetDenied"`
	ProbeSkippedNoEvidence uint64 `json:"probeSkippedNoEvidence"`
	RaceNoWinner           uint64 `json:"raceNoWinner"`
	RaceStaleGeneration    uint64 `json:"raceStaleGeneration"`
	LossSamples            uint64 `json:"lossSamples"`
	LossUnsupported        uint64 `json:"lossUnsupported"`
	StallSuspected         uint64 `json:"stallSuspected"`
	StallAttempts          uint64 `json:"stallAttempts"`
	// VERIFY-STALL: liveness handshakes behind a silent flow and their
	// verdicts. VERIFY-PACED: capacity checks behind a low window; "paced"
	// means the node had headroom and the client was pacing itself.
	LivenessChecks  uint64 `json:"livenessChecks"`
	LivenessAlive   uint64 `json:"livenessAlive"`
	LivenessDead    uint64 `json:"livenessDead"`
	CapacityChecks  uint64 `json:"capacityChecks"`
	CapacityPaced   uint64 `json:"capacityPaced"`
	CapacityLimited uint64 `json:"capacityLimited"`
	// CapacityStale counts checks whose verdict was discarded because the low
	// episode it arbitrated had already ended (recovery, close, abort, or a new
	// round). The probe ran but booked nothing: filing it as Paced/Limited
	// credited a verdict the flow never used, and Unmeasured would deny that
	// the node was tested at all.
	CapacityStale uint64 `json:"capacityStale"`
	// CapacityUnmeasured counts checks that never tested the node
	// ("no-proxy", "budget-denied", "probe-invalid"): no verdict, so they
	// belong in neither Paced nor Limited. Paced + Limited + Unmeasured +
	// Stale == Checks, always.
	CapacityUnmeasured uint64 `json:"capacityUnmeasured"`
	// Background re-probe counters are separate from race ProbeCount: filling
	// missing evidence must not inflate the reconnect race's success rate.
	ReprobeCount        uint64 `json:"reprobeCount"`
	ReprobeSuccess      uint64 `json:"reprobeSuccess"`
	ReprobeInvalid      uint64 `json:"reprobeInvalid"`
	ReprobeCanceled     uint64 `json:"reprobeCanceled"`
	ReprobeBytes        uint64 `json:"reprobeBytes"`
	ReprobeBudgetDenied uint64 `json:"reprobeBudgetDenied"`
	// Preflight and capacity probes spend from the same hourly pool as the
	// race probe, so their bytes are counted beside ProbeBytes/ReprobeBytes
	// instead of vanishing from the spend picture (#270 item 24): total
	// probe spend is ProbeBytes + ReprobeBytes + PreflightBytes +
	// CapacityBytes. CapacityBytes is booked on the capacity-check record
	// (the settled, clamped byte count), PreflightBytes on preflight-probe.
	PreflightCount uint64 `json:"preflightCount"`
	PreflightBytes uint64 `json:"preflightBytes"`
	CapacityBytes  uint64 `json:"capacityBytes"`
	// ProbeInvalidReasons splits ProbeInvalid by probe failure reason, so a
	// rotated event ring can no longer erase why probes failed.
	ProbeInvalidReasons map[string]uint64 `json:"probeInvalidReasons"`
}

type VaneDiagnosticConfig struct {
	FlowEnabled                   bool     `json:"flowEnabled"`
	FlowDomains                   []string `json:"flowDomains"`
	LowThroughputBPS              float64  `json:"lowThroughputBps"`
	LowWindows                    int      `json:"lowWindows"`
	MaxLowWindows                 int      `json:"maxLowWindows"`
	MinAgeMS                      int64    `json:"minAgeMs"`
	MinBytes                      int64    `json:"minBytes"`
	DemandBPS                     float64  `json:"demandBps"`
	BufferGuardMS                 int64    `json:"bufferGuardMs"`
	ReconnectCooldownMS           int64    `json:"reconnectCooldownMs"`
	SlowCooldownMS                int64    `json:"slowCooldownMs"`
	HintTTLMS                     int64    `json:"hintTtlMs"`
	HandoffTTLMS                  int64    `json:"handoffTtlMs"`
	ReconnectBudget               int      `json:"reconnectBudget"`
	BudgetWindowMS                int64    `json:"budgetWindowMs"`
	ChurnShadowEnabled            bool     `json:"churnShadowEnabled"`
	ChurnWindowMS                 int64    `json:"churnWindowMs"`
	ChurnLimit                    int      `json:"churnLimit"`
	ChurnMaxBytes                 int64    `json:"churnMaxBytes"`
	ChurnMaxAgeMS                 int64    `json:"churnMaxAgeMs"`
	ExplorationEnabled            bool     `json:"explorationEnabled"`
	ExplorationInterval           int      `json:"explorationInterval"`
	GrayFailureObservationEnabled bool     `json:"grayFailureObservationEnabled"`
	SwitchMode                    string   `json:"switchMode"`
	RacingURL                     string   `json:"racingUrl,omitempty"`
	RacingBudgetBytesHour         int64    `json:"racingBudgetBytesHour"`
	// The knobs below were missing from the payload, so a reader could not
	// tell which margin/cooldown/TTL/archive cap or family rules a group
	// actually ran with. Additive; schema version stays 3.
	SwitchMargin     float64  `json:"switchMargin"`
	TargetCooldownMS int64    `json:"targetCooldownMs"`
	StateTTLMS       int64    `json:"stateTtlMs"`
	MaxStates        int      `json:"maxStates"`
	DisableUDP       bool     `json:"disableUdp"`
	Families         []string `json:"families"`
	HashRules        []string `json:"hashRules"`
	FlowRuleSets     []string `json:"flowRuleSets"`
	FlowGeoSites     []string `json:"flowGeoSites"`
}

type VaneDiagnosticExplorationScope struct {
	Transport             string `json:"transport"`
	EligibleSelections    uint64 `json:"eligibleSelections"`
	ExplorationSelections uint64 `json:"explorationSelections"`
	SinceLastExploration  uint64 `json:"sinceLastExploration"`
	NextIn                uint64 `json:"nextIn"`
}

type VaneDiagnosticRuntime struct {
	// RuntimeAt is the single instant every runtime expiry in this payload
	// was judged at. It is captured before the counters snapshot is loaded,
	// so it is never newer than the load — but it may be newer than
	// UpdatedAt, which is the counters' last publish instant.
	RuntimeAt                 time.Time  `json:"runtimeAt"`
	ActiveHints               int        `json:"activeHints"`
	ActiveSlowCooldowns       int        `json:"activeSlowCooldowns"`
	ActiveBudgets             int        `json:"activeBudgets"`
	ActiveChurnStates         int        `json:"activeChurnStates"`
	RacingBudgetStartedAt     *time.Time `json:"racingBudgetStartedAt,omitempty"`
	RacingBudgetUsedBytes     int64      `json:"racingBudgetUsedBytes"`
	RacingBudgetReservedBytes int64      `json:"racingBudgetReservedBytes"`
	RacingBudgetResets        int64      `json:"racingBudgetResets"`
	// Sub-quota slices of the same hourly pool (#270 item 24): without
	// these, a capacity/re-probe budget denial was indistinguishable from
	// the main pool running dry.
	RacingCapacityUsedBytes     int64                            `json:"racingCapacityUsedBytes"`
	RacingCapacityReservedBytes int64                            `json:"racingCapacityReservedBytes"`
	RacingReprobeUsedBytes      int64                            `json:"racingReprobeUsedBytes"`
	RacingReprobeReservedBytes  int64                            `json:"racingReprobeReservedBytes"`
	ExplorationSince            *time.Time                       `json:"explorationSince,omitempty"`
	ExplorationScopes           []VaneDiagnosticExplorationScope `json:"explorationScopes,omitempty"`
	CapabilityCache             int                              `json:"capabilityCache"`
	ActiveHandoffLeases         int                              `json:"activeHandoffLeases"`
	ActiveTargetPreferences     int                              `json:"activeTargetPreferences"`
	ActiveTargetCooldowns       int                              `json:"activeTargetCooldowns"`
	LossTargets                 int                              `json:"lossTargets"`
	StallTargets                int                              `json:"stallTargets"`
	// Step 3 guard-rail tallies: how many target/member pairs actually cross
	// the loss and stall lines. All pairs over the line means the line is
	// drawn wrong, which the two raw tallies above cannot answer.
	LossDegradedTargets  int `json:"lossDegradedTargets"`
	StallFrequentTargets int `json:"stallFrequentTargets"`
	// §A (§12.3 step 1): the per-target capability observation tally. Pairs is
	// how many (target, candidate) records hold at least one settlement sample;
	// Samples is the total count. Record-only — no selection path reads them.
	TargetCapabilities      int                                        `json:"targetCapabilities"`
	TargetCapabilitySamples int64                                      `json:"targetCapabilitySamples"`
	ActiveFlows             map[string]int                             `json:"activeFlows"`
	ThroughputProfiles      map[string]VaneDiagnosticThroughputProfile `json:"throughputProfiles"`
	// Additive runtime identity: whether this group is the live one, which
	// learning generation it serves, and the pool it currently sees.
	Closed             bool   `json:"closed"`
	LearningGeneration uint64 `json:"learningGeneration"`
	MemberCount        int    `json:"memberCount"`
	AliveMembers       int    `json:"aliveMembers"`
	Now                string `json:"now"`
	InFlightRaces      int    `json:"inFlightRaces"`
}

// VaneDiagnosticThroughputProfile is the passive per-node throughput profile (round6
// item 1). Only nodes that have seen throughput samples appear in the map.
type VaneDiagnosticThroughputProfile struct {
	TCP VaneDiagnosticTransportProfile `json:"tcp"`
	UDP VaneDiagnosticTransportProfile `json:"udp"`
}

type VaneDiagnosticTransportProfile struct {
	P10BPS  float64    `json:"p10Bps,omitempty"`
	PeakBPS float64    `json:"peakBps,omitempty"`
	PeakAt  *time.Time `json:"peakAt,omitempty"`
	Hours   []float64  `json:"hours,omitempty"`
}

// VaneDiagnosticDistribution is the node-pool distribution of one scoring
// dimension: p10/p50/p90 over the nodes holding a valid estimate, plus how
// many nodes contributed. A dimension with no measured node is absent from
// the Distributions map, never a fabricated zero.
type VaneDiagnosticDistribution struct {
	Nodes int     `json:"nodes"`
	P10   float64 `json:"p10"`
	P50   float64 `json:"p50"`
	P90   float64 `json:"p90"`
}

// VaneDiagnosticsSnapshot is returned by GET /group/{name}/vane.
// PlayerTelemetryAvailable remains false until an application-side player
// supplies rebuffer data; transport recovery must not be described as no-stall.
//
// The payload is best-effort stitched, not atomic: Counters (and the maps
// beside them) are the last published copy-on-write version, as of UpdatedAt,
// while Config and Runtime are read live at Runtime.RuntimeAt. A reader
// comparing updatedAt against runtime expiries must use runtimeAt for the
// runtime half — runtime state may be newer than updatedAt claims.
type VaneDiagnosticsSnapshot struct {
	SchemaVersion            int                       `json:"schemaVersion"`
	Group                    string                    `json:"group"`
	Since                    time.Time                 `json:"since"`
	UpdatedAt                time.Time                 `json:"updatedAt"`
	PlayerTelemetryAvailable bool                      `json:"playerTelemetryAvailable"`
	LearningPersistence      VaneLearningPersistence   `json:"learningPersistence"`
	Counters                 VaneDiagnosticCounters    `json:"counters"`
	Suppressions             map[string]uint64         `json:"suppressions"`
	Rejections               map[string]uint64         `json:"rejections"`
	ChurnSuppressions        map[string]uint64         `json:"churnSuppressions"`
	GrayFailure              VaneDiagnosticGrayFailure `json:"grayFailure"`
	Config                   VaneDiagnosticConfig      `json:"config"`
	Runtime                  VaneDiagnosticRuntime     `json:"runtime"`
	// Distributions is the per-dimension node-pool distribution, computed
	// live from the learning state when VaneDiagnostics is called (same
	// instant as Runtime, not part of the published counters version).
	// Units are human units, not scoring log-space: milliseconds for
	// connect/response/latency/jitter, bits per second for throughput/
	// maxRate, bytes for downloadTotal, seconds for duration, 0-1 rates
	// for failure/loss/success. A dimension with no measured node is
	// absent, never zero-filled. Additive, so the schema
	// version stays 3: older readers ignore the unknown field.
	Distributions map[string]VaneDiagnosticDistribution `json:"distributions"`
}

// VaneDiagnosticsProvider is the read-only Controller capability exposed by
// Vane groups.
type VaneDiagnosticsProvider interface {
	VaneDiagnostics() VaneDiagnosticsSnapshot
}

type vaneHandoffToken struct {
	id          uint64
	leaseID     string
	target      string
	bucket      string
	port        uint16
	from        string
	to          string
	previousBPS float64
	targetKey   vaneTargetKey
	fromLease   vaneMemberLease
	toLease     vaneMemberLease
	// baseline marks a token created by the synchronous hint path. It has no
	// targetHandoffs lease; settlement validates it through the hint.
	baseline bool
}

type vaneDiagnostics struct {
	// published holds the current immutable diagnostics snapshot. Writers
	// publish a new version on every record (copy-on-write with structural
	// sharing: only the map a record touches is cloned, the rest is shared).
	// A published version is never mutated after publication, so snapshot()
	// loads it atomically with no lock and no deep clone, and event recording
	// never blocks on a reader. This replaces the old single RWMutex over one
	// mutable snapshot, where a deep clone under RLock stalled every event
	// write for the whole copy.
	published atomic.Pointer[VaneDiagnosticsSnapshot]
	// writeMu serializes writers only. It never blocks a snapshot() reader.
	writeMu sync.Mutex
	clock   vaneClock
	// nextBaselineTokenID allocates IDs for baseline reconnect tokens. It
	// lives far away from the race task ID space (nextTaskID counts up from
	// 1) so a stale race settlement can never present an ID that matches a
	// live baseline lease. Sequence-based IDs used to serve this purpose and
	// collided in the narrow window where the event ring was still short.
	nextBaselineTokenID uint64
	// nextExplorationID replaces the event-ring sequence as the exploration
	// token ID source now that the ring is gone.
	nextExplorationID uint64

	// sink captures the [vane] line in tests; nil means the mihomo log.
	sink      func(vaneDiagnosticRecord)
	logDedupe map[string]time.Time
}

// vaneLogDedupWindow collapses one (kind,target,reason) to a single Info line
// per window: reconnect-suppressed runs per flow per five seconds and would
// flood the log otherwise. Different reasons on one target stay visible.
const vaneLogDedupWindow = 30 * time.Second

// vaneLogLine is the fixed field order: kind, target, from, to, bps, reason,
// lowWindows, then the B.4 metrics. Fixed so `grep '[vane]' | cut` works.
// vaneLogField renders one string field value (#313 PR-E 32/71): node and
// target names come from provider/config text and may contain spaces,
// quotes or newlines, which would break the fixed key=value shape (and
// forge extra log lines). A value that needs it is strconv-quoted; plain
// values stay bare so existing grep/cut habits keep working.
func vaneLogField(value string) string {
	if strings.ContainsAny(value, " \t\r\n=\"") {
		return strconv.Quote(value)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return strconv.Quote(value)
		}
	}
	return value
}

func vaneLogLine(record vaneDiagnosticRecord) string {
	fields := []string{"[vane]", "kind=" + vaneLogField(record.kind)}
	if record.target != "" {
		fields = append(fields, "target="+vaneLogField(record.target))
	}
	if record.port != 0 {
		fields = append(fields, "port="+strconv.Itoa(int(record.port)))
	}
	if record.from != "" {
		fields = append(fields, "from="+vaneLogField(record.from))
	}
	if record.to != "" {
		fields = append(fields, "to="+vaneLogField(record.to))
	}
	if record.bps > 0 {
		fields = append(fields, "bps="+strconv.FormatFloat(record.bps, 'f', 0, 64))
	}
	if record.reason != "" {
		fields = append(fields, "reason="+vaneLogField(record.reason))
	}
	if record.lowSignal != "" {
		fields = append(fields, "signal="+vaneLogField(record.lowSignal))
	}
	if record.latencyMillis > 0 {
		fields = append(fields, "latencyMs="+strconv.FormatInt(record.latencyMillis, 10))
	}
	if record.lossRate > 0 {
		fields = append(fields, "lossRate="+strconv.FormatFloat(record.lossRate, 'f', 4, 64))
	}
	if record.lowWindows > 0 {
		fields = append(fields, "lowWindows="+strconv.Itoa(record.lowWindows))
	}
	if record.scoreMicros > 0 {
		fields = append(fields, "score="+strconv.FormatFloat(float64(record.scoreMicros)/1_000_000, 'f', 2, 64))
	}
	if record.bestMicros > 0 {
		fields = append(fields, "best="+strconv.FormatFloat(float64(record.bestMicros)/1_000_000, 'f', 2, 64))
	}
	if record.scoreParts != "" {
		fields = append(fields, "parts="+record.scoreParts) // internally generated numeric subfields, never config text
	}
	return strings.Join(fields, " ")
}

// vaneInfoKind reports whether a diagnostic kind is a conclusion a human reads
// at info level: which node a flow picked, whether it switched, and why (the
// reason field carries the why). Everything else is intermediate process and
// logs at debug, so `grep 'level=info'` on [vane] lines is the one-line story
// while the full state machine stays available at debug.
func vaneInfoKind(kind string) bool {
	switch kind {
	case "pick-scored",
		"handoff-committed", "reconnect-committed", "exploration-succeeded",
		"handoff-failed", "handoff-dial-failed", "handoff-cancelled", "handoff-expired",
		"race-no-winner":
		return true
	}
	return false
}

// vaneLogEntry is one line for the background log writer.
type vaneLogEntry struct {
	info bool
	line string
}

// vaneLogQueueSize bounds how many log lines may wait for the writer. The
// queue exists so a slow log subscriber can never stall a pick or a commit:
// the emitter never blocks, it drops instead. The counters already carry
// every event; the line is observability only, so dropping it loses no
// decision data.
const vaneLogQueueSize = 1024

var (
	vaneLogQueue  = make(chan vaneLogEntry, vaneLogQueueSize)
	vaneLogWriter sync.Once
)

// vaneLogAsync enqueues one preformatted line for the background writer. It
// never blocks and never fails: when the queue is full the line is dropped
// rather than stalling the pick/commit path that emitted it. The writer
// starts on first use and lives for the process.
func vaneLogAsync(info bool, line string) {
	if line == "" {
		return
	}
	vaneLogWriter.Do(func() {
		go func() {
			for entry := range vaneLogQueue {
				if entry.info {
					log.Infoln(entry.line)
				} else {
					log.Debugln(entry.line)
				}
			}
		}()
	})
	select {
	case vaneLogQueue <- vaneLogEntry{info: info, line: line}:
	default:
	}
}

// vaneLogLineAsync is the [vane] emitter's log step: the level comes from
// the kind, the write happens on the background writer — never under the
// caller's a.mu or learning.mu.
func vaneLogLineAsync(kind, line string) {
	vaneLogAsync(vaneInfoKind(kind), line)
}

// emitLocked is the single carrier for every Vane event: a test sink, or one
// deduplicated Info line with the [vane] tag. Per-window noise stays in the
// counters only.
func (d *vaneDiagnostics) emitLocked(record vaneDiagnosticRecord, now time.Time) string {
	switch record.kind {
	case "throughput-sample", "churn-candidate", "churn-reset":
		return ""
	}
	if d.sink != nil {
		d.sink(record)
		return ""
	}
	key := record.kind + "\x00" + record.target + "\x00" + record.reason
	if last, ok := d.logDedupe[key]; ok && now.Sub(last) < vaneLogDedupWindow {
		return ""
	}
	if len(d.logDedupe) > 512 {
		d.logDedupe = make(map[string]time.Time)
	}
	if d.logDedupe == nil {
		d.logDedupe = make(map[string]time.Time)
	}
	d.logDedupe[key] = now
	// Return the line; the caller logs it AFTER releasing writeMu so log I/O never
	// blocks the event-recording path that every flow touches.
	return vaneLogLine(record)
}

type vaneDiagnosticRecord struct {
	kind                   string
	reason                 string
	target                 string
	bucket                 string
	port                   uint16
	from                   string
	to                     string
	handoffID              uint64
	leaseID                string
	explorationID          uint64
	transport              string
	bps                    float64
	previousBPS            float64
	totalBytes             int64
	age                    time.Duration
	lowWindows             int
	occurrences            int
	evidenceCoverageMicros int64
	scopeEligibleOrdinal   uint64
	low                    bool
	// B.4: which signal made the window low, plus the raw metric values, so a
	// suppression can be told apart from a throughput one after the fact.
	lowSignal     string
	latencyMillis int64
	lossRate      float64
	// pick-scored: winner score, the raw best score, and the dimension
	// contributions that added up to it.
	scoreMicros       int64
	bestMicros        int64
	scoreParts        string
	throughputMissing bool
}

func newVaneDiagnostics(group string, clock vaneClock) *vaneDiagnostics {
	if clock == nil {
		clock = vaneSystemClock{}
	}
	now := clock.Now().UTC()
	diagnostics := &vaneDiagnostics{
		clock: clock,
	}
	diagnostics.published.Store(&VaneDiagnosticsSnapshot{
		SchemaVersion:     VaneDiagnosticsSchemaVersion,
		Group:             group,
		Since:             now,
		UpdatedAt:         now,
		Suppressions:      make(map[string]uint64),
		Rejections:        make(map[string]uint64),
		ChurnSuppressions: make(map[string]uint64),
		GrayFailure: VaneDiagnosticGrayFailure{
			Exclusions: newVaneGrayExclusions(),
		},
	})
	return diagnostics
}

// publishNextLocked is the single writer path and must be called with writeMu
// held: clone the published version (the struct copy shares every map the
// record does not touch), apply the record to the clone with copy-on-write
// per map, then publish. Readers only ever see complete immutable versions.
func (d *vaneDiagnostics) publishNextLocked(apply func(next *VaneDiagnosticsSnapshot) string) string {
	current := d.published.Load()
	next := *current
	line := apply(&next)
	d.published.Store(&next)
	return line
}

func (d *vaneDiagnostics) record(record vaneDiagnosticRecord) {
	if d == nil {
		return
	}
	d.writeMu.Lock()
	line := d.publishNextLocked(func(next *VaneDiagnosticsSnapshot) string {
		return d.recordLocked(next, record)
	})
	d.writeMu.Unlock()
	vaneLogLineAsync(record.kind, line)
}

func (d *vaneDiagnostics) recordReconnectCommit(record vaneDiagnosticRecord) *vaneHandoffToken {
	if d == nil {
		return nil
	}
	d.writeMu.Lock()
	if record.kind == "" {
		record.kind = "reconnect-committed"
	}
	// A caller-supplied handoffID (a race task ID) wins: it stitches the
	// race-stage events to every handoff lifecycle event. Otherwise the
	// commit event takes an ID from the dedicated baseline counter, which
	// lives far above the race task ID space so the two can never collide.
	if record.handoffID == 0 {
		d.nextBaselineTokenID++
		record.handoffID = vaneBaselineTokenIDBase + d.nextBaselineTokenID
	}
	line := d.publishNextLocked(func(next *VaneDiagnosticsSnapshot) string {
		return d.recordLocked(next, record)
	})
	d.writeMu.Unlock()
	vaneLogLineAsync(record.kind, line)
	return &vaneHandoffToken{
		id:          record.handoffID,
		leaseID:     record.leaseID,
		target:      normalizeVaneTarget(record.target),
		bucket:      record.bucket,
		port:        record.port,
		from:        record.from,
		to:          record.to,
		previousBPS: record.bps,
	}
}

func (d *vaneDiagnostics) recordExplorationSelection(selection vaneExplorationSelection) *vaneExplorationToken {
	if d == nil {
		return nil
	}
	d.writeMu.Lock()
	record := vaneDiagnosticRecord{
		kind:                   "exploration-selected",
		transport:              selection.transport.String(),
		target:                 selection.target,
		port:                   selection.port,
		from:                   selection.fromAnchor,
		to:                     selection.toCandidate,
		evidenceCoverageMicros: selection.evidenceCoverageMicros,
		scopeEligibleOrdinal:   selection.scopeEligibleOrdinal,
	}
	d.nextExplorationID++
	record.explorationID = d.nextExplorationID
	line := d.publishNextLocked(func(next *VaneDiagnosticsSnapshot) string {
		return d.recordLocked(next, record)
	})
	d.writeMu.Unlock()
	vaneLogLineAsync(record.kind, line)
	return &vaneExplorationToken{
		diagnostics:            d,
		id:                     record.explorationID,
		transport:              selection.transport,
		target:                 selection.target,
		port:                   selection.port,
		fromAnchor:             selection.fromAnchor,
		toCandidate:            selection.toCandidate,
		evidenceCoverageMicros: selection.evidenceCoverageMicros,
		scopeEligibleOrdinal:   selection.scopeEligibleOrdinal,
	}
}

// countProbeInvalidReasonLocked splits invalid probes by failure reason. The
// map is created on first use because a snapshot restored from an older
// version carries no map at all. It clones the map before writing so the
// published version it shares with is never mutated.
func (d *vaneDiagnostics) countProbeInvalidReasonLocked(next *VaneDiagnosticsSnapshot, reason string) {
	if reason == "" {
		reason = "unknown"
	}
	next.Counters.ProbeInvalidReasons = cloneVaneUint64Map(next.Counters.ProbeInvalidReasons)
	next.Counters.ProbeInvalidReasons[reason]++
}

// cloneVaneUint64Map copies a reason-count map for copy-on-write: a nil map
// becomes a fresh empty one so the caller can write into it. Every map in a
// published snapshot is immutable, so a writer must clone before mutating.
func cloneVaneUint64Map(source map[string]uint64) map[string]uint64 {
	cloned := make(map[string]uint64, len(source))
	for reason, count := range source {
		cloned[reason] = count
	}
	return cloned
}

func (d *vaneDiagnostics) recordLocked(next *VaneDiagnosticsSnapshot, record vaneDiagnosticRecord) string {
	now := d.clock.Now().UTC()
	next.UpdatedAt = now

	switch record.kind {
	case "flow-started":
		next.Counters.Flows++
	case "throughput-sample":
		next.Counters.ThroughputSamples++
		if record.low {
			next.Counters.LowThroughputSamples++
			switch record.lowSignal {
			case "loss":
				next.Counters.LowWindowsByLoss++
			case "latency":
				next.Counters.LowWindowsByLatency++
			}
		}
	case "buffer-credit-deferred":
		next.Counters.BufferCreditDeferrals++
	case "latency-cap-excluded":
		excluded := record.occurrences
		if excluded <= 0 {
			excluded = 1
		}
		next.Counters.LatencyCapExcluded += uint64(excluded)
	case "pick-scored":
		if record.throughputMissing {
			next.Counters.ThroughputMissingPicks++
		}
	case "reconnect-suppressed":
		next.Counters.ReconnectSuppressed++
		next.Suppressions = cloneVaneUint64Map(next.Suppressions)
		next.Suppressions[record.reason]++
	case "reconnect-prepared":
		next.Counters.ReconnectPrepared++
	case "reconnect-committed":
		next.Counters.ReconnectCommitted++
	case "reconnect-rejected":
		next.Counters.ReconnectRejected++
		next.Rejections = cloneVaneUint64Map(next.Rejections)
		next.Rejections[record.reason]++
	case "handoff-selected":
		next.Counters.HandoffSelections++
	case "handoff-measured":
		next.Counters.HandoffMeasured++
	case "handoff-dial-failed":
		next.Counters.HandoffDialFailed++
	case "churn-candidate":
		next.Counters.ChurnCandidates++
	case "churn-suspected":
		next.Counters.ChurnSuspected++
	case "churn-reset":
		next.Counters.ChurnResets++
	case "churn-suppressed":
		next.ChurnSuppressions = cloneVaneUint64Map(next.ChurnSuppressions)
		next.ChurnSuppressions[record.reason]++
	case "exploration-selected":
		next.Counters.ExplorationSelections++
	case "exploration-succeeded":
		next.Counters.ExplorationSucceeded++
	case "exploration-failed":
		next.Counters.ExplorationFailed++
	case "exploration-neutral":
		next.Counters.ExplorationNeutral++
	case "race-probe-success":
		next.Counters.ProbeCount++
		next.Counters.ProbeSuccess++
		next.Counters.ProbeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "race-probe-surplus":
		// A valid probe that landed after the race decided is still a paid,
		// banked measurement: it counts as a success with its bytes, like
		// every other valid probe. Leaving it uncounted under-reported
		// probe spend and skewed the success rate down.
		next.Counters.ProbeCount++
		next.Counters.ProbeSuccess++
		next.Counters.ProbeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "race-probe-invalid":
		next.Counters.ProbeCount++
		next.Counters.ProbeInvalid++
		next.Counters.ProbeBytes += vaneDiagnosticBytes(record.totalBytes)
		d.countProbeInvalidReasonLocked(next, record.reason)
	case "race-probe-canceled":
		next.Counters.ProbeCount++
		next.Counters.ProbeCanceled++
		next.Counters.ProbeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "reprobe-probe-success":
		next.Counters.ReprobeCount++
		next.Counters.ReprobeSuccess++
		next.Counters.ReprobeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "reprobe-probe-invalid":
		// Re-probe has its own counters; it must not write ProbeInvalidReasons,
		// which splits the race probe's ProbeInvalid only (sum of reasons ==
		// ProbeInvalid is the invariant readers rely on).
		next.Counters.ReprobeCount++
		next.Counters.ReprobeInvalid++
		next.Counters.ReprobeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "reprobe-probe-canceled":
		next.Counters.ReprobeCount++
		next.Counters.ReprobeCanceled++
		next.Counters.ReprobeBytes += vaneDiagnosticBytes(record.totalBytes)
	case "preflight-probe":
		next.Counters.PreflightCount++
		next.Counters.PreflightBytes += vaneDiagnosticBytes(record.totalBytes)
	case "reprobe-budget-denied":
		next.Counters.ReprobeBudgetDenied++
	case "handoff-would-commit":
		next.Counters.WouldHandoff++
	case "handoff-committed":
		next.Counters.HandoffCommitted++
	case "handoff-reconnect-selected":
		next.Counters.ReconnectSelected++
	case "handoff-reconnect-positive":
		next.Counters.ReconnectPositive++
	case "handoff-improved":
		next.Counters.HandoffImproved++
	case "handoff-no-gain":
		next.Counters.HandoffNoGain++
	case "handoff-failed":
		next.Counters.HandoffFailed++
	case "handoff-cancelled":
		next.Counters.HandoffCancelled++
	case "handoff-expired":
		next.Counters.HandoffExpired++
	case "handoff-discarded":
		next.Counters.HandoffDiscarded++
	case "handoff-insufficient":
		next.Counters.HandoffInsufficient++
	case "stall-alive-escalated":
		next.Counters.StallAliveEscalated++
	case "long-stall-escalated":
		next.Counters.LongStallEscalated++
	case "race-budget-denied":
		next.Counters.RaceBudgetDenied++
	case "probe-skipped-no-evidence":
		next.Counters.ProbeSkippedNoEvidence++
	case "race-no-winner":
		next.Counters.RaceNoWinner++
		if record.reason == "stale-generation" {
			next.Counters.RaceStaleGeneration++
		}
	case "race-canceled":
		if record.reason == "stale-generation" {
			next.Counters.RaceStaleGeneration++
		}
	case "loss-sample":
		next.Counters.LossSamples++
	case "loss-unsupported":
		next.Counters.LossUnsupported++
	case "stall-attempt":
		next.Counters.StallAttempts++
	case "stall-suspected":
		next.Counters.StallSuspected++
	case "liveness-check":
		next.Counters.LivenessChecks++
		if record.reason == "alive" {
			next.Counters.LivenessAlive++
		} else {
			next.Counters.LivenessDead++
		}
	case "capacity-check":
		next.Counters.CapacityChecks++
		next.Counters.CapacityBytes += vaneDiagnosticBytes(record.totalBytes)
		// Only a measured outcome is a verdict. An unmeasured check means
		// the node was never actually tested, so filing it as Limited
		// blamed the node for a check that produced no evidence — during
		// budget exhaustion every check read as node-limited, exactly the
		// wrong operational conclusion.
		// A stale- prefixed reason is a verdict the capacity epoch discarded:
		// it tested the node but booked nothing, so it is its own bucket.
		switch {
		case strings.HasPrefix(record.reason, "stale-"):
			next.Counters.CapacityStale++
		case record.reason == "paced":
			next.Counters.CapacityPaced++
		case record.reason == "limited":
			next.Counters.CapacityLimited++
		default:
			next.Counters.CapacityUnmeasured++
		}
	case "gray-attempt-succeeded":
		next.GrayFailure.Counters.AttemptEligible++
		next.GrayFailure.Counters.AttemptSucceeded++
	case "gray-attempt-failed":
		next.GrayFailure.Counters.AttemptEligible++
		next.GrayFailure.Counters.AttemptFailed++
	case "gray-close-progress":
		next.GrayFailure.Counters.CloseEligible++
		next.GrayFailure.Counters.CloseProgress++
	case "gray-close-tiny":
		next.GrayFailure.Counters.CloseEligible++
		next.GrayFailure.Counters.CloseTiny++
	case "gray-attempt-excluded":
		if vaneGrayKnownExclusion("attempt", record.reason) {
			next.GrayFailure.Exclusions.Attempt = cloneVaneUint64Map(next.GrayFailure.Exclusions.Attempt)
			next.GrayFailure.Exclusions.Attempt[record.reason]++
		}
	case "gray-close-excluded":
		if vaneGrayKnownExclusion("close", record.reason) {
			next.GrayFailure.Exclusions.Close = cloneVaneUint64Map(next.GrayFailure.Exclusions.Close)
			next.GrayFailure.Exclusions.Close[record.reason]++
		}
	}

	return d.emitLocked(record, now)
}

func vaneDiagnosticBytes(value int64) uint64 {
	if value <= 0 {
		return 0
	}
	return uint64(value)
}

// snapshot returns the current published diagnostics snapshot. It takes no
// lock and performs no deep clone: it atomically loads the latest immutable
// version. The returned value is a read-only view — its maps and slices are
// shared with the published version and must not be mutated. Callers that
// enrich it (VaneDiagnostics fills Config and Runtime) only replace whole
// fields with fresh values, never writing into a shared map.
func (d *vaneDiagnostics) snapshot() VaneDiagnosticsSnapshot {
	if d == nil {
		return VaneDiagnosticsSnapshot{}
	}
	if published := d.published.Load(); published != nil {
		return *published
	}
	return VaneDiagnosticsSnapshot{}
}

// vaneDistributionDimension names one scoring dimension in the
// Distributions map and converts its estimate to human units. The scoring
// estimates store several dimensions in log space (connect, response,
// throughput, latency, maxRate in natural log; downloadTotal in log10);
// the distribution exposes plain units so a reader can tell what the pool
// actually looks like without inverting the scoring math.
type vaneDistributionDimension struct {
	name    string
	extract func(vaneMetricsSnapshot) (float64, bool)
}

// vaneDistributionValue validates and converts one estimate: invalid,
// NaN, or infinite values are unmeasured and skipped, never fabricated.
func vaneDistributionValue(estimate vaneMetricEstimate, convert func(float64) float64) (float64, bool) {
	if !estimate.valid {
		return 0, false
	}
	value := convert(estimate.value)
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}

// vaneDistributionDimensions is the full scoring set: eleven dimensions,
// in scoring order. The extract closures only read the snapshot.
var vaneDistributionDimensions = []vaneDistributionDimension{
	{name: "failure", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.failure, func(v float64) float64 { return v })
	}},
	{name: "connect", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.connect, math.Exp)
	}},
	{name: "response", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.response, math.Exp)
	}},
	{name: "throughput", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.throughput, math.Exp)
	}},
	{name: "jitter", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.jitter, func(v float64) float64 { return v })
	}},
	{name: "loss", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.loss, func(v float64) float64 { return v })
	}},
	{name: "latency", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.latency, math.Exp)
	}},
	{name: "success", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.success, func(v float64) float64 { return v })
	}},
	{name: "maxRate", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.maxRate, math.Exp)
	}},
	{name: "duration", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.duration, func(v float64) float64 { return v })
	}},
	{name: "downloadTotal", extract: func(s vaneMetricsSnapshot) (float64, bool) {
		return vaneDistributionValue(s.downloadTotal, func(v float64) float64 { return math.Pow(10, v) })
	}},
}

// vaneDistributionQuantiles returns p10/p50/p90 of values by linear
// interpolation (type-7 quantiles: rank p*(n-1)). A single value returns
// it for all three; an empty slice returns zeros (the caller never asks
// for a dimension with no samples).
func vaneDistributionQuantiles(values []float64) (p10, p50, p90 float64) {
	if len(values) == 0 {
		return 0, 0, 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	at := func(p float64) float64 {
		if len(sorted) == 1 {
			return sorted[0]
		}
		rank := p * float64(len(sorted)-1)
		lo := int(rank)
		hi := lo + 1
		if hi >= len(sorted) {
			return sorted[len(sorted)-1]
		}
		frac := rank - float64(lo)
		return sorted[lo]*(1-frac) + sorted[hi]*frac
	}
	return at(0.1), at(0.5), at(0.9)
}

// vaneDistributionsFromSnapshots builds the per-dimension distributions
// from one merged snapshot per node. Only nodes holding a valid estimate
// for a dimension contribute to it; a dimension with no measured node is
// absent from the map.
func vaneDistributionsFromSnapshots(snapshots []vaneMetricsSnapshot) map[string]VaneDiagnosticDistribution {
	samples := make(map[string][]float64, len(vaneDistributionDimensions))
	for _, snapshot := range snapshots {
		for _, dimension := range vaneDistributionDimensions {
			if value, ok := dimension.extract(snapshot); ok {
				samples[dimension.name] = append(samples[dimension.name], value)
			}
		}
	}
	distributions := make(map[string]VaneDiagnosticDistribution, len(samples))
	for name, values := range samples {
		p10, p50, p90 := vaneDistributionQuantiles(values)
		distributions[name] = VaneDiagnosticDistribution{Nodes: len(values), P10: p10, P50: p50, P90: p90}
	}
	return distributions
}

// vaneMergedNodeSnapshot is the one snapshot per node the distributions
// read: the TCP snapshot, with the UDP snapshot filling failure/connect/
// jitter when TCP has none (UDP never observes response or throughput, so
// those stay TCP-only). A node that carried only UDP traffic still
// contributes its three UDP-observed dimensions instead of vanishing.
func vaneMergedNodeSnapshot(state *vaneNodeState, now time.Time) vaneMetricsSnapshot {
	snapshot := state.snapshot(vaneTransportTCP, now)
	if snapshot.failure.valid && snapshot.connect.valid && snapshot.jitter.valid {
		return snapshot
	}
	udp := state.snapshot(vaneTransportUDP, now)
	if !snapshot.failure.valid && udp.failure.valid {
		snapshot.failure = udp.failure
	}
	if !snapshot.connect.valid && udp.connect.valid {
		snapshot.connect = udp.connect
	}
	if !snapshot.jitter.valid && udp.jitter.valid {
		snapshot.jitter = udp.jitter
	}
	return snapshot
}
