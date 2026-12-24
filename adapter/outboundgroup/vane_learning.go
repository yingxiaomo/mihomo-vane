package outboundgroup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/log"
)

const (
	VaneLearningSchemaVersion      = 3
	vaneLearningRegistryLimit      = 256
	vaneLearningPersistInterval    = 30 * time.Second
	vaneLearningMaximumJitterValue = 1e12 // raw milliseconds and squared milliseconds, not logs
	vaneLearningPayloadLimit       = 2 * 1024 * 1024
	// vaneLearningMaximumCounter bounds every durable sample counter
	// (success/failure, latency samples, duration count, cumulative segments,
	// and the hour-profile bucket count).
	// Even one sample per millisecond for the whole 7-day profile window stays
	// under 1e9, so 1<<40 leaves four orders of magnitude of headroom while
	// keeping every counter far away from uint64 wraparound (#299).
	vaneLearningMaximumCounter = 1 << 40
)

// vaneLearningMaximumWeight bounds a restored decay layer's weight. Weight is
// the accumulated quality of the evidence behind the mean: at the normal
// observation cadence the slow layer (6h half-life) settles around 52, and even
// a sample every few seconds for a week only reaches the low thousands. The old
// 1e12 ceiling let a hand-edited weight outlive the 7-day profile window by
// weeks — decaying 1e12 back to ~52 at the 6h half-life takes about 8.5 days
// (#299). 1e6 keeps every legitimate layer and closes that window.
//
// KNOWN GAP (#304, recorded only): the LIVE decay weight has no ceiling of its
// own — only restore rejects a persisted weight above this one. A node observed
// at a sustained high rate could in principle push a legitimate weight past 1e6
// and then have its own row dropped on the next start. At the current
// observation cadence the slow layer needs tens of observations per second on
// one node for hours to get there, so this is documented rather than enforced:
// clamping the live weight would change the EMA instead of merely bounding
// corrupt input.
const vaneLearningMaximumWeight = 1e6

// vaneLearningMaximum*Average bound the persisted mean (sum/weight) of each
// dual-EMA dimension. Those dimensions persist log-space values that the live
// observer clamps to a domain, so a mean above the top of the domain can only
// come from a hand-edited or corrupted row — and a forged mean is scored at
// full confidence forever (#299). Restore drops the layer instead of clamping
// it: sum and weight are one evidence pair, so clamping the mean while keeping
// the forged weight would still hold the dimension at the ceiling.
var (
	vaneLearningMaximumFailureAverage    = 1.0             // failure is a 0..1 probability, not a log
	vaneLearningMaximumConnectAverage    = math.Log(30000) // vaneLogClamp(ms, 1, 30_000)
	vaneLearningMaximumResponseAverage   = math.Log(60000) // vaneLogClamp(ms, 1, 60_000)
	vaneLearningMaximumThroughputAverage = math.Log(1e9)   // vaneLogClamp(bps, 8_192, 1e9)
)

// vaneLearningAverageSlack absorbs float rounding when a legitimate layer's
// weighted mean lands a few ulps above the top of its domain.
const vaneLearningAverageSlack = 1e-9

// Sanity ceilings for restored scalars: a corrupted or hand-edited state file
// must not pin a node as "best" with an absurd finite value (#257).
const (
	vaneLearningMaximumRateBPS    = 1e12    // 1 Tbps
	vaneLearningMaximumTotalBytes = 1 << 50 // 1 PiB
	vaneLearningMaximumLatencyMs  = 1e12    // milliseconds; ~31 years
)

// errVaneStateUnusable marks a payload that failed a whole-snapshot check
// (decode/schema/group/timestamp) before any entry was adopted, so the caller
// reports it as discarded rather than "partially restored" (#257).
var errVaneStateUnusable = errors.New("node-state payload unusable")

type vaneLearningStore interface {
	Load(key string) (payload, token []byte, err error)
	Save(key string, expectedToken, payload []byte) (token []byte, err error)
}

type vaneCacheLearningStore struct{}

func (vaneCacheLearningStore) Load(key string) ([]byte, []byte, error) {
	return cachefile.Cache().GetVaneStateWithToken(key, VaneLearningSchemaVersion)
}

func (vaneCacheLearningStore) Save(key string, expectedToken, payload []byte) ([]byte, error) {
	return cachefile.Cache().CompareAndSwapVaneState(key, expectedToken, payload)
}

// VaneLearningPersistence describes the durable node-metric owner. It is
// diagnostic only; reading it never loads, saves, prunes, or refreshes state.
type VaneLearningPersistence struct {
	Available         bool       `json:"available"`
	RestoredNodes     int        `json:"restoredNodes"`
	ActiveNodes       int        `json:"activeNodes"`
	Revision          uint64     `json:"revision"`
	PersistedRevision uint64     `json:"persistedRevision"`
	LastSuccessAt     *time.Time `json:"lastSuccessAt,omitempty"`
	LastError         string     `json:"lastError,omitempty"`
}

type vanePersistedDecayLayer struct {
	Weight    float64   `json:"weight"`
	Sum       float64   `json:"sum"`
	UpdatedAt time.Time `json:"updatedAt"`
	Valid     bool      `json:"valid"`
}

type vanePersistedDualMetric struct {
	Fast vanePersistedDecayLayer `json:"fast"`
	Slow vanePersistedDecayLayer `json:"slow"`
}

type vanePersistedJitter struct {
	Mean      vanePersistedDualMetric `json:"mean"`
	Deviation vanePersistedDualMetric `json:"deviation"`
	// int64 (#306 P2-11): a legitimate sample count above 2^31 must survive a
	// GOARCH=386 restore instead of being truncated or rejected wholesale.
	Samples int64 `json:"samples"`
}

type vanePersistedMetrics struct {
	Failure    vanePersistedDualMetric `json:"failure"`
	Connect    vanePersistedDualMetric `json:"connect"`
	Response   vanePersistedDualMetric `json:"response"`
	Throughput vanePersistedDualMetric `json:"throughput"`
	Jitter     *vanePersistedJitter    `json:"jitter,omitempty"`
	// The throughput profile is passive telemetry; its presence never
	// affects node validity on restore.
	Profile *vanePersistedProfile `json:"profile,omitempty"`
}

type vanePersistedNode struct {
	Name     string               `json:"name"`
	Identity string               `json:"identity"`
	LastSeen time.Time            `json:"lastSeen"`
	TCP      vanePersistedMetrics `json:"tcp"`
	UDP      vanePersistedMetrics `json:"udp"`
	// B.9: the B.3 cumulative loss counters are durable. They are telemetry,
	// not selection state, so they may cross a reload.
	CumulSent    uint64 `json:"cumulSent,omitempty"`
	CumulRetrans uint64 `json:"cumulRetrans,omitempty"`
	// C batch: node profile counters. Durable because a restart must not throw
	// away weeks of evidence, but each group carries its own ObservedAt so the
	// restore can drop stale counters (see vaneProfileAgeReset).
	SuccessCount uint64    `json:"successCount,omitempty"`
	FailureCount uint64    `json:"failureCount,omitempty"`
	CountersAt   time.Time `json:"countersAt,omitempty"`
	// SWITCH-SCORE: the switch-away debt is reputation, not coordination
	// state — good service erodes it one step at a time, and a restart
	// must not erase it, or a chronic offender comes back clean.
	// int64 (#306 P2-11): the durable counter is int64-encoded; a 32-bit build
	// must not truncate a legal 64-bit value on decode.
	SwitchAway int64 `json:"switchAway,omitempty"`
	// SwitchAwayAt is the debt's own stamp (#313 PR-E 28/85). Rows written
	// before it existed restore the debt against CountersAt/LastSeen once
	// and then carry the stamp forward.
	SwitchAwayAt    time.Time `json:"switchAwayAt,omitempty"`
	MaxDownloadRate float64   `json:"maxDownloadRate,omitempty"`
	MaxRateAt       time.Time `json:"maxRateAt,omitempty"`
	TotalDuration   int64     `json:"totalDurationMs,omitempty"`
	DurationCount   uint64    `json:"durationCount,omitempty"`
	DownloadTotal   uint64    `json:"downloadTotal,omitempty"`
	TotalsAt        time.Time `json:"totalsAt,omitempty"`
	// D batch: node-level RTT EMA.
	LatencyMs      float64   `json:"latencyMs,omitempty"`
	LatencySamples uint64    `json:"latencySamples,omitempty"`
	LatencyAt      time.Time `json:"latencyAt,omitempty"`
	// E batch: without this the cumulative loss pair never ages out.
	CumulObservedAt time.Time `json:"cumulObservedAt,omitempty"`
}

// vanePersistedTarget carries one target+member pair's telemetry across
// restarts (round6 item 3). Coordination state — streak, blockUntil,
// lastFailureAt — is deliberately absent: it is selection state, not
// telemetry, and must never resurrect.
type vanePersistedTarget struct {
	Transport           string    `json:"transport"`
	TargetScope         string    `json:"targetScope"`
	Port                uint16    `json:"port"`
	Candidate           string    `json:"candidate"`
	Identity            string    `json:"identity"`
	LossEMA             float64   `json:"lossEma,omitempty"`
	LossSamples         int64     `json:"lossSamples,omitempty"`
	AttemptCount        int64     `json:"attemptCount,omitempty"`
	SuspectedStallCount int64     `json:"suspectedStallCount,omitempty"`
	LastObservedAt      time.Time `json:"lastObservedAt"`
}

// vaneLearningTargetLimit mirrors the target-state cap.
const vaneLearningTargetLimit = 1024

// vaneTargetTrimScanLimit is the over-cap size at or below which a straight
// scan beats sorting the whole map. After the restore truncation the steady
// state is over=1, where one scan of ~1024 records is cheaper than the sort's
// allocation plus ~10k comparisons; the sort path still handles a large
// overshoot (a fresh payload restore) in one pass (#304).
const vaneTargetTrimScanLimit = 8

func vaneLearningTargetKey(transport vaneTransport, targetScope string, port uint16, candidate, identity string) string {
	key := vaneTargetKey{transport: transport, targetScope: targetScope, port: port}
	return key.String() + "\x00" + candidate + "\x00" + identity
}

type vaneLearningSnapshot struct {
	SchemaVersion int                   `json:"schemaVersion"`
	Group         string                `json:"group"`
	Revision      uint64                `json:"revision"`
	UpdatedAt     time.Time             `json:"updatedAt"`
	Nodes         []vanePersistedNode   `json:"nodes"`
	Targets       []vanePersistedTarget `json:"targets,omitempty"`
}

type vaneLearningPending struct {
	revision uint64
	snapshot vaneLearningSnapshot
}

type vaneLearningState struct {
	mu      sync.Mutex
	flushMu sync.Mutex

	clock vaneClock
	store vaneLearningStore
	// Only an initial Load failure may reopen its lease; a CAS-fenced writer must not.
	loadRetryStore vaneLearningStore
	group          string
	storageKey     string
	nodes          map[string]*vaneNodeState
	nodeEpochs     map[string]uint64
	// targets mirrors the live telemetry per (target, candidate, identity)
	// pair (round6 item 3). The group pushes updates while holding a.mu and
	// taking this lock; the flush serializes from here without ever reaching
	// back for a.mu.
	targets    map[string]vanePersistedTarget
	stateTTL   time.Duration
	maxStates  int
	generation uint64

	revision          uint64
	processedRevision uint64
	pending           vaneLearningPending
	persistInterval   time.Duration
	lastScheduled     time.Time
	persistTimer      *time.Timer
	persistRunning    bool
	// §H: the registry's access stamp at the last touch (read under the
	// registry lock during eviction).
	lastAccess uint64
	// §H: set while an eviction is flushing this state — the acquire hit path
	// must not hand an evicting victim out (a reload re-acquiring the same
	// group mid-flush would otherwise adopt it and lose it to the delete).
	evicting       bool
	reopening      bool // registry lock; pins the owner while a failed Load is retried
	persistRetryAt time.Time
	persistWG      sync.WaitGroup
	retiring       bool

	available     bool
	restoredNodes int
	lastSuccessAt time.Time
	lastError     string
	storeToken    []byte
	writeBlocked  bool
	// schemaMigratedFrom records the legacy schema a restored row was written
	// with (0 = current or undecodable). schemaRewrite marks a row that must be
	// rewritten at the current schema; only the state's owner may schedule that
	// write, never a throwaway built for a reopen (#273).
	schemaMigratedFrom int
	schemaRewrite      bool
}

type vaneLearningRegistryState struct {
	sync.Mutex
	entries      map[string]*vaneLearningState
	storeFactory func() vaneLearningStore
	// §H: a monotonically increasing access stamp for the LRU eviction —
	// touched on key hits and at entry creation, read when the registry is
	// full and the least-recently-accessed victim must go.
	access uint64
}

var vaneLearningRegistry = vaneLearningRegistryState{
	entries: make(map[string]*vaneLearningState),
	storeFactory: func() vaneLearningStore {
		return vaneCacheLearningStore{}
	},
}

func vaneLearningStorageKey(group string) string {
	sum := sha256.Sum256([]byte(group))
	return "vane-state-v1:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func vaneLearningNodeKey(name, identity string) string {
	if identity == "" {
		return name
	}
	return name + "\x00" + identity
}

func newVaneLearningState(group string, clock vaneClock, store vaneLearningStore, stateTTL time.Duration, maxStates int) *vaneLearningState {
	if clock == nil {
		clock = vaneSystemClock{}
	}
	now := clock.Now().UTC()
	state := &vaneLearningState{
		clock:           clock,
		store:           store,
		group:           group,
		storageKey:      vaneLearningStorageKey(group),
		nodes:           make(map[string]*vaneNodeState),
		nodeEpochs:      make(map[string]uint64),
		targets:         make(map[string]vanePersistedTarget),
		stateTTL:        stateTTL,
		maxStates:       maxStates,
		generation:      1,
		persistInterval: vaneLearningPersistInterval,
		lastScheduled:   now,
	}
	if store == nil {
		state.lastError = "persistence disabled"
		return state
	}

	payload, token, err := store.Load(state.storageKey)
	state.storeToken = append([]byte(nil), token...)
	if err != nil {
		state.lastError = err.Error()
		if errors.Is(err, cachefile.ErrVaneStateIncompatibleSchema) && len(token) != 0 {
			state.available = true
			state.writeBlocked = true
			log.Warnln("Vane: node state for group %s uses an incompatible schema and is read-only: %s", group, err.Error())
			return state
		}
		if errors.Is(err, cachefile.ErrVaneStatePayloadTooLarge) && len(token) != 0 {
			// Keep the writer fence so the first bounded valid snapshot can
			// atomically replace a legacy oversized row.
			state.available = true
			log.Warnln("Vane: oversized node state for group %s will be replaced after new evidence: %s", group, err.Error())
			return state
		}
		log.Warnln("Vane: node-state persistence unavailable for group %s: %s", group, err.Error())
		state.store = nil
		if !errors.Is(err, cachefile.ErrVaneStateConflict) && !errors.Is(err, cachefile.ErrVaneStateIncompatibleSchema) {
			state.loadRetryStore = store
		}
		return state
	}
	state.available = true
	if len(payload) == 0 {
		return state
	}
	if err := state.restore(payload); err != nil {
		state.lastError = err.Error()
		if errors.Is(err, errVaneStateUnusable) {
			// Nothing was adopted: a whole-snapshot check failed, so "partially
			// restored" would be a lie. Say the state was discarded (#257).
			log.Warnln("Vane: node state for group %s is unusable and was discarded: %s", group, err.Error())
		} else {
			// AUDIT-2026-11-28: valid entries were already adopted into the
			// state, so "ignored" was misleading — say what actually happened.
			log.Warnln("Vane: node state for group %s partially restored with %s", group, err.Error())
		}
	}
	return state
}

// vaneLearningNoStoreCandidate builds the degraded candidate a full registry
// hands out when it cannot make room (§H keeps this as the failure path).
func vaneLearningNoStoreCandidate(group string, clock vaneClock, stateTTL time.Duration, maxStates int, lastError string) *vaneLearningState {
	candidate := newVaneLearningState(group, clock, nil, stateTTL, maxStates)
	candidate.mu.Lock()
	candidate.lastError = lastError
	candidate.mu.Unlock()
	return candidate
}

func acquireVaneLearningState(group string, clock vaneClock, stateTTL time.Duration, maxStates int) *vaneLearningState {
	key := vaneLearningStorageKey(group)
	vaneLearningRegistry.Lock()
	if current := vaneLearningRegistry.entries[key]; current != nil {
		if !current.evicting {
			vaneLearningRegistry.access++
			current.lastAccess = vaneLearningRegistry.access
			current.mu.Lock()
			store := current.loadRetryStore
			reopen := store != nil && current.store == nil && !current.writeBlocked && !current.reopening
			if reopen {
				current.reopening = true
			}
			current.mu.Unlock()
			vaneLearningRegistry.Unlock()
			if reopen {
				// Prepare calls acquire before publication; never rotate a live
				// writer's token or do recovery I/O under the registry lock.
				current.reopenAfterLoadFailure(store)
				vaneLearningRegistry.Lock()
				current.reopening = false
				vaneLearningRegistry.Unlock()
			}
			return current
		}
		// AUDIT-2026-11-28: the entry is mid-eviction — its flush runs outside
		// the registry lock. Building a replacement here would load the
		// pre-flush token and then conflict with the victim's flush, so this
		// one acquire degrades to memory-only; the next acquire or reload
		// reopens persistence.
		vaneLearningRegistry.Unlock()
		return vaneLearningNoStoreCandidate(group, clock, stateTTL, maxStates, "node-state evicting")
	}
	if len(vaneLearningRegistry.entries) >= vaneLearningRegistryLimit {
		// §H: the registry used to degrade straight to a store-less state,
		// silently losing persistence for the new group. Evict the
		// least-recently-accessed entry instead — flush-first so the victim's
		// latest revision survives, then delete. A failed victim flush keeps
		// the victim and degrades the new group exactly like before.
		victimKey, victim := vaneLearningEvictOldestLocked()
		vaneLearningRegistry.Unlock()
		var flushErr error
		if victim != nil {
			flushErr = victim.flush()
		}
		vaneLearningRegistry.Lock()
		if victim != nil {
			if current := vaneLearningRegistry.entries[victimKey]; current == victim {
				if flushErr == nil {
					delete(vaneLearningRegistry.entries, victimKey)
				} else {
					// P2 (audit 2026-11-22): the eviction gave up — clear the
					// flag so the surviving victim is handed out again.
					victim.evicting = false
				}
			}
			// else: replaced concurrently while flushing; nothing to delete.
		}
		if victim == nil || flushErr != nil || len(vaneLearningRegistry.entries) >= vaneLearningRegistryLimit {
			// Concurrent acquires refilled the registry while the victim was
			// flushing; degrade rather than evict a second victim here.
			vaneLearningRegistry.Unlock()
			return vaneLearningNoStoreCandidate(group, clock, stateTTL, maxStates, "node-state registry capacity unavailable")
		}
	}
	storeFactory := vaneLearningRegistry.storeFactory
	if storeFactory == nil {
		storeFactory = func() vaneLearningStore { return vaneCacheLearningStore{} }
	}
	// Opening the durable writer rotates its fencing token. Keep registry
	// publication serialized so a losing first-registration candidate cannot
	// fence the canonical owner that wins this key.
	candidate := newVaneLearningState(group, clock, storeFactory(), stateTTL, maxStates)
	candidate.mu.Lock()
	candidate.scheduleLegacySchemaRewriteLocked(candidate.clock.Now().UTC())
	candidate.mu.Unlock()
	vaneLearningRegistry.access++
	candidate.lastAccess = vaneLearningRegistry.access
	vaneLearningRegistry.entries[key] = candidate
	vaneLearningRegistry.Unlock()
	return candidate
}

func (s *vaneLearningState) reopenAfterLoadFailure(store vaneLearningStore) {
	s.mu.Lock()
	clock, stateTTL, maxStates := s.clock, s.stateTTL, s.maxStates
	s.mu.Unlock()
	loaded := newVaneLearningState(s.group, clock, store, stateTTL, maxStates)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadRetryStore = loaded.loadRetryStore
	s.lastError = loaded.lastError
	if loaded.store == nil {
		return
	}
	s.store = loaded.store
	// Deep-copy the token: the loaded snapshot's array would otherwise be shared
	// with the throwaway state, and a stale writer's append(s.storeToken[:0], ...)
	// would rewrite the live owner's token in place, silently defeating the CAS
	// fence (#273 review).
	s.storeToken = append([]byte(nil), loaded.storeToken...)
	s.available = loaded.available
	s.writeBlocked = s.writeBlocked || loaded.writeBlocked
	s.schemaMigratedFrom = loaded.schemaMigratedFrom
	s.schemaRewrite = loaded.schemaRewrite
	// Never replace live node pointers or resurrect a pruned incarnation.
	for key, node := range loaded.nodes {
		if s.nodes[key] == nil && s.nodeEpochs[key] == 0 {
			s.nodes[key] = node
			s.nodeEpochs[key] = node.epoch
			s.restoredNodes++
		}
	}
	for key, target := range loaded.targets {
		if _, exists := s.targets[key]; !exists {
			s.targets[key] = target
		}
	}
	if s.schemaRewrite {
		s.scheduleLegacySchemaRewriteLocked(s.clock.Now().UTC())
	} else if s.revision > s.processedRevision && !s.writeBlocked {
		s.queuePersistenceLocked(s.clock.Now().UTC(), false)
	}
}

// scheduleLegacySchemaRewriteLocked rewrites a legacy-schema row at the current
// schema. Only the state's owning caller may invoke it: the lease token from
// Load must stay with the live writer, never an orphan built for a reopen, or
// the orphan's flush would steal the token and strand the live state on a stale
// lease (#273).
func (s *vaneLearningState) scheduleLegacySchemaRewriteLocked(now time.Time) {
	if !s.schemaRewrite || s.store == nil || s.writeBlocked {
		return
	}
	s.schemaRewrite = false
	if s.revision == 0 {
		s.revision = 1
	}
	s.schedulePersistLocked(now)
}

// vaneLearningEvictOldestLocked picks the least-recently-accessed entry.
// Caller holds the registry lock; the victim is flushed with the lock
// released, then re-verified before deletion.
func vaneLearningEvictOldestLocked() (string, *vaneLearningState) {
	var victimKey string
	var victim *vaneLearningState
	var oldest uint64
	for candidateKey, candidate := range vaneLearningRegistry.entries {
		// P2 (audit 2026-11-22): another evictor is already flushing this
		// entry — never hand it out or evict it twice.
		if candidate.evicting || candidate.reopening {
			continue
		}
		if victim == nil || candidate.lastAccess < oldest {
			victimKey, victim, oldest = candidateKey, candidate, candidate.lastAccess
		}
	}
	if victim != nil {
		victim.evicting = true
	}
	return victimKey, victim
}

func activateVaneLearningState(state *vaneLearningState, stateTTL time.Duration, maxStates int) uint64 {
	state.mu.Lock()
	generation := state.generation + 1
	if generation == 0 {
		generation = 1
	}
	state.generation = generation
	state.stateTTL = stateTTL
	state.maxStates = maxStates
	state.mu.Unlock()
	return generation
}

func sharedVaneLearningState(group string, clock vaneClock, stateTTL time.Duration, maxStates int) (*vaneLearningState, uint64) {
	state := acquireVaneLearningState(group, clock, stateTTL, maxStates)
	return state, activateVaneLearningState(state, stateTTL, maxStates)
}

func FlushVaneLearningStatesContext(ctx context.Context) error {
	vaneLearningRegistry.Lock()
	states := make([]*vaneLearningState, 0, len(vaneLearningRegistry.entries))
	for _, state := range vaneLearningRegistry.entries {
		states = append(states, state)
	}
	vaneLearningRegistry.Unlock()

	results := make(chan error, len(states))
	for _, state := range states {
		go func(state *vaneLearningState) { results <- state.flush() }(state)
	}
	var result error
	for range states {
		select {
		case err := <-results:
			result = errors.Join(result, err)
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	}
	return result
}

// vaneLearningSchemaPeek is the only structure restore decodes before the
// schema decision. Every field is a json.RawMessage on purpose (#306 P2-11
// review): a future writer may change group/updatedAt to a different JSON type,
// and binding those fields here would turn "new schema, read-only" into a
// decode failure and an erroneous rewrite. Only schemaVersion is parsed before
// the gate; group/updatedAt are parsed after it, so their types only matter for
// schemas this build claims to understand.
//
// schemaVersion semantics: absent or JSON null means the legacy, unnamed v1
// row (schemaVersion 0) and is migrated; any other non-integer value is a
// malformed row. Unknown top-level keys are not listed here at all, so the
// decoder skips them without materialising them.
type vaneLearningSchemaPeek struct {
	SchemaVersion json.RawMessage `json:"schemaVersion"`
	Group         json.RawMessage `json:"group"`
	UpdatedAt     json.RawMessage `json:"updatedAt"`
}

// vaneLearningMaxClockRollback bounds how far the restore freshness reference
// may follow a future header stamp (#307 P2-4 nit). A header years in the
// future must not drag the reference (and every subsequent decay/age check)
// arbitrarily forward; only a plausible rollback is absorbed. Anything beyond
// this is treated as a header anomaly, and per-field stamps still decide.
const vaneLearningMaxClockRollback = vaneProfileAgeReset

func (s *vaneLearningState) restore(payload []byte) error {
	// PEEK BEFORE DECODE (#306 P2-11): read only the scalars first. encoding/json
	// skips the nodes/targets subtrees during this pass without allocating a
	// struct per element, so a future schema is flagged read-only before this
	// build's field types touch it.
	var peek vaneLearningSchemaPeek
	if err := json.Unmarshal(payload, &peek); err != nil {
		// A row that cannot be decoded cannot be a newer schema either: a newer
		// writer still emits valid JSON. Rewriting it at the current schema is
		// safe and clears the stale row (#273).
		s.schemaRewrite = true
		return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	}
	var schemaVersion int64
	if len(peek.SchemaVersion) > 0 && string(peek.SchemaVersion) != "null" {
		if err := json.Unmarshal(peek.SchemaVersion, &schemaVersion); err != nil {
			s.schemaRewrite = true
			return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
		}
	}
	if schemaVersion > VaneLearningSchemaVersion {
		// A newer schema must stay read-only: this build cannot interpret it,
		// and rewriting it in place would clobber a future writer's row (#257,
		// #306 P2-11). No decode and no rewrite.
		s.writeBlocked = true
		return fmt.Errorf("%w: unsupported node-state schema %d", errVaneStateUnusable, schemaVersion)
	}
	legacySchema := schemaVersion < VaneLearningSchemaVersion
	if legacySchema {
		// Older schemas only ever added fields (v1 carried name/identity/
		// lastSeen/tcp/udp; everything since is additive and omitempty), so the
		// streaming decode populates every field this build reads. Adopt the row
		// and let the owner rewrite it at the current schema instead of freezing
		// it read-only forever (#273). schemaRewrite is armed only once the
		// group header check below passes (#313 PR-E 36): a row that
		// belongs to another group must never be overwritten by this one.
		s.schemaMigratedFrom = int(schemaVersion)
	}
	// The schema decision is final; only now may group/updatedAt be bound to
	// their real types. A future schema with different types never reaches this
	// point.
	var group string
	if len(peek.Group) > 0 && string(peek.Group) != "null" {
		if err := json.Unmarshal(peek.Group, &group); err != nil {
			return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
		}
	}
	if group != s.group {
		// A row naming another group is never this group's to overwrite
		// (#313 PR-E 36). A legacy row with no group at all sits at this
		// group's storage key and may still self-heal by rewrite.
		if legacySchema && group == "" {
			s.schemaRewrite = true
		}
		return fmt.Errorf("%w: node-state group mismatch", errVaneStateUnusable)
	}
	if legacySchema {
		s.schemaRewrite = true
	}
	var updatedAt time.Time
	if len(peek.UpdatedAt) > 0 && string(peek.UpdatedAt) != "null" {
		if err := json.Unmarshal(peek.UpdatedAt, &updatedAt); err != nil {
			return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
		}
	}
	if updatedAt.IsZero() {
		return fmt.Errorf("%w: node-state timestamp missing", errVaneStateUnusable)
	}
	now := s.clock.Now().UTC()
	// CLOCK-ROLLBACK (#307 P2-4): a header past the future-skew tolerance is not
	// a reason to discard the whole snapshot. The header stamp is advisory; if
	// it is ahead of now, the wall clock stepped backwards (>5min). Clamp the
	// freshness reference UP to the header so per-field stamps still read as
	// their own age instead of looking "future/corrupt", keeping the 7-day
	// archive across the rollback. Individual fields still validate against
	// restoreNow with their own tolerances, so a genuinely bad field is still
	// dropped.
	restoreNow := now
	if updatedAt.After(now.Add(vaneFutureStampTolerance)) {
		rollback := updatedAt.Sub(now)
		if rollback > vaneLearningMaxClockRollback {
			rollback = vaneLearningMaxClockRollback
		}
		restoreNow = now.Add(rollback)
	}

	invalidNodes, invalidTargets, err := s.restoreStreamingLocked(payload, restoreNow)
	if err != nil {
		return err
	}
	// Bounded restore (#299): the payload is editor/attacker controlled, so the
	// same caps the snapshot path applies must run here too. Without this a
	// 2 MB row can park tens of thousands of nodes/targets in memory and turn
	// the first over-cap pushTarget into a long O(n²) trim under a.mu and
	// learning.mu.
	if invalidNodes > 0 || invalidTargets > 0 {
		// Self-heal (#313 PR-E 35): the adopted set is clean, so rewrite
		// the row without the invalid entries instead of re-reporting
		// them on every start until unrelated traffic dirties the state.
		s.schemaRewrite = true
	}
	s.truncateRestoredLocked()
	// The durable revision is diagnostic metadata, not a cross-process CAS
	// sequence. A fresh writer lease starts its own bounded local sequence.
	s.revision = 0
	s.processedRevision = 0
	if invalidNodes > 0 {
		return fmt.Errorf("node state contained %d invalid entries", invalidNodes)
	}
	if invalidTargets > 0 {
		return fmt.Errorf("node state contained %d invalid target entries", invalidTargets)
	}
	return nil
}

// restoreStreamingLocked walks the payload with a json.Decoder and adopts nodes
// and targets one element at a time (#306 P2-10). The old code unmarshalled the
// whole nodes array into a []vanePersistedNode first: a 2 MB payload of empty
// "{}" objects decoded into ~700k structs and OOMed small routers on every
// restart. Streaming keeps one scratch element plus the bounded retained set
// live at once.
func (s *vaneLearningState) restoreStreamingLocked(payload []byte, now time.Time) (int, int, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	if token, err := dec.Token(); err != nil {
		return 0, 0, fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	} else if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return 0, 0, fmt.Errorf("%w: decode node state: not an object", errVaneStateUnusable)
	}
	invalidNodes, invalidTargets := 0, 0
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return 0, 0, fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
		}
		key, _ := keyToken.(string)
		switch key {
		case "nodes":
			if err := s.restoreNodesStreamLocked(dec, now, &invalidNodes); err != nil {
				return 0, 0, err
			}
		case "targets":
			if err := s.restoreTargetsStreamLocked(dec, now, &invalidTargets); err != nil {
				return 0, 0, err
			}
		default:
			// schemaVersion/group/revision/updatedAt were read by the peek; skip
			// anything else without materialising it.
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return 0, 0, fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
			}
		}
	}
	if _, err := dec.Token(); err != nil { // consume the closing '}'
		return 0, 0, fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	}
	return invalidNodes, invalidTargets, nil
}

// vaneLearningDecodeStreamError reports whether a json.Decoder error is
// stream-level — the payload's syntax or its end — rather than evidence
// confined to the element just decoded. Only these errors make the whole
// snapshot unusable: after them the element boundary cannot be trusted. Any
// other Decode error (a field type mismatch, a time.Time UnmarshalJSON
// rejection such as *time.ParseError, ...) leaves the decoder at the element
// boundary, so it counts as invalid evidence and the walk continues.
// (#311 review blocker: the old *json.UnmarshalTypeError-only test escalated
// such an element error to a whole-snapshot failure.)
func vaneLearningDecodeStreamError(err error) bool {
	var syntaxErr *json.SyntaxError
	return errors.As(err, &syntaxErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (s *vaneLearningState) restoreNodesStreamLocked(dec *json.Decoder, now time.Time, invalid *int) error {
	token, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	} else if token == nil {
		// "nodes": null — an absent array (a snapshot with no nodes marshals the
		// nil slice this way). Not corruption, just nothing to adopt.
		return nil
	} else if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return fmt.Errorf("%w: decode node state: nodes is not an array", errVaneStateUnusable)
	}
	nodeLimit := s.restoredNodeLimit()
	// Work a little above the final cap so an incremental trim runs rarely; the
	// retained set never exceeds 2*nodeLimit, keeping a hostile array bounded.
	// SATURATE: a 32-bit build with a maxStates near MaxInt would overflow the
	// doubled cap negative and trim on every element.
	workingCap := nodeLimit
	if nodeLimit <= math.MaxInt/2 {
		workingCap = nodeLimit * 2
	}
	// ONE-PASS DECODE (#306 P2-10 review): decode each element straight into a
	// reused struct. The earlier RawMessage hop decoded the element twice
	// (Decode into a buffer, then Unmarshal into the struct), which churned
	// ~45 MB on a 300k-element array. A single Decode keeps memory at the
	// payload plus one scratch struct plus the bounded retained set.
	//
	// Error semantics (#311 review blocker): classify by stream-level error.
	// Only *json.SyntaxError / io.EOF / io.ErrUnexpectedEOF mean the stream is
	// no longer trustworthy and the whole snapshot is unusable. Any other
	// decode error is confined to THIS element (a field type mismatch, a
	// time.Time UnmarshalJSON rejection returning a plain error, ...): count
	// it invalid and keep walking — the decoder is already at the element
	// boundary.
	var node vanePersistedNode
	for dec.More() {
		node = vanePersistedNode{}
		if err := dec.Decode(&node); err != nil {
			if vaneLearningDecodeStreamError(err) {
				return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
			}
			*invalid++
			continue
		}
		s.adoptRestoredNodeLocked(node, now, invalid)
		if len(s.nodes) > workingCap {
			s.trimRestoredNodesLocked(nodeLimit)
		}
	}
	if _, err := dec.Token(); err != nil { // consume the closing ']'
		return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	}
	return nil
}

func (s *vaneLearningState) adoptRestoredNodeLocked(node vanePersistedNode, now time.Time, invalid *int) {
	if node.Name == "" || len(node.Name) > 4096 || !vaneIdentityIsPersistent(node.Identity) || len(node.Identity) > 4096 || node.LastSeen.IsZero() || node.LastSeen.After(now.Add(vaneFutureStampTolerance)) {
		*invalid++
		return
	}
	restored, ok, bad := restoreVaneNode(node, now)
	if bad {
		*invalid++
	}
	if !ok {
		return
	}
	key := vaneLearningNodeKey(node.Name, node.Identity)
	if previous, exists := s.nodes[key]; exists {
		*invalid++
		if previous == nil || !node.LastSeen.After(previous.lastObservedAt) {
			return
		}
	}
	restored.epoch = 1
	s.nodes[key] = restored
	s.nodeEpochs[key] = restored.epoch
}

func (s *vaneLearningState) restoreTargetsStreamLocked(dec *json.Decoder, now time.Time, invalid *int) error {
	token, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	} else if token == nil {
		// "nodes": null — an absent array (a snapshot with no targets marshals the
		// nil slice this way). Not corruption, just nothing to adopt.
		return nil
	} else if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return fmt.Errorf("%w: decode node state: targets is not an array", errVaneStateUnusable)
	}
	workingCap := vaneLearningTargetLimit * 2
	// One-pass decode for the same reason as the nodes array; per-element
	// errors are skipped, stream-level corruption is fatal (same classification
	// as restoreNodesStreamLocked).
	var target vanePersistedTarget
	for dec.More() {
		target = vanePersistedTarget{}
		if err := dec.Decode(&target); err != nil {
			if vaneLearningDecodeStreamError(err) {
				return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
			}
			*invalid++
			continue
		}
		s.adoptRestoredTargetLocked(target, now, invalid)
		if len(s.targets) > workingCap {
			s.trimRestoredTargetsLocked(vaneLearningTargetLimit)
		}
	}
	if _, err := dec.Token(); err != nil { // consume the closing ']'
		return fmt.Errorf("%w: decode node state: %w", errVaneStateUnusable, err)
	}
	return nil
}

// vanePersistedTargetValid is the one domain check for a persisted target
// (#313 PR-E 61): restore, pushTarget and the snapshot all apply it, so a
// record one path writes is never a record another path calls invalid.
// Freshness is the caller's separate check. The three telemetry counters
// share the durable-counter ceiling with the node counters: a MaxInt64 row
// would seed a live record that wraps negative on its next increment and
// distorts the stall ratio (#304).
func vanePersistedTargetValid(target vanePersistedTarget, now time.Time) bool {
	return target.TargetScope != "" && len(target.TargetScope) <= 4096 &&
		target.Candidate != "" && len(target.Candidate) <= 4096 &&
		vaneIdentityIsPersistent(target.Identity) && len(target.Identity) <= 4096 &&
		target.LossSamples >= 0 && target.LossSamples <= vaneLearningMaximumCounter &&
		target.AttemptCount >= 0 && target.AttemptCount <= vaneLearningMaximumCounter &&
		target.SuspectedStallCount >= 0 && target.SuspectedStallCount <= vaneLearningMaximumCounter &&
		!(target.LossSamples == 0 && target.AttemptCount == 0) &&
		!math.IsNaN(target.LossEMA) && !math.IsInf(target.LossEMA, 0) && target.LossEMA >= 0 && target.LossEMA <= 1 &&
		!target.LastObservedAt.IsZero() && !target.LastObservedAt.After(now.Add(vaneFutureStampTolerance))
}

func (s *vaneLearningState) adoptRestoredTargetLocked(target vanePersistedTarget, now time.Time, invalid *int) {
	if !vanePersistedTargetValid(target, now) {
		*invalid++
		return
	}
	// EXPIRE: a record older than the node-profile window is expired evidence,
	// not corruption — drop it silently instead of counting it invalid, which
	// would fail the whole restore.
	if !vaneTargetFailureFresh(now, target.LastObservedAt) {
		return
	}
	transport, transportOK := parseVaneTransport(target.Transport)
	if !transportOK {
		*invalid++
		return
	}
	key := vaneLearningTargetKey(transport, target.TargetScope, target.Port, target.Candidate, target.Identity)
	if previous, exists := s.targets[key]; exists && !target.LastObservedAt.After(previous.LastObservedAt) {
		return
	}
	s.targets[key] = target
}

func (s *vaneLearningState) restoredNodeLimit() int {
	// max-states 0 means retain nothing on every path (#313 PR-E 86/61):
	// restore must not resurrect a thousand rows the snapshot would then
	// refuse to write back. A positive cap keeps the deferred bound —
	// at least the default — until membership is known (pruneLocked
	// applies the configured cap once providers expose the members).
	if s.maxStates <= 0 {
		return 0
	}
	nodeLimit := s.maxStates
	if nodeLimit < vaneDefaultMaxStates {
		nodeLimit = vaneDefaultMaxStates
	}
	return nodeLimit
}

// pruneNodeEpochsLocked bounds the epoch tombstone table (#313 PR-E 34/58).
// deleteLearningNodeLocked keeps an incremented epoch per deleted key to
// fence delayed callbacks, but identity churn otherwise grows the map for
// the process lifetime. Live nodes keep their epoch; tombstones beyond
// twice the state cap (at least the default) are dropped. A callback older
// than that many deletions can then rebind a recreated row — it would have
// to outlive thousands of incarnations, and bounded memory wins.
func (s *vaneLearningState) pruneNodeEpochsLocked() {
	limit := 2 * s.maxStates
	if limit < vaneDefaultMaxStates {
		limit = vaneDefaultMaxStates
	}
	for key := range s.nodeEpochs {
		if len(s.nodeEpochs) <= limit {
			return
		}
		if s.nodes[key] == nil {
			delete(s.nodeEpochs, key)
		}
	}
}

func restoreVaneNode(node vanePersistedNode, now time.Time) (*vaneNodeState, bool, bool) {
	tcp, tcpValid, tcpInvalid := restoreVaneMetrics(node.TCP, now)
	udp, udpValid, udpInvalid := restoreVaneMetrics(node.UDP, now)
	state := &vaneNodeState{
		name: node.Name, identity: node.Identity, tcp: tcp, udp: udp, lastObservedAt: node.LastSeen,
	}
	cumulInvalid := false
	// E: the cumulative loss pair is only restored while fresh; stale counters
	// are dropped entirely so a past lossy phase cannot label the node forever.
	if vaneFreshness(node.CumulObservedAt, now) {
		if node.CumulSent > vaneLearningMaximumCounter || node.CumulRetrans > vaneLearningMaximumCounter {
			// A segment counter beyond the ceiling is corruption, not evidence;
			// adopting it would let a hand-edited row freeze the loss ratio.
			cumulInvalid = true
		} else {
			// Apply the same decay the booking path applies, so a restart does not
			// skip the interval between the last booking and now. The decayed
			// counters are paired with NOW, not with the old stamp: the booking
			// path decays over now.Sub(cumulAt), so keeping the old stamp would
			// decay the same interval a second time on the first post-restart
			// booking (exp(-2t/τ) instead of exp(-t/τ)).
			// A stamp inside the clock-skew tolerance books a ZERO interval instead
			// of a negative one, so a rollback cannot inflate the counters (#299).
			elapsed := now.Sub(node.CumulObservedAt)
			if elapsed < 0 {
				elapsed = 0
			}
			decay := math.Exp(-elapsed.Seconds() / vaneCumulDecayTauSeconds)
			state.cumulSent = uint64(math.Round(float64(node.CumulSent) * decay))
			state.cumulRetrans = uint64(math.Round(float64(node.CumulRetrans) * decay))
			state.cumulAt = now
		}
	}
	profileValid, profileInvalid := restoreVaneProfile(state, node, now)
	// The debt restores on its own stamp (#313 PR-E 28/85), not on
	// CountersAt or LastSeen freshness: a fresh counters sample must not
	// revive an old debt, and a stale counters group must not erase a
	// fresh one. A pre-stamp row falls back to CountersAt (or LastSeen
	// for a pure-cooling row) once, then carries the stamp forward.
	if node.SwitchAway != 0 {
		stamp := node.SwitchAwayAt
		if stamp.IsZero() {
			stamp = node.CountersAt
			if stamp.IsZero() {
				stamp = node.LastSeen
			}
		}
		if vaneFreshness(stamp, now) {
			if node.SwitchAway < 0 || node.SwitchAway > vaneLearningMaximumCounter {
				// Field-level invalid: do not discard a row that still
				// carries other valid profile metrics.
				profileInvalid = true
			} else {
				state.switchAway = vaneCounterToInt(node.SwitchAway)
				state.switchAwayAt = stamp
			}
		}
	}
	debtValid := state.switchAway > 0
	// A node whose only surviving reputation is the cumulative TCP loss pair
	// (cumulSent/cumulRetrans) is still a node we know something about. The
	// struct comment promises "a restart must not erase a node's reputation",
	// so keep it instead of dropping it for lacking an EMA/profile sample.
	cumulValid := state.cumulSent > 0 || state.cumulRetrans > 0
	if !tcpValid && !udpValid && !profileValid && !cumulValid && !debtValid {
		return nil, false, tcpInvalid || udpInvalid || profileInvalid || cumulInvalid
	}
	return state, true, tcpInvalid || udpInvalid || profileInvalid || cumulInvalid
}

// restoreVaneProfile restores the C batch counters. Out-of-domain values are
// invalid and zeroed (the store never clamps in place), and a group untouched
// for vaneProfileAgeReset is dropped so an old peak cannot pin a node forever.
func restoreVaneProfile(state *vaneNodeState, node vanePersistedNode, now time.Time) (bool, bool) {
	invalid := false
	fresh := func(at time.Time) bool {
		return vaneFreshness(at, now)
	}
	if fresh(node.CountersAt) {
		switch {
		case node.SuccessCount > vaneLearningMaximumCounter || node.FailureCount > vaneLearningMaximumCounter:
			// A counter above the ceiling is corruption, not evidence: adopting
			// it would freeze the success ratio for ~1e18 samples (#299).
			invalid = true
		default:
			state.successCount, state.failureCount, state.countersAt = node.SuccessCount, node.FailureCount, node.CountersAt
		}
	}
	if fresh(node.MaxRateAt) {
		switch {
		case math.IsNaN(node.MaxDownloadRate) || math.IsInf(node.MaxDownloadRate, 0) || node.MaxDownloadRate < 0:
			invalid = true
		case node.MaxDownloadRate > vaneLearningMaximumRateBPS:
			invalid = true
		case node.MaxDownloadRate > 0:
			state.maxDownloadRate, state.maxRateAt = node.MaxDownloadRate, node.MaxRateAt
		}
	}
	// Validate only while fresh, exactly like the peak rate above: a stale
	// entry is expired evidence dropped silently, not corruption. Flagging
	// it invalid would report a partial restore for a row that was simply
	// old. (The targets loop in restore differs: it validates fields
	// first, so a stale entry with out-of-domain fields still counts
	// invalid there; only an otherwise-valid expired entry drops silently.)
	if fresh(node.LatencyAt) {
		switch {
		case node.LatencyMs < 0 || node.LatencyMs > vaneLearningMaximumLatencyMs ||
			math.IsNaN(node.LatencyMs) || math.IsInf(node.LatencyMs, 0) ||
			(node.LatencyMs == 0 && node.LatencySamples > 0) ||
			node.LatencySamples > vaneLearningMaximumCounter:
			invalid = true
		case node.LatencySamples > 0 && node.LatencyMs > 0:
			state.latencyMs, state.latencySamples, state.latencyAt = node.LatencyMs, node.LatencySamples, node.LatencyAt
		}
	}
	if fresh(node.TotalsAt) {
		switch {
		case node.TotalDuration < 0 || node.TotalDuration > vaneLearningMaximumCounter || node.DurationCount > vaneLearningMaximumCounter:
			// The millisecond total shares the counter ceiling (#313 PR-E
			// 57): the old cap sat at the int64 overflow boundary, so one
			// live increment after restore wrapped the total negative.
			invalid = true
		default:
			if node.TotalDuration > 0 && node.DurationCount > 0 {
				state.totalDuration = time.Duration(node.TotalDuration) * time.Millisecond
				state.durationCount = node.DurationCount
			}
			if node.DownloadTotal > vaneLearningMaximumTotalBytes {
				invalid = true
			} else if node.DownloadTotal > 0 {
				state.downloadTotal = node.DownloadTotal
			}
			if state.downloadTotal > 0 || state.durationCount > 0 {
				state.totalsAt = node.TotalsAt
			}
		}
	}
	valid := state.successCount+state.failureCount > 0 || state.maxDownloadRate > 0 ||
		state.durationCount > 0 || state.downloadTotal > 0 || state.latencySamples > 0
	return valid, invalid
}

func restoreVaneMetrics(metrics vanePersistedMetrics, now time.Time) (vaneMetrics, bool, bool) {
	failure, failureValid, failureInvalid := restoreVaneDualMetric(metrics.Failure, now, vaneLearningMaximumFailureAverage)
	connect, connectValid, connectInvalid := restoreVaneDualMetric(metrics.Connect, now, vaneLearningMaximumConnectAverage)
	response, responseValid, responseInvalid := restoreVaneDualMetric(metrics.Response, now, vaneLearningMaximumResponseAverage)
	throughput, throughputValid, throughputInvalid := restoreVaneDualMetric(metrics.Throughput, now, vaneLearningMaximumThroughputAverage)
	jitter, jitterValid, jitterInvalid := restoreVaneJitter(metrics.Jitter, now)
	// The profile restores but never decides validity: a node kept alive only by its
	// profile would resurrect selection state from telemetry.
	return vaneMetrics{failure: failure, connect: connect, response: response, throughput: throughput, jitter: jitter, profile: restoreVaneThroughputProfile(metrics.Profile, now)},
		failureValid || connectValid || responseValid || throughputValid || jitterValid,
		failureInvalid || connectInvalid || responseInvalid || throughputInvalid || jitterInvalid
}

func restoreVaneDualMetric(metric vanePersistedDualMetric, now time.Time, maxAverage float64) (vaneDualMetric, bool, bool) {
	fast, fastValid, fastInvalid := restoreVaneDecayLayer(metric.Fast, now, maxAverage)
	slow, slowValid, slowInvalid := restoreVaneDecayLayer(metric.Slow, now, maxAverage)
	return vaneDualMetric{fast: fast, slow: slow}, fastValid || slowValid, fastInvalid || slowInvalid
}

func restoreVaneJitter(persisted *vanePersistedJitter, now time.Time) (vaneJitterTracker, bool, bool) {
	if persisted == nil {
		return vaneJitterTracker{}, false, false
	}
	mean, meanValid, meanInvalid := restoreVaneDualMetric(persisted.Mean, now, vaneLearningMaximumJitterValue)
	deviation, deviationValid, deviationInvalid := restoreVaneDualMetric(persisted.Deviation, now, vaneLearningMaximumJitterValue)
	tracker := vaneJitterTracker{mean: mean, deviation: deviation, samples: vaneCounterToInt(persisted.Samples)}
	// Same ceiling as every other durable sample counter (#304): a MaxInt
	// sample count would wrap negative on the next live observation and kill
	// the jitter estimate. Above the cap the whole layer is invalid, matching
	// the out-of-domain counter rule used by the node counters.
	if persisted.Samples < 0 || persisted.Samples > vaneLearningMaximumCounter {
		return vaneJitterTracker{}, false, true
	}
	if persisted.Samples == 0 {
		if meanValid || deviationValid {
			return vaneJitterTracker{}, false, true
		}
		return tracker, false, meanInvalid || deviationInvalid
	}
	valid := meanValid || deviationValid
	invalid := meanInvalid || deviationInvalid
	if !valid {
		invalid = true
	}
	return tracker, valid, invalid
}

func restoreVaneDecayLayer(layer vanePersistedDecayLayer, now time.Time, maxAverage float64) (vaneDecayLayer, bool, bool) {
	if !layer.Valid {
		invalid := layer.Weight != 0 || layer.Sum != 0 || !layer.UpdatedAt.IsZero()
		return vaneDecayLayer{}, false, invalid
	}
	if layer.Weight <= 0 || layer.Weight > vaneLearningMaximumWeight || math.IsNaN(layer.Weight) || math.IsInf(layer.Weight, 0) ||
		layer.Sum < 0 || math.IsNaN(layer.Sum) || math.IsInf(layer.Sum, 0) || layer.UpdatedAt.IsZero() ||
		layer.UpdatedAt.After(now.Add(vaneFutureStampTolerance)) || layer.Sum/layer.Weight > maxAverage+vaneLearningAverageSlack {
		return vaneDecayLayer{}, false, true
	}
	return vaneDecayLayer{weight: layer.Weight, sum: layer.Sum, updatedAt: layer.UpdatedAt, valid: true}, true, false
}

func persistVaneDecayLayer(layer vaneDecayLayer) vanePersistedDecayLayer {
	return vanePersistedDecayLayer{Weight: layer.weight, Sum: layer.sum, UpdatedAt: layer.updatedAt, Valid: layer.valid}
}

func persistVaneDualMetric(metric vaneDualMetric) vanePersistedDualMetric {
	return vanePersistedDualMetric{Fast: persistVaneDecayLayer(metric.fast), Slow: persistVaneDecayLayer(metric.slow)}
}

func persistVaneJitter(tracker vaneJitterTracker) *vanePersistedJitter {
	if tracker.samples == 0 {
		return nil
	}
	return &vanePersistedJitter{Mean: persistVaneDualMetric(tracker.mean),
		Deviation: persistVaneDualMetric(tracker.deviation), Samples: int64(tracker.samples)}
}

func persistVaneMetrics(metrics vaneMetrics, now time.Time) vanePersistedMetrics {
	return vanePersistedMetrics{
		Failure:    persistVaneDualMetric(metrics.failure),
		Connect:    persistVaneDualMetric(metrics.connect),
		Response:   persistVaneDualMetric(metrics.response),
		Throughput: persistVaneDualMetric(metrics.throughput),
		Jitter:     persistVaneJitter(metrics.jitter),
		Profile:    persistVaneThroughputProfile(&metrics.profile, now),
	}
}

// pushTarget mirrors one live target record's telemetry into the
// learning state (round6 item 3). The group calls it while holding a.mu —
// the same a.mu → learning order the observe path uses — and only the
// learning lock is taken here. The flush serializes from the map without
// ever reaching back for a.mu. Over the cap the oldest entries evict first
// (lastObservedAt ascending, key text breaking ties), matching the snapshot
// ordering.
//
// A caller that must fence the write against a reload (the generation bump
// runs under this same lock) uses pushTargetLocked with the lock already
// held, so the fence check and the write are atomic against the bump.
func (s *vaneLearningState) pushTarget(target vanePersistedTarget, now time.Time) {
	if s == nil || target.TargetScope == "" || target.Candidate == "" || target.Identity == "" {
		return
	}
	if _, transportOK := parseVaneTransport(target.Transport); !transportOK {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pushTargetLocked(target, now)
}

// pushTargetLocked is pushTarget with the learning lock already held: the
// caller checked the reload fence under this same lock, so the generation
// cannot have been bumped between the check and the write.
func (s *vaneLearningState) pushTargetLocked(target vanePersistedTarget, now time.Time) {
	transport, transportOK := parseVaneTransport(target.Transport)
	if !transportOK || !vanePersistedTargetValid(target, now) {
		return
	}
	s.targets[vaneLearningTargetKey(transport, target.TargetScope, target.Port, target.Candidate, target.Identity)] = target
	if over := len(s.targets) - vaneLearningTargetLimit; over > 0 {
		s.trimTargetsLocked(over)
	}
	s.markDirtyLocked(now.UTC())
}

// trimTargetsLocked deletes the oldest count target records. A small overshoot
// takes the scan path (one map walk per evicted record, no allocation); a large
// one collects every key, sorts once (lastObservedAt ascending, key text
// breaking ties) and deletes the first count. The previous loop rescanned the
// whole map once per evicted record, which is O(n²): the first push over a
// 7k-record restore held both a.mu and learning.mu for seconds (#299).
//
// The comparator invocation count is returned only so tests can pin that the
// trim stays a single sort instead of degrading back to the rescan loop; the
// scan path returns zero because it never compares through a sort.
func (s *vaneLearningState) trimTargetsLocked(count int) int {
	if count <= 0 {
		return 0
	}
	if count > len(s.targets) {
		count = len(s.targets)
	}
	if count <= vaneTargetTrimScanLimit {
		s.trimTargetsScanLocked(count)
		return 0
	}
	candidates := make([]vaneTruncateCandidate, 0, len(s.targets))
	for key, target := range s.targets {
		candidates = append(candidates, vaneTruncateCandidate{key: key, at: target.LastObservedAt})
	}
	comparisons := 0
	sort.Slice(candidates, func(i, j int) bool {
		comparisons++
		if !candidates[i].at.Equal(candidates[j].at) {
			return candidates[i].at.Before(candidates[j].at)
		}
		return candidates[i].key < candidates[j].key
	})
	for index := 0; index < count && index < len(candidates); index++ {
		delete(s.targets, candidates[index].key)
	}
	return comparisons
}

// trimTargetsScanLocked evicts count records with one map walk each, picking
// the oldest key (key text breaking ties) exactly like the sort path orders
// them. Only used for a small overshoot, where count*n stays far below the
// sort's cost (#304).
func (s *vaneLearningState) trimTargetsScanLocked(count int) {
	for ; count > 0; count-- {
		var oldestKey string
		var oldestAt time.Time
		for key, target := range s.targets {
			if oldestKey == "" || target.LastObservedAt.Before(oldestAt) ||
				(target.LastObservedAt.Equal(oldestAt) && key < oldestKey) {
				oldestKey, oldestAt = key, target.LastObservedAt
			}
		}
		if oldestKey == "" {
			return
		}
		delete(s.targets, oldestKey)
	}
}

// deleteTargetLocked drops one mirrored target record (#313 PR-E 39): a
// cleared live failure must not leave the learning copy behind for the next
// observation to seed the cleared loss/stall verdict back from.
func (s *vaneLearningState) deleteTargetLocked(transport vaneTransport, targetScope string, port uint16, candidate, identity string, now time.Time) {
	key := vaneLearningTargetKey(transport, targetScope, port, candidate, identity)
	if _, ok := s.targets[key]; ok {
		delete(s.targets, key)
		s.markDirtyLocked(now.UTC())
	}
}

// seedTarget returns the persisted telemetry for one pair so a live record
// without data can start from the restored values instead of zero
// (round6 item 3). Called with a.mu held; takes only learning.mu.
func (s *vaneLearningState) seedTarget(transport vaneTransport, targetScope string, port uint16, candidate, identity string) (vanePersistedTarget, bool) {
	if s == nil || targetScope == "" || candidate == "" || identity == "" {
		return vanePersistedTarget{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	target, ok := s.targets[vaneLearningTargetKey(transport, targetScope, port, candidate, identity)]
	if !ok {
		// Scope namespacing: rows persisted by older builds carry the bare
		// value as the whole scope. Adopt such a row once for the first
		// namespaced scope that asks — deleting it so a second rule kind
		// with the same bare value cannot inherit the same record — and
		// the next push writes it back under the namespaced scope. The
		// schema is unchanged, so a downgrade still reads every row; it
		// just sees the namespaced scopes as distinct buckets.
		legacy, namespaced := vaneLegacyScopeValue(targetScope)
		if !namespaced {
			return vanePersistedTarget{}, false
		}
		legacyKey := vaneLearningTargetKey(transport, legacy, port, candidate, identity)
		target, ok = s.targets[legacyKey]
		if !ok {
			return vanePersistedTarget{}, false
		}
		delete(s.targets, legacyKey)
		s.markDirtyLocked(s.clock.Now().UTC())
	}
	// EXPIRE: the in-memory store ages too — a record pushed weeks ago and
	// never refreshed must not seed a fresh live record.
	if !vaneTargetFailureFresh(s.clock.Now(), target.LastObservedAt) {
		return vanePersistedTarget{}, false
	}
	return target, true
}

// markDirtyLocked must be called with s.mu held after a persisted field changes.
func (s *vaneLearningState) markDirtyLocked(now time.Time) {
	if s.revision == math.MaxUint64 {
		s.writeBlocked = true
		s.lastError = "node-state revision exhausted"
		return
	}
	s.revision++
	if s.store == nil || s.retiring || s.writeBlocked {
		return
	}
	s.queuePersistenceLocked(now.UTC(), false)
}

func (s *vaneLearningState) queuePersistenceLocked(now time.Time, force bool) {
	interval := s.persistInterval
	if interval <= 0 {
		interval = vaneLearningPersistInterval
	}
	if s.persistRetryAt.After(now) {
		if s.persistTimer == nil && !s.persistRunning {
			s.persistTimer = time.AfterFunc(s.persistRetryAt.Sub(now), s.flushDelayed)
		}
		return
	}
	elapsed := now.Sub(s.lastScheduled)
	if elapsed < 0 {
		elapsed = 0
	}
	if force || elapsed >= interval {
		s.schedulePersistLocked(now)
		return
	}
	if s.persistTimer == nil {
		s.persistTimer = time.AfterFunc(interval-elapsed, s.flushDelayed)
	}
}

// vaneTruncateCandidate is one durable entry's ordering key: newest
// lastObservedAt first, key text breaking ties, so both the snapshot and the
// restore keep exactly the same survivors.
type vaneTruncateCandidate struct {
	key string
	at  time.Time
}

// truncateLocked keeps the newest limit candidates and returns the retained
// prefix. Callers hold s.mu, or own the state exclusively during construction
// (restore). A negative limit (which construction rejects, but a direct
// learning state can still carry) retains nothing, matching max-states 0.
func truncateLocked(candidates []vaneTruncateCandidate, limit int) []vaneTruncateCandidate {
	if limit < 0 {
		limit = 0
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].at.Equal(candidates[j].at) {
			return candidates[i].at.After(candidates[j].at)
		}
		return candidates[i].key < candidates[j].key
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	return candidates
}

// truncateRestoredLocked applies the restore caps to what restore just
// adopted (#299). The payload is editor controlled and had no bound of its
// own, so a 2 MB row could park thousands of extra entries in memory until the
// first persist trimmed them.
//
// Targets are cut to vaneLearningTargetLimit outright: nothing about them is
// membership dependent. Nodes keep the deferred deterministic bound
// (TestVaneLearningRestoreDefersDeterministicBoundUntilMembershipIsKnown):
// pruneLocked applies maxStates only once providers expose which nodes are
// current members. Restore still enforces a hard ceiling of at least the
// default max-states so a hostile row cannot park tens of thousands of node
// structs.
func (s *vaneLearningState) truncateRestoredLocked() {
	s.trimRestoredNodesLocked(s.restoredNodeLimit())
	s.trimRestoredTargetsLocked(vaneLearningTargetLimit)
	s.restoredNodes = len(s.nodes)
}

// trimRestoredNodesLocked keeps the newest nodeLimit node entries, mirroring
// truncateLocked's ordering, and evicts their epochs with them. The streaming
// restore calls it incrementally so a hostile array never grows past
// 2*nodeLimit; the final call is the same function at the same limit.
func (s *vaneLearningState) trimRestoredNodesLocked(nodeLimit int) {
	nodes := make([]vaneTruncateCandidate, 0, len(s.nodes))
	for key, state := range s.nodes {
		at := time.Time{}
		if state != nil {
			at = state.lastObservedAt
		}
		nodes = append(nodes, vaneTruncateCandidate{key: key, at: at})
	}
	keptNodes := make(map[string]struct{}, len(nodes))
	for _, candidate := range truncateLocked(nodes, nodeLimit) {
		keptNodes[candidate.key] = struct{}{}
	}
	for key := range s.nodes {
		if _, ok := keptNodes[key]; !ok {
			delete(s.nodes, key)
			delete(s.nodeEpochs, key)
		}
	}
}

func (s *vaneLearningState) trimRestoredTargetsLocked(limit int) {
	targets := make([]vaneTruncateCandidate, 0, len(s.targets))
	for key, target := range s.targets {
		targets = append(targets, vaneTruncateCandidate{key: key, at: target.LastObservedAt})
	}
	keptTargets := make(map[string]struct{}, len(targets))
	for _, candidate := range truncateLocked(targets, limit) {
		keptTargets[candidate.key] = struct{}{}
	}
	for key := range s.targets {
		if _, ok := keptTargets[key]; !ok {
			delete(s.targets, key)
		}
	}
}

func (s *vaneLearningState) snapshotLocked(now time.Time) vaneLearningSnapshot {
	candidates := make([]vaneTruncateCandidate, 0, len(s.nodes))
	for key, state := range s.nodes {
		// The snapshot writes only what restore would adopt (#313 PR-E
		// 61): persistent identity, bounded name/identity, a usable
		// LastSeen. Anything else would be invalid on the next start.
		if state != nil && vaneIdentityIsPersistent(state.identity) &&
			state.name != "" && len(state.name) <= 4096 && len(state.identity) <= 4096 &&
			!state.lastObservedAt.IsZero() && !state.lastObservedAt.After(now.Add(vaneFutureStampTolerance)) {
			candidates = append(candidates, vaneTruncateCandidate{key: key, at: state.lastObservedAt})
		}
	}
	candidates = truncateLocked(candidates, s.maxStates)
	nodes := make([]vanePersistedNode, 0, len(candidates))
	for _, candidate := range candidates {
		state := s.nodes[candidate.key]
		// An expired debt is written as no debt (#313 PR-E 28/85/35), not
		// carried forward for restore to drop every restart.
		switchAway, switchAwayAt := int64(state.switchAwayDebt(now)), state.switchAwayStamp()
		if switchAway == 0 {
			switchAwayAt = time.Time{}
		}
		nodes = append(nodes, vanePersistedNode{
			Name:            state.name,
			Identity:        state.identity,
			LastSeen:        state.lastObservedAt,
			TCP:             persistVaneMetrics(state.tcp, now),
			UDP:             persistVaneMetrics(state.udp, now),
			CumulSent:       state.cumulSent,
			CumulRetrans:    state.cumulRetrans,
			SuccessCount:    state.successCount,
			FailureCount:    state.failureCount,
			CountersAt:      state.countersAt,
			SwitchAway:      switchAway,
			SwitchAwayAt:    switchAwayAt,
			MaxDownloadRate: state.maxDownloadRate,
			MaxRateAt:       state.maxRateAt,
			TotalDuration:   int64(state.totalDuration / time.Millisecond),
			DurationCount:   state.durationCount,
			DownloadTotal:   state.downloadTotal,
			TotalsAt:        state.totalsAt,
			LatencyMs:       state.latencyMs,
			LatencySamples:  state.latencySamples,
			LatencyAt:       state.latencyAt,
			CumulObservedAt: state.cumulAt,
		})
	}
	targetPairs := make([]vaneTruncateCandidate, 0, len(s.targets))
	if s.maxStates > 0 {
		for key, target := range s.targets {
			// Expired or out-of-domain targets are not re-persisted
			// (#313 PR-E 35/61), and max-states 0 retains nothing —
			// targets included.
			if vanePersistedTargetValid(target, now) && vaneTargetFailureFresh(now, target.LastObservedAt) {
				targetPairs = append(targetPairs, vaneTruncateCandidate{key: key, at: target.LastObservedAt})
			}
		}
	}
	targetPairs = truncateLocked(targetPairs, vaneLearningTargetLimit)
	targets := make([]vanePersistedTarget, 0, len(targetPairs))
	for _, pair := range targetPairs {
		targets = append(targets, s.targets[pair.key])
	}
	return vaneLearningSnapshot{
		SchemaVersion: VaneLearningSchemaVersion,
		Group:         s.group,
		Revision:      s.revision,
		UpdatedAt:     now.UTC(),
		Nodes:         nodes,
		Targets:       targets,
	}
}

func vaneIdentityIsPersistent(identity string) bool {
	return identity != "" && !strings.HasPrefix(identity, "instance:")
}

func marshalVaneLearningSnapshot(snapshot vaneLearningSnapshot) ([]byte, error) {
	payload, err := json.Marshal(snapshot)
	if err != nil || len(payload) <= vaneLearningPayloadLimit {
		return payload, err
	}
	if len(snapshot.Targets) > 0 {
		// Round6 item 3: under the payload cap the telemetry details are the
		// first thing to sacrifice — the 4-dim metrics decide selection.
		snapshot.Targets = nil
		payload, err = json.Marshal(snapshot)
		if err != nil || len(payload) <= vaneLearningPayloadLimit {
			return payload, err
		}
	}
	low, high := 0, len(snapshot.Nodes)
	for low < high {
		mid := (low + high + 1) / 2
		candidate := snapshot
		candidate.Nodes = snapshot.Nodes[:mid]
		encoded, encodeErr := json.Marshal(candidate)
		if encodeErr != nil {
			return nil, encodeErr
		}
		if len(encoded) <= vaneLearningPayloadLimit {
			low = mid
		} else {
			high = mid - 1
		}
	}
	snapshot.Nodes = snapshot.Nodes[:low]
	return json.Marshal(snapshot)
}

func (s *vaneLearningState) schedulePersistLocked(now time.Time) {
	if s.store == nil || s.revision == 0 {
		return
	}
	if s.persistTimer != nil {
		s.persistTimer.Stop()
		s.persistTimer = nil
	}
	s.persistRetryAt = time.Time{}
	if s.revision > s.pending.revision {
		s.pending = vaneLearningPending{revision: s.revision, snapshot: s.snapshotLocked(now)}
	}
	s.lastScheduled = now
	if !s.persistRunning {
		s.persistRunning = true
		s.persistWG.Add(1)
		go s.persistLoop()
	}
}

func (s *vaneLearningState) flushDelayed() {
	s.mu.Lock()
	s.persistTimer = nil
	if s.store != nil && !s.retiring && !s.writeBlocked {
		s.schedulePersistLocked(s.clock.Now().UTC())
	}
	s.mu.Unlock()
}

func (s *vaneLearningState) persistLoop() {
	defer s.persistWG.Done()
	for {
		s.mu.Lock()
		pending := s.pending
		if pending.revision == 0 {
			s.persistRunning = false
			s.mu.Unlock()
			return
		}
		s.pending = vaneLearningPending{}
		store := s.store
		key := s.storageKey
		expectedToken := append([]byte(nil), s.storeToken...)
		s.mu.Unlock()

		payload, err := marshalVaneLearningSnapshot(pending.snapshot)
		var nextToken []byte
		if err == nil {
			if store == nil {
				err = cachefile.ErrCacheUnavailable
			} else {
				nextToken, err = store.Save(key, expectedToken, payload)
			}
		}

		now := s.clock.Now().UTC()
		s.mu.Lock()
		if err != nil {
			conflict := errors.Is(err, cachefile.ErrVaneStateConflict)
			if !conflict && pending.revision > s.pending.revision {
				s.pending = pending
			}
			s.persistRunning = false
			s.available = false
			s.lastError = err.Error()
			if conflict {
				// AUDIT-2026-11-28: a conflict means another writer now holds
				// the fencing lease (eviction rebuild, stale registration).
				// Rebasing onto the fresh token would clobber that owner, and
				// the old writeBlocked state had no reset path. Degrade to
				// memory-only; this is not a retryable Load failure, so even
				// a same-owner reload must leave the fresh lease alone.
				s.available = false
				s.store = nil
				s.lastError = err.Error()
				s.pending = vaneLearningPending{}
				s.persistRetryAt = time.Time{}
			} else {
				interval := s.persistInterval
				if interval <= 0 {
					interval = vaneLearningPersistInterval
				}
				s.persistRetryAt = now.Add(interval)
				if s.persistTimer == nil && !s.retiring {
					s.persistTimer = time.AfterFunc(interval, s.flushDelayed)
				}
			}
			s.mu.Unlock()
			log.Warnln("Vane: persist node state for group %s failed: %s", s.group, err.Error())
			return
		}
		if pending.revision > s.processedRevision {
			s.processedRevision = pending.revision
		}
		s.storeToken = append(s.storeToken[:0], nextToken...)
		s.available = true
		s.lastSuccessAt = now
		s.lastError = ""
		s.persistRetryAt = time.Time{}
		s.mu.Unlock()
	}
}

func (s *vaneLearningState) flush() error {
	if s == nil {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	// Flush converges on the revision at entry (#313 PR-E 87): traffic
	// that keeps dirtying the state during the wait must not extend the
	// flush forever. Revisions past the target stay for the normal
	// persist path, re-armed on the way out below.
	s.mu.Lock()
	target := s.revision
	s.mu.Unlock()
	for {
		s.mu.Lock()
		if s.writeBlocked {
			err := errors.New(s.lastError)
			s.mu.Unlock()
			return err
		}
		if s.store == nil {
			err := s.lastError
			s.mu.Unlock()
			if err == "" || err == "persistence disabled" || err == "node-state registry capacity unavailable" {
				return nil
			}
			return errors.New(err)
		}
		s.retiring = true
		if s.persistTimer != nil {
			s.persistTimer.Stop()
			s.persistTimer = nil
		}
		if s.schemaRewrite {
			// A legacy/invalid row cleans itself on flush too, not only
			// when the registry owner schedules the rewrite (#313 PR-E 35).
			s.scheduleLegacySchemaRewriteLocked(s.clock.Now().UTC())
			if s.revision > target {
				target = s.revision
			}
		}
		if s.processedRevision >= target && s.pending.revision == 0 && !s.persistRunning {
			s.retiring = false
			if s.revision > s.processedRevision && s.store != nil && !s.writeBlocked {
				s.queuePersistenceLocked(s.clock.Now().UTC(), false)
			}
			s.mu.Unlock()
			return nil
		}
		s.schedulePersistLocked(s.clock.Now().UTC())
		s.mu.Unlock()
		s.persistWG.Wait()

		s.mu.Lock()
		if s.lastError != "" {
			err := errors.New(s.lastError)
			s.retiring = false
			if s.store != nil && !s.writeBlocked && s.persistTimer == nil {
				interval := s.persistInterval
				if interval <= 0 {
					interval = vaneLearningPersistInterval
				}
				s.persistTimer = time.AfterFunc(interval, s.flushDelayed)
			}
			s.mu.Unlock()
			return err
		}
		caughtUp := s.processedRevision >= target
		if caughtUp {
			s.retiring = false
			if s.revision > s.processedRevision && s.store != nil && !s.writeBlocked {
				s.queuePersistenceLocked(s.clock.Now().UTC(), false)
			}
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
	}
}

func (s *vaneLearningState) status() VaneLearningPersistence {
	if s == nil {
		return VaneLearningPersistence{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status := VaneLearningPersistence{
		Available:         s.available,
		RestoredNodes:     s.restoredNodes,
		ActiveNodes:       len(s.nodes),
		Revision:          s.revision,
		PersistedRevision: s.processedRevision,
		LastError:         s.lastError,
	}
	if !s.lastSuccessAt.IsZero() {
		lastSuccessAt := s.lastSuccessAt
		status.LastSuccessAt = &lastSuccessAt
	}
	return status
}
