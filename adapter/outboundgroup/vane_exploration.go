package outboundgroup

import (
	"errors"
	"math"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	vaneDefaultExplorationInterval = 32
	vaneMaximumExplorationInterval = 1_000_000
	// Only tcp and udp scopes exist; the count was 8, so diagnostics listed
	// six phantom tcp scopes that could never accumulate a selection.
	vaneExplorationScopeCount = 2
)

type vaneExplorationConfig struct {
	enabled  bool
	interval uint64
}

func newVaneExplorationConfig(enabled bool, interval int) (vaneExplorationConfig, error) {
	if !enabled {
		if interval != 0 {
			return vaneExplorationConfig{}, errors.New("exploration-interval requires exploration to be enabled")
		}
		return vaneExplorationConfig{}, nil
	}
	if interval == 0 {
		interval = vaneDefaultExplorationInterval
	}
	if interval < 2 || interval > vaneMaximumExplorationInterval {
		return vaneExplorationConfig{}, errors.New("exploration-interval must be between 2 and 1000000")
	}
	return vaneExplorationConfig{enabled: true, interval: uint64(interval)}, nil
}

type vaneExplorationScopeState struct {
	eligibleSelections    uint64
	explorationSelections uint64
	sinceLastExploration  uint64
}

type vaneExplorationSelection struct {
	proxy                  C.Proxy
	transport              vaneTransport
	target                 string
	port                   uint16
	fromAnchor             string
	toCandidate            string
	evidenceCoverageMicros int64
	scopeEligibleOrdinal   uint64
}

type vaneExplorationToken struct {
	once                   sync.Once
	diagnostics            *vaneDiagnostics
	id                     uint64
	transport              vaneTransport
	target                 string
	port                   uint16
	fromAnchor             string
	toCandidate            string
	evidenceCoverageMicros int64
	scopeEligibleOrdinal   uint64
}

func (t *vaneExplorationToken) settle(kind, reason string) {
	if t == nil {
		return
	}
	t.once.Do(func() {
		t.diagnostics.record(vaneDiagnosticRecord{
			kind:                   kind,
			reason:                 reason,
			explorationID:          t.id,
			transport:              t.transport.String(),
			target:                 t.target,
			port:                   t.port,
			from:                   t.fromAnchor,
			to:                     t.toCandidate,
			evidenceCoverageMicros: t.evidenceCoverageMicros,
			scopeEligibleOrdinal:   t.scopeEligibleOrdinal,
		})
	})
}

func (t vaneTransport) String() string {
	if t == vaneTransportUDP {
		return "udp"
	}
	return "tcp"
}

func vaneExplorationScopeIndex(transport vaneTransport) int {
	return int(transport)
}

func vaneExplorationScopeValues(index int) vaneTransport {
	return vaneTransport(index)
}

// vaneEvidenceCoverageMicros grades how much of the scoring evidence a
// candidate already carries, weighted exactly like the score itself. Every
// dimension the score reads counts: the per-transport EMA dimensions plus
// the six node-profile dimensions (loss/latency/success/maxRate/duration/
// downloadTotal), which the snapshot fills for both transports. The old
// tally counted only failure/connect/jitter (+response/throughput on TCP),
// so a candidate with a rich profile but thin EMA looked unexplored and
// kept winning exploration slots it did not need, while a profile-empty
// candidate could read as fully covered (#270 items 10/48).
//
// The probeHint (a racing probe, or a fresh target-cap settlement folded
// into the same slot) is throughput evidence too: it blends into the
// throughput dimension by confidence, so the dimension's coverage is the
// union of the learned estimate's and the hint's confidence. Response and
// throughput stay TCP-only, matching what a UDP flow can observe.
func vaneEvidenceCoverageMicros(snapshot vaneMetricsSnapshot, transport vaneTransport) int64 {
	weights := vaneScoringFlat()
	weighted := weights.failureWeight*vaneEstimateConfidence(snapshot.failure) +
		weights.connectWeight*vaneEstimateConfidence(snapshot.connect) +
		weights.jitterWeight*vaneEstimateConfidence(snapshot.jitter) +
		weights.lossWeight*vaneEstimateConfidence(snapshot.loss) +
		weights.latencyWeight*vaneEstimateConfidence(snapshot.latency) +
		weights.successWeight*vaneEstimateConfidence(snapshot.success) +
		weights.maxRateWeight*vaneEstimateConfidence(snapshot.maxRate) +
		weights.durationWeight*vaneEstimateConfidence(snapshot.duration) +
		weights.downloadTotalWeight*vaneEstimateConfidence(snapshot.downloadTotal)
	denominator := weights.failureWeight + weights.connectWeight + weights.jitterWeight +
		weights.lossWeight + weights.latencyWeight + weights.successWeight +
		weights.maxRateWeight + weights.durationWeight + weights.downloadTotalWeight
	if transport == vaneTransportTCP {
		throughput := vaneEstimateConfidence(snapshot.throughput)
		hint := vaneEstimateConfidence(snapshot.probeHint)
		weighted += weights.responseWeight*vaneEstimateConfidence(snapshot.response) +
			weights.throughputWeight*(1-(1-throughput)*(1-hint))
		denominator += weights.responseWeight + weights.throughputWeight
	}
	if denominator <= 0 {
		return 0
	}
	coverage := vaneClamp(weighted/denominator, 0, 1)
	return int64(math.Round(coverage * 1_000_000))
}

func vaneEstimateConfidence(estimate vaneMetricEstimate) float64 {
	if !estimate.valid {
		return 0
	}
	return vaneClamp(estimate.confidence, 0, 1)
}

// maybeSelectExplorationLocked allocates a bounded exploration slot after the
// ordinary selector has produced a stable anchor choice. It never changes the
// score, anchor, cooldown, hint or reconnect budget.
func (a *Vane) maybeSelectExplorationLocked(
	metadata *C.Metadata,
	transport vaneTransport,
	now time.Time,
	target string,
	port uint16,
	ranked []vaneRankedProxy,
	baseline vaneRankedProxy,
	anchor vaneAnchor,
	anchorCoolingAnywhere bool,
	hasAlive bool,
) *vaneExplorationSelection {
	if a.learningGeneration != a.learning.generation {
		return nil
	}
	if !a.exploration.enabled || metadata == nil || metadata.Type == C.INNER || target == "" || port == 0 ||
		!hasAlive || anchor.name == "" || anchorCoolingAnywhere ||
		!anchor.matches(baseline.name, baseline.identity) ||
		baseline.cooldownUntil.After(now) {
		return nil
	}

	scopeIndex := vaneExplorationScopeIndex(transport)
	var selected *vaneRankedProxy
	var selectedLastOrdinal uint64
	for i := range ranked {
		candidate := &ranked[i]
		if anchor.matches(candidate.name, candidate.identity) || candidate.cooldownUntil.After(now) {
			continue
		}
		lastOrdinal := uint64(0)
		// IDENTITY-GATED: nodeControls is keyed by display name, and a
		// provider rebind can leave the old row on the new incarnation until
		// the next refreshNodeIdentities. Count the ordinal only when the row
		// belongs to this candidate's incarnation.
		if state := a.nodeControls[candidate.name]; state != nil && state.identity == candidate.identity {
			lastOrdinal = state.lastExplored[scopeIndex]
		}
		if selected == nil || candidate.evidenceCoverageMicros < selected.evidenceCoverageMicros ||
			(candidate.evidenceCoverageMicros == selected.evidenceCoverageMicros &&
				(lastOrdinal < selectedLastOrdinal || (lastOrdinal == selectedLastOrdinal && candidate.name < selected.name))) {
			selected = candidate
			selectedLastOrdinal = lastOrdinal
		}
	}
	if selected == nil {
		return nil
	}
	// FULL-COVERAGE: exploration exists to buy missing evidence. When even
	// the least-covered candidate is fully covered there is nothing to buy,
	// and rotating picks anyway just churns exits on a timer (#270 items
	// 10/48). The pick is not eligible, so the cadence counters do not
	// advance either: when evidence later decays below full, exploration
	// resumes from the current cadence instead of bursting on debt.
	if selected.evidenceCoverageMicros >= 1_000_000 {
		return nil
	}

	scope := &a.explorationScopes[scopeIndex]
	scope.eligibleSelections++
	scope.sinceLastExploration++
	if scope.sinceLastExploration < a.exploration.interval {
		return nil
	}
	scope.sinceLastExploration = 0
	// OBSERVE-RECORD: observe (shadow) mode judges but never switches, so it
	// advances only eligibility/cadence and releases the slot. It must not
	// claim an exploration, write lastExplored or build an exploration token —
	// those belong to a live commit, and recording them here would inflate the
	// diagnostics with switches that never happened (#306 shadow exploration).
	if a.switchMode != vaneSwitchLive {
		return nil
	}
	scope.explorationSelections++
	a.explorationOrdinal++
	if a.explorationOrdinal == 0 {
		// This requires 2^64 exploration selections. Preserve zero as the
		// never-explored sentinel rather than allowing it to win ties.
		a.explorationOrdinal = 1
	}
	a.ensureNodeLocked(selected.name, now)
	state := a.ensureNodeControlLocked(selected.name, now)
	state.lastExplored[scopeIndex] = a.explorationOrdinal

	return &vaneExplorationSelection{
		proxy:                  selected.proxy,
		transport:              transport,
		target:                 target,
		port:                   port,
		fromAnchor:             anchor.name,
		toCandidate:            selected.name,
		evidenceCoverageMicros: selected.evidenceCoverageMicros,
		scopeEligibleOrdinal:   scope.eligibleSelections,
	}
}
