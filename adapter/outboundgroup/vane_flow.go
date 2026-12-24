package outboundgroup

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/geodata"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
)

const (
	// These flow thresholds are behavior constants, not user policy knobs.
	// Changing them requires a kernel rebuild; demand, scope and switches remain configurable.
	vaneDefaultLowThroughputBPS = int64(5_000_000)
	vaneDefaultLowWindows       = 3
	vaneDefaultMaxLowWindows    = 4
	// vaneNoEvidenceSyntheticFloor: consecutive silent windows that may fund a
	// probe when no measured low window exists (a dead node, not a paused one).
	vaneNoEvidenceSyntheticFloor = 2
	vaneDefaultMinAge            = 15 * time.Second
	vaneDefaultMinBytes          = int64(2 * 1024 * 1024)
	vaneDefaultDemandBPS         = int64(1_000_000)
	vaneDefaultBufferGuard       = 5 * time.Second
	vaneDefaultReconnectDelay    = 10 * time.Minute
	vaneDefaultSlowCooldown      = 30 * time.Minute
	vaneDefaultHintTTL           = 15 * time.Second
	// vaneHandoffTTL is how long a committed handoff stays claimable by the
	// reconnecting flow. The 15s hint TTL fits a plain hint, but a buffered
	// player can rebuild its connection over a minute later (79s observed in
	// production on 2026-12-05): the expired lease lost both the landing and
	// the gain measurement, so handoffs were committed and never assessed.
	vaneHandoffTTL             = 2 * time.Minute
	vaneDefaultChallengerRatio = 1.25
	vaneDefaultBudgetMax       = 20
	vaneDefaultBudgetWindow    = 10 * time.Minute
	vaneEvidenceMaxAge         = 10 * time.Minute
	// vaneLimitedVerdictTTL bounds how long a limited capacity verdict may
	// gate verification. Without it a flow whose steady rate sits just under
	// the global low line never produces a non-low window, which is the only
	// thing that used to clear limitedAt: the verdict stayed valid forever, so
	// pending windows counted without ever being verified again and a node
	// that had recovered was switched off on every round. It reuses
	// vaneEvidenceMaxAge because that is the staleness every other piece of
	// throughput evidence already carries: a node measured ten minutes ago is
	// re-measured, not trusted.
	vaneLimitedVerdictTTL    = vaneEvidenceMaxAge
	vaneMaximumThroughputBPS = int64(1_000_000_000)
	// B-part degradation lines. Loss reuses the 5% the loss EMA already
	// treats as degraded (healthy paths retransmit < 1%); latency is where a
	// video path is visibly unusable (production saw 800 ms), far above the
	// 50-200 ms a healthy CDN path keeps.
	vaneDefaultHighLossRate = 0.05
	vaneDefaultHighLatency  = 500 * time.Millisecond
	// vaneSteadyLowRatio: a window below this fraction of the flow's own
	// steady rate is degraded against the flow itself and counts at once; a
	// window between it and the global line is slow for the line but steady
	// for the flow, so it waits for a capacity verdict instead of counting.
	vaneSteadyLowRatio = 0.5
	// vaneSteadyEMAAlpha is the weight one real window carries in the flow's
	// steady-rate EMA.
	vaneSteadyEMAAlpha = 0.25
	// vaneVerifyPendingMinBytes is the smallest flow a pending-verification
	// capacity check may be spent on. Below it the flow is too small to judge
	// and the trigger's own min-bytes gate blocks a switch anyway, so the old
	// fail-open counting applies instead of a probe.
	vaneVerifyPendingMinBytes = int64(512 * 1024)
	// §E: the re-evaluation valve. A flow that was just switched to and keeps
	// producing no qualified samples gets one prepare re-run per target per
	// throttle window, so a bad challenger cannot lock the target for the full
	// reconnect cooldown while it never produces enough bytes to settle.
	vaneValveEmptyWindows = 2
	vaneValveThrottle     = 10 * time.Minute
	// vaneValveMinWindowBytes is the smallest delivery that can prove a landing
	// is alive. It is a sample-size sanity floor only: the trickle decision
	// below is a RATE (vaneValveMinWindowBPS), because the window the conn
	// settles is not always the nominal 5 s.
	vaneValveMinWindowBytes = 1024
	// vaneValveMinWindowBPS is the delivery rate that proves a landing is
	// alive: the 1 KiB per 5 s window above expressed as a rate (~1638 bps,
	// below any real media trickle and above stray control frames). It is a
	// rate and not an absolute byte count because a slow flow accumulates its
	// throughput segment across gaps up to vaneSegmentMaxAge (60 s), so the
	// same 1 KiB could be delivered in 5 s or in 60 s. Judged by absolute
	// bytes, 600 B every 30 s (160 bps) and 1 KiB/60 s (136 bps) both cleared
	// the old 1 KiB floor — about 320 bps of trickle was excused as delivery,
	// reset the valve streak, and (because trickle refreshes last-read) kept
	// the flow out of long-stall as well. Judging by rate makes one delivery
	// mean the same thing in a 5 s window and a 60 s window.
	vaneValveMinWindowBPS = float64(vaneValveMinWindowBytes) * 8 / (float64(vaneThroughputWindow) / float64(time.Second))
	// P1 (background mis-close): the observed rate is the delivery rate
	// (min(node, client)), so a client that throttles briefly (background
	// tab) looks like a slow node. A low sample within this window of the
	// last non-low sample is too recent to blame the node, so it writes no
	// target evidence. It still counts toward the trigger (STALL-STREAK): a
	// bursty node must not refresh the grace forever.
	vaneFastGrace = 30 * time.Second
	// §2.4 stall watchdog: a flow that delivered samples and then went fully
	// silent (open connection, zero reads) produces no windows at all, so the
	// trigger can never fire. After this much silence the watchdog feeds a
	// synthetic near-zero window through the normal observe path so the
	// grace, trigger, race and prepare chain all apply. The tick
	// granularity bounds how late the first synthetic window can arrive.
	vaneStallSilence = 10 * time.Second
	// STALL-TOLERANCE: how long a silent flow may stay silent before the
	// watchdog calls it a stall. A DASH player drains its buffer between
	// segments: the socket goes quiet, the client has nothing left to read
	// and reports no backlog, so a fixed silence threshold cannot tell that
	// gap from a dead node. The buffered playback time can: bytes already
	// read, divided by the demand rate, is how long the client keeps playing
	// without us. A flow that banked 534 MB at 15 Mbps is covered for
	// minutes; a flow that stopped after 2 MB is covered for a second.
	vaneStallToleranceMin = 30 * time.Second
	vaneStallToleranceMax = 180 * time.Second
	// SWITCH-EVIDENCE: a flow without a target scope has to move this many bytes before a
	// low rate says anything about the node. A 30 KB API reply is not slow,
	// it is small, and switching it burns the race budget the video needs.
	vaneSwitchMinBytes = int64(8 * 1024 * 1024)
	// LOW-VOLUME: a phone video can stall below the 2 MiB gate and never reach
	// it. The YouTube app pulls a small SABR segment first; if that segment is
	// slow the connection sits at a few hundred kilobytes forever, so the
	// min-bytes gate keeps the watchdog from ever judging it while the screen
	// is stuck on a spinner. A synthetic window means the socket went fully
	// silent for at least the stall tolerance, so the flow is not merely young:
	// after this long, with this much read, a byte gate measured on lifetime
	// total must not veto the verdict. The synthetic requirement keeps a live
	// but small connection (SSE heartbeat, keepalive) out of this branch.
	vaneLowVolumeAge = 45 * time.Second
	// ZERO-SAMPLE: a connection that opened and then delivered fewer bytes than
	// one sample (32 KiB) stays invisible to a sample-driven watchdog forever.
	// Age it from the flow's start instead, but demand a much longer silence:
	// a slow first byte and a dead connection are indistinguishable before TLS
	// and the request have completed, so this branch trades patience for reach.
	vaneZeroSampleSilence = 90 * time.Second
	// vaneLongStallSilence is the long-silence floor past which a LIVE but
	// silent target-scoped flow MAY be treated as stuck and get one budgeted
	// race. Derived, not a magic number: the zero-sample patience plus one
	// fast-grace margin. It is a floor, not the whole test: escalation also
	// requires LOW delivered volume (smallFlow / zero-sample) and no client
	// backlog (see escalateLongStall). So a flow that delivered a real amount
	// and merely idled — or one whose buffer-aware stall tolerance is itself
	// longer than this line (vaneStallToleranceMax = 180s) — is never torn down
	// by the line alone; the low-volume gate is what protects the finished /
	// idle case.
	vaneLongStallSilence = vaneZeroSampleSilence + vaneFastGrace
	// vanePartialSilence is the zero-sample idea for a flow that did deliver
	// some bytes (less than one qualified sample) and then stopped: aged from
	// the last byte, it is judged stalled after this long instead of waiting
	// out the full vaneZeroSampleSilence.
	//
	// It must equal vaneLowVolumeAge. The synthetic window this branch emits
	// carries TotalBytes 0, so the SMALL-FLOW gate in observe vetoes it until
	// the silence reaches vaneLowVolumeAge anyway; a shorter value never
	// switches anything, it only promotes the low-window streak early, and a
	// keep-alive that resumes afterwards then switches on its first slow real
	// window. The gate itself cannot move earlier: c7875b71 raised the
	// small-flow line to 45s because Telegram API HTTP/2 keep-alives and
	// thumbnail requests that read a few KB and went idle were judged stalled,
	// and each reconnect tore down the sibling streams on the same connection.
	vanePartialSilence = vaneLowVolumeAge
	// STALL-REJUDGE: a silent flow the watchdog judged and left alone is not
	// judged again until a byte arrives or this much more time passes. An
	// idle HTTP/2 keep-alive (thumbnail or account hosts) stays silent for
	// minutes, and judging it on every 5-second tick turned one verdict into
	// a suppression per tick. The rejudge still lets a challenger that has
	// earned evidence since then rescue a flow that really is stuck.
	vaneStallRejudge = vaneLowVolumeAge
	vaneWatchdogTick = 5 * time.Second
	// BACKLOG-STREAK: how long one backlog sighting excuses low windows.
	// A backgrounded player (browser tab, phone screen off) throttles or
	// stops reading, so its delivery rate collapses while the node is fine.
	// The backlog probe only reports while bytes are unwritten, which is
	// intermittent for a throttled-but-alive reader, so the excuse has to
	// outlive the probe's own tick by a wide margin. Without this the
	// "recently-fast" branch counted those windows and closed healthy
	// flows after a few minutes in the background.
	vaneBacklogGrace = 90 * time.Second
)

type vaneFlowConfig struct {
	enabled           bool
	domains           []string
	ruleSets          []string
	geoSites          []string
	lowThroughputBPS  float64
	lowWindows        int
	maxLowWindows     int
	minAge            time.Duration
	minBytes          int64
	demandBPS         float64
	bufferGuard       time.Duration
	reconnectCooldown time.Duration
	slowCooldown      time.Duration
	hintTTL           time.Duration
	challengerRatio   float64
	budgetMax         int
	budgetWindow      time.Duration
}

func defaultVaneFlowConfig() vaneFlowConfig {
	return vaneFlowConfig{
		lowThroughputBPS:  float64(vaneDefaultLowThroughputBPS),
		lowWindows:        vaneDefaultLowWindows,
		maxLowWindows:     vaneDefaultMaxLowWindows,
		minAge:            vaneDefaultMinAge,
		minBytes:          vaneDefaultMinBytes,
		demandBPS:         float64(vaneDefaultDemandBPS),
		bufferGuard:       vaneDefaultBufferGuard,
		reconnectCooldown: vaneDefaultReconnectDelay,
		slowCooldown:      vaneDefaultSlowCooldown,
		hintTTL:           vaneDefaultHintTTL,
		challengerRatio:   vaneDefaultChallengerRatio,
		budgetMax:         vaneDefaultBudgetMax,
		budgetWindow:      vaneDefaultBudgetWindow,
	}
}

// parseVaneRuleSetEntry is three-state: a valid `RULE-SET,<name>` entry
// returns (name, true, nil); a plain domain returns ("", false, nil); a
// malformed RULE-SET entry (empty name, or a name containing a comma) returns
// an error so it fails fast at construction instead of silently never
// matching. The prefix is case-insensitive like every other rule type; the
// provider name is kept verbatim.
func parseVaneRuleSetEntry(entry string) (string, bool, error) {
	trimmed := strings.TrimSpace(entry)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "RULE-SET,") {
		return "", false, nil
	}
	name := strings.TrimSpace(trimmed[len("RULE-SET,"):])
	if name == "" || strings.Contains(name, ",") {
		return "", false, fmt.Errorf("invalid family rule-set entry %q", entry)
	}
	return name, true, nil
}

// parseVaneGeoSiteEntry is the GEOSITE counterpart of
// parseVaneRuleSetEntry: a valid `GEOSITE,<category>` entry returns
// (category, true, nil); anything else returns ("", false, nil) so the caller
// can fall through to the plain-domain path. A malformed GEOSITE entry
// (empty category, or a category containing a comma) errors at construction.
// `!` negation and `@attr` suffixes are the loader's own syntax and pass
// through verbatim.
func parseVaneGeoSiteEntry(entry string) (string, bool, error) {
	trimmed := strings.TrimSpace(entry)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "GEOSITE,") {
		return "", false, nil
	}
	category := strings.TrimSpace(trimmed[len("GEOSITE,"):])
	if category == "" || strings.Contains(category, ",") {
		return "", false, fmt.Errorf("invalid family geosite entry %q", entry)
	}
	return category, true, nil
}

func newVaneFlowConfig(option VaneOption) (vaneFlowConfig, error) {
	config := defaultVaneFlowConfig()
	config.enabled = option.Reconnect
	for _, rawDomain := range option.ReconnectDomains {
		name, isRuleSet, err := parseVaneRuleSetEntry(rawDomain)
		if err != nil {
			return vaneFlowConfig{}, err
		}
		if isRuleSet {
			config.ruleSets = append(config.ruleSets, name)
			continue
		}
		category, isGeoSite, err := parseVaneGeoSiteEntry(rawDomain)
		if err != nil {
			return vaneFlowConfig{}, err
		}
		if isGeoSite {
			config.geoSites = append(config.geoSites, category)
			continue
		}
		domain, valid := normalizeVaneDomain(rawDomain)
		if !valid {
			return vaneFlowConfig{}, fmt.Errorf("invalid family domain %q", rawDomain)
		}
		config.domains = append(config.domains, domain)
	}

	// An explicit demand-bps (including 0, "no demand floor") wins over the
	// default; only an absent key keeps it. Same for the low line below:
	// explicit 0 turns the throughput trigger off.
	if option.DemandBPS != nil {
		demand := *option.DemandBPS
		if int64(demand) < 0 || int64(demand) > vaneMaximumThroughputBPS {
			return vaneFlowConfig{}, fmt.Errorf("demand-bps must be between 0 and %d", vaneMaximumThroughputBPS)
		}
		config.demandBPS = float64(demand)
	}
	// LOW-LINE: the low-window trigger line stays at the flat 5M default or the
	// explicit low-throughput-bps value. It must NOT follow demand - on a pool
	// that peaks at 25M a 15M demand marked 71% of real samples "low" and kept
	// the watchdog switching forever.
	if option.LowThroughputBPS != nil {
		if int64(*option.LowThroughputBPS) < 0 || int64(*option.LowThroughputBPS) > vaneMaximumThroughputBPS {
			return vaneFlowConfig{}, fmt.Errorf("low-throughput-bps must be between 0 and %d", vaneMaximumThroughputBPS)
		}
		config.lowThroughputBPS = float64(*option.LowThroughputBPS)
	}
	return config, nil
}

type vaneFlowKey struct {
	target string
	port   uint16
}

// flowKeyForTarget is the per-flow rescue key: hints, the switch ledger and
// sibling matching are all keyed by it. A configured family scope shares one
// key across its hosts; any other host keys on itself, the same fallback
// flowStateKeyForTarget uses for leases. HINT-KEY: the hint writer (commit) and
// reader (takeHintLocked) must agree on this key, or a non-family host's hint
// is written and never read.
func (a *Vane) flowKeyForTarget(target string, port uint16) vaneFlowKey {
	if key := a.targetScopeKey(target, port); key.target != "" {
		return key
	}
	return vaneFlowKey{target: vaneHostScope(target), port: port}
}

// budgetKeyForTarget keys the switch quota by the raw host, not the family
// bucket: every shard of a shared CDN then gets its own quota, so one stalled
// shard cannot spend the budget its siblings need. Hints and sibling matching
// stay bucket-scoped; only the quota is per host.
func budgetKeyForTarget(host string, port uint16) vaneFlowKey {
	return vaneFlowKey{target: vaneHostScope(host), port: port}
}

// reconnectFloorLocked is the absolute floor a rescue candidate must clear.
// It follows the configured low line, so a pool tuned with
// low-throughput-bps: 10M does not hand a stalled flow to a 5M node and let it
// stall again. The demand rate stays out of this bar on purpose: demand gates
// the current flow, never its replacement.
func (a *Vane) reconnectFloorLocked() float64 {
	floor := float64(vaneDefaultLowThroughputBPS)
	if a.flow.lowThroughputBPS > floor {
		return a.flow.lowThroughputBPS
	}
	return floor
}

type vaneHint struct {
	candidate string
	identity  string
	expiresAt time.Time
	handoff   *vaneHandoffToken
}

type vaneFlow struct {
	group          *Vane
	candidate      string
	identity       string
	nodeEpoch      uint64
	target         string
	port           uint16
	targetKey      vaneFlowKey
	targetStateKey vaneTargetKey
	// metadata is the dial-side request this flow was opened with. prepare
	// and the commit hash-pin check carry it through the plan so a hash rule
	// matching PROCESS / IN-NAME / IN-USER / DSCP / SRC sees the same values
	// pick saw. Rebuilding a Host/port-only metadata lost those rules, so the
	// commit moved flows pick considered pinned (PIN-METADATA).
	metadata *C.Metadata
	// CREATED-AT: the zero-sample watchdog branch ages silence from here,
	// because a flow that never produced a sample has no lastSampleAt.
	createdAt time.Time

	mu         sync.Mutex
	lowWindows int
	// NO-EVIDENCE-PROBE: how many synthetic silence windows arrived in a row.
	// A buffered player produces one and the next burst resets it; a dead node
	// keeps producing them, which is the only silence that may fund a probe.
	syntheticLowWindows int
	// P1 grace: when the last non-low sample arrived (zero = never fast).
	lastNonLowAt time.Time
	// IDLE-SOCKET: when the last trusted low real window arrived (zero =
	// never). A synthetic window with nothing behind it is as likely an idle
	// client as a stalled node, so the switch it triggers is charged lightly
	// until a reconnect confirms it (weakTrigger).
	lastTrustedLowAt time.Time
	// VERIFY-STALL: when the node last failed the liveness handshake (zero =
	// never). Silence plus a dead path is strong evidence, unlike silence
	// alone.
	pathDeadAt time.Time
	// VERIFY-PACED: the last capacity check that found headroom and how many
	// said so in a row, the last that did not, and whether one is running.
	// pacedBPS is the window rate the vouch was measured at: while the flow
	// keeps running at that rate the vouch holds without a time limit.
	pacedAt     time.Time
	pacedBPS    float64
	pacedChecks int
	limitedAt   time.Time
	verifying   bool
	// CAPACITY-EPOCH: bumped whenever the low episode a verdict was arbitrating
	// ends (a non-low real window, or the flow closing). A check captures it
	// before probing and a verdict that lands under a different epoch belongs
	// to a flow state that no longer exists: it must not write limitedAt, count
	// pending windows, or drop a streak the new round already built.
	capacityEpoch uint64
	// STEADY-RATE: the flow's own delivery rate (EMA of real windows that were
	// not degraded against it). A video flow that has always run at 820 kbps
	// is healthy at 820 kbps; the global 20M line must not call it low. A
	// window below half the steady rate is degraded against the flow itself.
	steadyBPS     float64
	steadyWindows int
	// RTT-BASELINE: the lowest smoothed RTT this flow has seen (reset when it
	// ages out). Latency is a rise over this baseline, never the absolute
	// value: a steady 800 ms path is not degraded, a 100 ms path that jumps
	// to 800 ms is.
	rttBaseline   time.Duration
	rttBaselineAt time.Time
	// PENDING-VERIFY: loss, latency and steady-slow lows wait for a capacity
	// verdict instead of counting. pendingSignalLows is how many such windows
	// arrived, pendingSignalBPS the last one's rate (for the degraded
	// evidence a limited verdict confirms).
	pendingSignalLows int
	pendingSignalBPS  float64
	// §2.4: the last real sample and when it arrived. A flow that has a
	// sample but then goes silent is a stall candidate; a flow that never
	// sampled is just starting and is left alone.
	lastSampleAt time.Time
	lastSample   vaneThroughputObservation
	hasSample    bool
	// STALL-REJUDGE: when the watchdog last judged this flow's silence and
	// took no action (zero = never).
	stallVerdictAt    time.Time
	aborted           bool
	closed            bool
	handoff           *vaneHandoffToken
	handoffStallTried bool
	// handoffStallClaim is the in-flight unmeasured-recovery claim (0 = none),
	// mirroring longStallPending: scheduling the valve only claims the one
	// shot, and only a commit that actually lands spends it
	// (settleHandoffStall). A valve that found no challenger, a dropped
	// action, or a rejected commit releases the claim so a later tick can
	// retry while the handoff token is still claimable.
	handoffStallClaim uint64
	handoffStallSeq   uint64
	// longStallEscalated: the one budgeted race a target-scoped flow gets when a
	// live path keeps it silent past vaneLongStallSilence. One shot per flow so
	// repeated watchdog ticks cannot re-spend the hourly budget.
	// It is SPENT only when the long-stall race's plan actually commits; a
	// scheduled race that never commits leaves the shot retryable.
	longStallEscalated bool
	// longStallPending is the race token of a scheduled long-stall race whose
	// outcome has not settled yet (0 = none). It keeps a second synthetic
	// escalation out while the first race is in flight without marking the
	// shot as spent before a commit succeeds.
	longStallPending uint64
	raceSeq          uint64
	raceToken        uint64
	policySubmitter  func(vanePolicyAction, bool)
	flowCountOnce    sync.Once
	// PHASE1: only a configured target scope holds a flow count.
	// Every TCP flow is watched, but the count keeps its target-scoped meaning.
	counted bool
	// PHASE2: a flow that matches a configured target scope keeps
	// semantics (its own diagnostics and target-evidence writes). Other TCP
	// flows are watched and may now be switched, but stay out of the
	// target-scoped bookkeeping.
	targetScoped bool
	// §E: only the flow that claimed the handoff token (the connection the
	// switch was made for) arms the re-evaluation valve. valveCurrentBPS
	// keeps the pre-switch speed from the token for the re-run prepare.
	switchedTo        bool
	valveCurrentBPS   float64
	valveEmptyWindows int
	// §6 backlog: the last time the watchdog saw unwritten bytes queued on the
	// connection. A low window is not counted for two ticks after that, since
	// the client, not the node, was the bottleneck.
	backloggedAt time.Time
	backlogFunc  func() int64
	// LAST-READ: the connection's last non-zero read and cumulative read
	// bytes, so a silent window ages on data arrival instead of on qualified
	// samples and books the bytes that really arrived.
	lastReadFunc func() (time.Time, int64)
}

// flowStarted and flowEnded maintain the per-node live flow
// count (item 4). The counter lives on its own lock: it churns per
// connection and must never contend with a.mu selection work.
func (a *Vane) flowStarted(name string) {
	a.flowsMu.Lock()
	a.activeFlows[name]++
	a.flowsMu.Unlock()
}

func (a *Vane) flowEnded(name string) {
	a.flowsMu.Lock()
	if a.activeFlows[name] <= 1 {
		delete(a.activeFlows, name)
	} else {
		a.activeFlows[name]--
	}
	a.flowsMu.Unlock()
}

// releaseActiveFlowCount drops the flow's per-node count exactly once, even if
// a second settlement path ever appears.
func (f *vaneFlow) releaseActiveFlowCount() {
	if f == nil {
		return
	}
	f.flowCountOnce.Do(func() {
		if f.counted {
			f.group.flowEnded(f.candidate)
		}
		f.group.forgetFlow(f)
	})
}

func newVaneFlow(group *Vane, candidate string, metadata *C.Metadata, handoff ...*vaneHandoffToken) *vaneFlow {
	return newVaneFlowWithIdentity(group, candidate, metadata, "", 0, handoff...)
}

// newVaneFlowWithIdentity is newVaneFlow with the dial identity and node epoch
// set before the flow is published to the stall watchdog. P2-5 (#306): the
// identity used to be written lock-free onto the flow after trackFlow had
// already registered it, racing observe/sibling/nodePathDead readers; taking
// them as construction parameters closes that window.
func newVaneFlowWithIdentity(group *Vane, candidate string, metadata *C.Metadata, identity string, nodeEpoch uint64, handoff ...*vaneHandoffToken) *vaneFlow {
	if group == nil || !group.flow.enabled {
		return nil
	}
	target, port := vaneTarget(metadata)
	if target == "" {
		return nil
	}
	// Every TCP flow has a rescue scope; configured families keep sharing theirs,
	// while other hosts keep the separate small-flow protection below.
	// HINT-KEY: this is flowKeyForTarget computed from the one scope match.
	scopeKey := group.targetScopeKey(target, port)
	targetScoped := scopeKey.target != ""
	targetKey := scopeKey
	if !targetScoped {
		targetKey = vaneFlowKey{target: vaneHostScope(target), port: port}
	}
	targetStateKey := group.flowStateKeyForTarget(target, port)
	flow := &vaneFlow{group: group, candidate: candidate, target: target, port: port, targetKey: targetKey, targetStateKey: targetStateKey, targetScoped: targetScoped, createdAt: group.clock.Now(), identity: identity, nodeEpoch: nodeEpoch}
	// Copy the request: the flow outlives the dial call and the hash-pin
	// re-check at commit must see exactly the values pick matched on
	// (PIN-METADATA). Metadata holds no locks, so a shallow copy is enough;
	// its slice fields are only ever read.
	if metadata != nil {
		request := *metadata
		flow.metadata = &request
	}
	if len(handoff) > 0 && handoff[0] != nil {
		flow.handoff = handoff[0]
		// §E: this flow is the one the switch was made for — arm the
		// re-evaluation valve with the pre-switch speed.
		flow.switchedTo = true
		flow.valveCurrentBPS = handoff[0].previousBPS
	}
	group.diagnostics.record(vaneDiagnosticRecord{
		kind:   "flow-started",
		target: target,
		bucket: targetKey.target,
		port:   port,
		from:   candidate,
	})
	// item 4: only successful flows hold a per-node count. The release
	// rides on the connection settlement (releaseActiveFlowCount); a
	// never-closing connection keeps holding its count, which is acceptable —
	// connections eventually close.
	if targetScoped {
		flow.counted = true
		group.flowStarted(candidate)
	}
	// §2.4: the watchdog only watches flows that have actually delivered
	// samples, so registration is cheap and silence is measured against the
	// flow's own sample clock.
	group.trackFlow(flow)
	return flow
}

// trackFlow registers an active flow with the stall watchdog and
// starts the group's single ticker goroutine on first use.
func (a *Vane) trackFlow(flow *vaneFlow) {
	if a == nil || flow == nil {
		return
	}
	a.flowsMu.Lock()
	if a.flowSet == nil {
		a.flowSet = make(map[*vaneFlow]struct{})
	}
	a.flowSet[flow] = struct{}{}
	a.flowsMu.Unlock()
	a.startWatchdog()
}

// startWatchdog launches the group's single stall ticker on first use and
// publishes its exit channel before the goroutine starts, so Close can
// always wait for it. Every starter must go through here: registerHandoff
// used to launch the loop bare, and when it won the Once, watchdogDone
// stayed nil and Close waited for nothing (16).
func (a *Vane) startWatchdog() {
	a.watchdogOnce.Do(func() {
		done := make(chan struct{})
		a.watchdogMu.Lock()
		a.watchdogDone = done
		a.watchdogMu.Unlock()
		go func() {
			defer close(done)
			a.flowWatchdogLoop()
		}()
	})
}

// forgetFlow drops a settled flow from the watchdog set.
func (a *Vane) forgetFlow(flow *vaneFlow) {
	if a == nil || flow == nil {
		return
	}
	a.flowsMu.Lock()
	delete(a.flowSet, flow)
	a.flowsMu.Unlock()
}

// vaneRecoverGoroutine is the deferred panic guard for Vane's background
// goroutines (18): only the policy action had a recover, so a panic in a
// watchdog worker or a capacity/liveness probe crashed the whole process.
// Recover and log; the caller arranges its own cleanup (deferred Done /
// verifying clear / result send) so state still settles.
func vaneRecoverGoroutine(name string) {
	if r := recover(); r != nil {
		vaneLogGoroutinePanic(name, r)
	}
}

func vaneLogGoroutinePanic(name string, r any) {
	log.Warnln("Vane: %s goroutine panicked (%v); recovered", name, r)
}

// flowWatchdogLoop is the group's single stall ticker. It stops when the
// group closes (racingRuntime.ctx is canceled in stopRacing).
func (a *Vane) flowWatchdogLoop() {
	ticker := time.NewTicker(vaneWatchdogTick)
	defer ticker.Stop()
	for {
		select {
		case <-a.racingRuntime.ctx.Done():
			return
		case <-ticker.C:
			a.runFlowWatchdogTick(a.clock.Now())
		}
	}
}

// runFlowWatchdogTick feeds synthetic near-zero windows to flows that were
// delivering samples and then went silent while still open. The synthetic
// window goes through the normal observe() path, so the grace, low-window
// trigger, race and prepare chain all apply unchanged — the
// watchdog only makes "fully stalled" visible to a trigger that is otherwise
// sample-driven.
// vaneWatchdogWorkers bounds how many flows one watchdog tick judges
// concurrently. The liveness handshake behind a silent flow can take up to
// 5 s, so judging flows serially let two slow handshakes stall every other
// flow's stall detection past the 5 s tick granularity. The pool keeps the
// handshakes concurrent (the per-tick handshake cap still bounds how many
// run) while a tick never fans out beyond this many goroutines.
const vaneWatchdogWorkers = 16

func (a *Vane) runFlowWatchdogTick(now time.Time) {
	// The tick watches the group's own racing context so a Close cancels it
	// promptly: the worker pool and the job feed both stop on ctx.Done instead
	// of running to completion after the group is gone (#256).
	ctx := a.racingRuntime.ctx
	// Background re-probe rides this tick: it is due-gated inside, launches
	// its own bounded batch, and must run even when no flow is currently
	// tracked (the ticker itself only starts on the first tracked flow).
	a.maybeScheduleReprobe(now)
	a.expireHandoffs(now)
	// The per-tick liveness allowance is shared by the pool workers, so the
	// counter is atomic and a worker claims a slot with an add-then-check
	// (claimLivenessSlot). The store resets the tick's tally.
	a.livenessThisTick.Store(0)
	a.flowsMu.Lock()
	flows := make([]*vaneFlow, 0, len(a.flowSet))
	for flow := range a.flowSet {
		flows = append(flows, flow)
	}
	a.flowsMu.Unlock()
	if len(flows) == 0 {
		return
	}
	workers := vaneWatchdogWorkers
	if len(flows) < workers {
		workers = len(flows)
	}
	jobs := make(chan *vaneFlow)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer vaneRecoverGoroutine("watchdog worker")
			for {
				select {
				case <-ctx.Done():
					return
				case flow, ok := <-jobs:
					if !ok {
						return
					}
					// Backlog first: the synthetic window below must already see it.
					flow.noteBacklog(now)
					flow.observeSyntheticStall(now)
				}
			}
		}()
	}
	for _, flow := range flows {
		select {
		case jobs <- flow:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		}
	}
	close(jobs)
	wg.Wait()
}

// observeSyntheticStall synthesizes one silent window for a stalled flow.
// Flows that never sampled are just starting — left alone. A flow that was
// fast within the grace window is graced by observe() itself, so a paused
// player is not switched until the grace expires.
func (f *vaneFlow) observeSyntheticStall(now time.Time) {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.closed || f.aborted {
		f.mu.Unlock()
		return
	}
	if !f.hasSample {
		// ZERO-SAMPLE: a flow that never produced a qualified sample has no
		// lastSampleAt to age from, so it used to be invisible to this watchdog
		// forever — a connection that opened and then delivered nothing stayed
		// open until the player gave up on its own. Age it from startedAt and
		// demand a much longer silence, because a slow first byte and a dead
		// connection look identical from socket level.
		started := f.createdAt
		probe := f.lastReadFunc
		token := f.handoff
		verdictAt := f.stallVerdictAt
		backloggedAt := f.backloggedAt
		f.mu.Unlock()
		if started.IsZero() {
			return
		}
		// PARTIAL-SILENCE: a flow that returned a few bytes and then went
		// quiet is not a slow first byte, so it ages from the last byte and is
		// judged stalled at vanePartialSilence (45s, vaneLowVolumeAge) rather
		// than after the 90s vaneZeroSampleSilence. The line is the SMALL-FLOW
		// gate's own: anything shorter is vetoed there and would only raise the
		// streak early, and the c7875b71 keep-alive incident is why it cannot
		// be shorter.
		threshold := vaneZeroSampleSilence
		since := started
		var totalBytes int64
		if probe != nil {
			at, bytes := probe()
			totalBytes = bytes
			if !at.IsZero() && !at.Before(since) {
				since = at
				threshold = vanePartialSilence
			}
		}
		threshold = f.group.handoffSilenceThreshold(token, started, threshold, false)
		if now.Sub(since) < threshold || stallAlreadyJudged(verdictAt, since, now) {
			return
		}
		if f.group.siblingDelivering(f, now) {
			return
		}
		// BACKLOG-FIRST: a client that is not reading goes socket-silent and
		// looks exactly like a stalled node. Excuse it before the liveness
		// handshake: spending the tick's allowance on a backgrounded player's
		// flow — and stamping pathDeadAt when that handshake fails — is
		// evidence about the client, not the node. The synthetic window still
		// goes through observe() so the backlog branch clears the streak.
		if backlogGraceActive(backloggedAt, now) {
			f.observeBackloggedStall(now.Sub(since), now.Sub(started), totalBytes)
			return
		}
		dead, verified := f.group.nodePathDead(f, now)
		if !dead {
			if verified && f.recoverUnmeasuredHandoff(now) {
				return
			}
			// LONG-STALL: a live path normally means an idle client, but a
			// target-scoped flow silent past vaneLongStallSilence with no client
			// backlog is stuck, not idle — the handshake to its own target still
			// succeeds, yet the body never came. A token-less (freshly picked)
			// flow has no valve to rescue it, so fund one budgeted race instead
			// of hanging until the player gives up.
			if !f.escalateLongStall(true, now, now.Sub(since)) {
				return
			}
		} else if verified {
			f.markPathDead(now)
		}
		synthetic := vaneThroughputObservation{
			BitsPerSecond: 1,
			untrusted:     true,
			synthetic:     true,
			silence:       now.Sub(since),
			TotalBytes:    totalBytes,
			Age:           now.Sub(started),
		}
		if action := f.observe(synthetic); action != nil {
			f.submitPolicyAction(action, vaneActionIsImmediate(synthetic))
		}
		return
	}
	// LAST-READ: silence has to be measured from the last byte that arrived,
	// not from the last qualified sample. A low-bitrate stream (voice, a
	// throttled download) never clears the 32 KiB / 1 s sample floor, so aging
	// on lastSampleAt judged a healthy trickling flow as stalled every window.
	last := f.lastSample
	lastRead := f.lastSampleAt
	probe := f.lastReadFunc
	tolerance := f.stallToleranceLocked()
	token, started := f.handoff, f.createdAt
	verdictAt := f.stallVerdictAt
	backloggedAt := f.backloggedAt
	f.mu.Unlock()
	totalBytes := last.TotalBytes
	if probe != nil {
		at, bytes := probe()
		if at.After(lastRead) {
			lastRead = at
		}
		if bytes > totalBytes {
			totalBytes = bytes
		}
	}
	// The synthetic window books truth: the cumulative bytes the connection
	// really read (bytes after the last qualified sample included) and the
	// flow's real age. last.Age+silence undercounted the age whenever bytes
	// arrived after the last sample, and last.TotalBytes froze the byte
	// total at that sample, skewing the min-bytes, credit and small-flow
	// gates that read them.
	age := last.Age + now.Sub(lastRead)
	if !started.IsZero() {
		age = now.Sub(started)
	}
	silence := now.Sub(lastRead)
	tolerance = f.group.handoffSilenceThreshold(token, started, tolerance, true)
	if silence < tolerance || stallAlreadyJudged(verdictAt, lastRead, now) {
		return
	}
	if f.group.siblingDelivering(f, now) {
		return
	}
	// BACKLOG-FIRST: same excuse as the zero-sample branch — the client is
	// behind, so the silence is not the node's. Skip the liveness handshake
	// and the long-stall escalation; the graced window carries the backlog
	// reason into observe().
	if backlogGraceActive(backloggedAt, now) {
		f.observeBackloggedStall(silence, age, totalBytes)
		return
	}
	dead, verified := f.group.nodePathDead(f, now)
	if !dead {
		if verified && f.recoverUnmeasuredHandoff(now) {
			return
		}
		// LONG-STALL: same fallback as the zero-sample branch, but escalate only
		// a flow that delivered too little to be a finished transfer (smallFlow)
		// AND stayed silent past the long line: below the line a small keep-alive
		// is still rescued by its score, and a delivered-then-idle flow is a
		// plausible idle client — neither escalates.
		if !f.escalateLongStall(totalBytes < f.group.flow.minBytes, now, silence) {
			return
		}
	} else if verified {
		f.markPathDead(now)
	}
	// BPS must stay positive: observe() treats <= 0 as "no sample".
	synthetic := vaneThroughputObservation{
		BitsPerSecond: 1,
		untrusted:     true,
		synthetic:     true,
		silence:       silence,
		TotalBytes:    totalBytes,
		Age:           age,
	}
	// The watchdog used to drop the action observe() returned, so a stalled
	// flow's immediate plan (knownGood baseline) never ran at all.
	if action := f.observe(synthetic); action != nil {
		f.submitPolicyAction(action, vaneActionIsImmediate(synthetic))
	}
}

// backlogGraceActive reports whether a backlog sighting is still fresh enough
// to excuse a low or silent window.
func backlogGraceActive(backloggedAt, now time.Time) bool {
	// A stamp further ahead than clock skew allows is corrupt, not a fresh
	// backlog sighting: now.Sub would be negative and stay "active" for the
	// whole grace window after the clock caught up.
	return !backloggedAt.IsZero() && !backloggedAt.After(now.Add(vaneFutureStampTolerance)) &&
		now.Sub(backloggedAt) < vaneBacklogGrace
}

// observeBackloggedStall feeds the synthetic window a backlog-graced stall
// deserves. It is the same window the ordinary path would build, minus the
// liveness handshake and the long-stall escalation that both answer "is the
// node stuck?" — a question a client that is not reading has already
// answered. observe() sees the fresh backlog stamp and excuses the window
// (clearing the streak) instead of counting it.
func (f *vaneFlow) observeBackloggedStall(silence, age time.Duration, totalBytes int64) {
	synthetic := vaneThroughputObservation{
		BitsPerSecond: 1,
		untrusted:     true,
		synthetic:     true,
		silence:       silence,
		TotalBytes:    totalBytes,
		Age:           age,
	}
	if action := f.observe(synthetic); action != nil {
		f.submitPolicyAction(action, vaneActionIsImmediate(synthetic))
	}
}

// escalateLongStall reports whether a live-path silent flow should fall through
// to the synthetic window so the normal race pipeline can fund a node switch.
// It is the token-independent rescue a target-scoped flow needs when a long
// silence proves it is stuck: the evidence-only valve (recoverUnmeasuredHandoff)
// only helps a flow that already holds a claimed handoff token, so a freshly
// picked flow has no route at all and would hang until the player times out.
//
// The gate is BOTH a long silence (>= vaneLongStallSilence) AND low delivered
// volume (smallFlow, or the zero-sample branch): below the line a small
// keep-alive is still rescued by its score (never a probe), and a flow that
// delivered a real amount is a plausible idle client — both stay untouched.
// This only DECIDES to escalate; it does not consume the one shot. The claim
// is taken when the race is actually scheduled (scheduleRaceWithCooldown sets
// longStallPending to the race token): a tick the budget, throttle or
// no-winner cooldown rejected must not burn the flow's only long-stall race
// before anything was scheduled. Only a plan that commits turns the claim
// into the spent shot (settleLongStallRace); every other outcome releases it
// so a later tick can retry. The race engine bounds the actual spend
// (in-flight, no-winner cooldown, hour). The long-stall-escalated diagnostic
// is emitted at scheduling too, so its counter stays equal to the races
// actually scheduled rather than the decisions retried.
func (f *vaneFlow) escalateLongStall(lowVolume bool, now time.Time, silence time.Duration) bool {
	if !lowVolume || silence < vaneLongStallSilence {
		return false
	}
	f.mu.Lock()
	blocked := f.longStallEscalated || f.longStallPending != 0 || f.closed || f.aborted || !f.targetScoped ||
		backlogGraceActive(f.backloggedAt, now)
	if blocked {
		f.mu.Unlock()
		return false
	}
	f.mu.Unlock()
	return true
}

// vaneSiblingLiveness is how recently another flow to the same host:port
// target on the same node must have delivered a healthy window for a silent
// flow to read as an idle client rather than a stalled node.
const vaneSiblingLiveness = vaneFastGrace

// IDLE-SOCKET: the watchdog cannot tell a finished transfer that sits in
// keep-alive from a node that stopped delivering — both are an open socket
// with no reads. What it can tell is whether the node still serves the
// bucket: a stalled node stops every flow it carries, so a sibling that
// delivered a healthy window just now rules the node out, and the silent
// flow is left alone. P2-4 (#306): the match is by exact host:port target as
// well as node, not by family bucket — a switch splits a bucket across nodes
// and hosts, and a flow stalled on one host must not be excused by a
// different host in the same bucket that happens to still be busy.
func (a *Vane) siblingDelivering(exclude *vaneFlow, now time.Time) bool {
	for _, sibling := range a.siblingFlowsOnTarget(exclude.target, exclude.port, exclude.candidate, exclude.identity, exclude) {
		sibling.mu.Lock()
		at, done := sibling.lastNonLowAt, sibling.closed || sibling.aborted
		sibling.mu.Unlock()
		if !done && !at.IsZero() && now.Sub(at) < vaneSiblingLiveness {
			return true
		}
	}
	return false
}

// weakTrigger reports whether the flow has no trusted low real window behind
// its silence. Only such a switch is charged lightly at commit. A dead-path
// verdict is evidence with the same shelf life as a trusted low window: once
// it ages past vaneEvidenceMaxAge it no longer makes the trigger strong, or
// one failed handshake early in a long-lived flow would charge every later
// silence in full forever.
func (f *vaneFlow) weakTrigger() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.group.clock.Now()
	if f.pathDeadAt.After(f.lastTrustedLowAt) && now.Sub(f.pathDeadAt) <= vaneEvidenceMaxAge {
		return false
	}
	return f.lastTrustedLowAt.IsZero() || now.Sub(f.lastTrustedLowAt) > vaneEvidenceMaxAge
}

// stallToleranceLocked is how long this flow may stay silent before the
// watchdog treats the silence as a stall: the playback time its buffer
// credit covers, clamped so a tiny flow is not switched on a whim and a huge
// flow is not left stalled for minutes. The credit is what is left after
// playback consumed its share — cumulative bytes minus demand over the
// sample's age, the same ledger observe() judges — not the cumulative byte
// count itself: a flow that read 500 MB over an hour has no buffer left,
// however large its lifetime total looks.
func (f *vaneFlow) stallToleranceLocked() time.Duration {
	demand := f.effectiveDemandLocked()
	if demand <= 0 {
		return vaneStallSilence
	}
	creditSeconds := float64(f.lastSample.TotalBytes)*8/demand - f.lastSample.Age.Seconds()
	buffered := time.Duration(creditSeconds * float64(time.Second))
	if buffered < vaneStallToleranceMin {
		return vaneStallToleranceMin
	}
	if buffered > vaneStallToleranceMax {
		return vaneStallToleranceMax
	}
	return buffered
}

func (f *vaneFlow) failHandoff(reason string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	handoff := f.handoff
	f.handoff = nil
	f.mu.Unlock()
	if handoff == nil {
		return
	}
	if !f.group.failTargetHandoff(handoff, reason, true) {
		return
	}
	f.group.diagnostics.record(vaneDiagnosticRecord{
		kind:        "handoff-dial-failed",
		reason:      reason,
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

func (f *vaneFlow) discardHandoff() {
	if f == nil {
		return
	}
	f.mu.Lock()
	handoff := f.handoff
	f.handoff = nil
	f.mu.Unlock()
	f.group.discardTargetHandoff(handoff)
}

func (f *vaneFlow) setBacklogFunc(probe func() int64) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.backlogFunc = probe
	f.mu.Unlock()
}

// LAST-READ: registered post-construction for the same reason as the backlog
// probe — the flow is already inside the watchdog set by then.
func (f *vaneFlow) setLastReadFunc(probe func() (time.Time, int64)) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.lastReadFunc = probe
	f.mu.Unlock()
}

// noteBacklog stamps the flow when the connection is holding unwritten bytes.
// The probe runs outside f.mu: it takes vaneObservedConn.mu, and observeRead
// calls its callbacks only after dropping that lock.
func (f *vaneFlow) noteBacklog(now time.Time) {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.closed || f.aborted {
		f.mu.Unlock()
		return
	}
	probe := f.backlogFunc
	f.mu.Unlock()
	if probe == nil || probe() <= 0 {
		return
	}
	f.mu.Lock()
	if !f.closed && !f.aborted {
		f.backloggedAt = now
	}
	f.mu.Unlock()
}

func (f *vaneFlow) setPolicySubmitter(submitter func(vanePolicyAction, bool)) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.policySubmitter = submitter
	f.mu.Unlock()
}

// vaneActionIsImmediate: a synthetic (watchdog) window means the flow stopped
// reading, so parking its action would wait for a read that never comes — the
// "found a better node and never switched" stall.
func vaneActionIsImmediate(sample vaneThroughputObservation) bool {
	return sample.Delivered || sample.synthetic
}

func (f *vaneFlow) submitPolicyAction(action vanePolicyAction, delivered bool) {
	if f == nil || action == nil {
		return
	}
	if f.group.switchMode == vaneSwitchObserve {
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind: "handoff-would-commit", reason: "dry-run", target: f.target,
			bucket: f.targetKey.target, port: f.port, from: f.candidate,
		})
		return
	}
	f.mu.Lock()
	submitter := f.policySubmitter
	aborted := f.aborted
	f.mu.Unlock()
	if aborted || submitter == nil {
		// 54: never discard a decided action silently.
		reason := "no-submitter"
		if aborted {
			reason = "already-aborted"
		}
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind: "reconnect-rejected", reason: reason, target: f.target,
			bucket: f.targetKey.target, port: f.port, from: f.candidate,
		})
		return
	}
	submitter(action, delivered)
}

// effectiveDemandLocked is the demand the buffer credit is judged against:
// the flow's own steady rate when it runs below the configured demand, else
// the configured demand. A video flow that has always run at 820 kbps banks
// playback at 820 kbps, not at the 20M the config assumes for media. The
// caller holds f.mu.
func (f *vaneFlow) effectiveDemandLocked() float64 {
	demand := f.group.flow.demandBPS
	if f.steadyWindows >= 2 && f.steadyBPS > 0 && f.steadyBPS < demand {
		return f.steadyBPS
	}
	return demand
}

// updateRTTBaselineLocked folds a fresh RTT reading into the flow's baseline
// and reports whether the reading is a latency low: a rise over the baseline
// past the high-latency line. The first reading (or one after the baseline
// aged out) establishes the baseline and is never itself a low: a steady
// 800 ms path is not degraded. A lower reading re-bases downwards. The
// caller holds f.mu.
func (f *vaneFlow) updateRTTBaselineLocked(sample vaneThroughputObservation, now time.Time) bool {
	if !sample.LatencySupported || !sample.Delivered || sample.Latency <= 0 {
		return false
	}
	if f.rttBaseline == 0 || f.rttBaselineAt.IsZero() || now.Sub(f.rttBaselineAt) > vaneEvidenceMaxAge {
		f.rttBaseline, f.rttBaselineAt = sample.Latency, now
		return false
	}
	if sample.Latency < f.rttBaseline {
		f.rttBaseline, f.rttBaselineAt = sample.Latency, now
		return false
	}
	return sample.Latency-f.rttBaseline > vaneDefaultHighLatency
}

// rttDegradedLocked reports whether an RTT reading is a low against the
// flow's current baseline, without moving the baseline. The caller holds f.mu.
func (f *vaneFlow) rttDegradedLocked(latency time.Duration) bool {
	if f.rttBaseline == 0 || latency <= 0 {
		return false
	}
	return latency-f.rttBaseline > vaneDefaultHighLatency
}

// updateSteadyLocked folds a real window's rate into the flow's steady-rate
// EMA. Degraded-against-self windows are excluded by the caller once the
// steady rate is established: they would drag the steady rate down onto the
// degradation and mask it. The first two windows always seed it — a flow
// with no steady rate yet cannot be judged against itself, so its opening
// windows are the only rate it has. The caller holds f.mu.
func (f *vaneFlow) updateSteadyLocked(bps float64) {
	if bps <= 0 || math.IsNaN(bps) || math.IsInf(bps, 0) {
		return
	}
	if f.steadyWindows == 0 {
		f.steadyBPS = bps
	} else {
		f.steadyBPS = (1-vaneSteadyEMAAlpha)*f.steadyBPS + vaneSteadyEMAAlpha*bps
	}
	f.steadyWindows++
}

func (f *vaneFlow) observe(sample vaneThroughputObservation) vanePolicyAction {
	if f == nil || sample.BitsPerSecond <= 0 || math.IsNaN(sample.BitsPerSecond) || math.IsInf(sample.BitsPerSecond, 0) {
		return nil
	}
	if !f.group.vaneIdentityCurrent(f.candidate, f.identity, f.nodeEpoch) {
		f.discardHandoff()
		return nil
	}
	config := f.group.flow
	member := vaneMemberLease{name: f.candidate, identity: f.identity, epoch: f.nodeEpoch}

	f.mu.Lock()
	if f.aborted || f.closed {
		f.mu.Unlock()
		return nil
	}
	now := f.group.clock.Now()
	lowLoss := sample.LossSupported && sample.LossRate > vaneDefaultHighLossRate
	// B-part: throughput is no longer the only degradation signal. Loss and
	// latency only count when the kernel actually reported them. Loss is the
	// window's own retransmission ratio (the connection differences it per
	// window, so a stale burst decays); latency is a rise over the flow's
	// own RTT baseline, never the absolute value — a steady 800 ms path is
	// healthy, a 100 ms path that jumps to 800 ms is not. Latency also
	// needs delivered data this window, because srtt keeps its last value on a
	// silent socket (a paused flow must not be judged by a stale RTT).
	lowLatency := f.updateRTTBaselineLocked(sample, now)
	// STEADY-RATE: judge throughput against the flow's own rate as well as
	// the global line. belowSelf is true while the steady rate is still
	// unknown (fail open to the old line) and while the window runs under
	// half of it. A window under the line but at the flow's own rate is slow
	// for the line and steady for the flow: it waits for a capacity verdict
	// instead of counting at once.
	belowGlobal := sample.BitsPerSecond < config.lowThroughputBPS
	belowSelf := f.steadyWindows < 2 || sample.BitsPerSecond < f.steadyBPS*vaneSteadyLowRatio
	countedThroughput := belowGlobal && belowSelf
	// The throughput low stays the absolute line here, not the counted one:
	// the streak is the trigger for a flow the node under-serves (a video
	// flow stuck at 1.48M against a 2M demand must still reach it), and a
	// window at the flow's own steady rate is a pending low, not an un-low
	// one — it waits for the capacity verdict instead of counting at once
	// (pendingLow below). The #222 exemption for a never-fast flow therefore
	// lives in the paced vouch, which is rate-aware: once a probe has
	// measured the node with headroom over the flow's rate, the vouch holds
	// while the flow keeps running at that rate (pacedVouchHoldsLocked),
	// so a steady voice call is never re-probed and never rebuilds a
	// streak for the same rate.
	// A synthetic window is a stall verdict, so it is low by construction —
	// with the throughput line disabled (lowThroughputBPS == 0) its 1 bps
	// cleared the line and the recovery branch cleared the race token of
	// the race an earlier synthetic window had scheduled.
	low := belowGlobal || lowLoss || lowLatency || sample.synthetic
	pendingLow := low && !countedThroughput && !sample.synthetic
	lowSignal := ""
	if belowGlobal {
		lowSignal = "throughput"
	} else if lowLoss {
		lowSignal = "loss"
	} else if lowLatency {
		lowSignal = "latency"
	}
	// PENDING-VERIFY: a pending low counts only once a capacity check says
	// the node is the limit. When no check can run (no checker, dry-run
	// mode, too few bytes, or the node already proven limited) the window
	// counts at once: verification gates the signal where it exists, it
	// never silences the signal where it cannot run.
	limitedSet := f.limitedVerdictActiveLocked(now)
	checkCanRun := f.group.switchMode == vaneSwitchLive &&
		f.group.racing.capacity != nil && f.group.racing.url != nil &&
		sample.TotalBytes >= vaneVerifyPendingMinBytes &&
		(f.targetScoped || sample.TotalBytes >= vaneSwitchMinBytes)
	verifyArmed := pendingLow && !limitedSet && !f.pacedVerifiedLocked(now) && !f.pacedVouchHoldsLocked(sample.BitsPerSecond) && (f.verifying || checkCanRun)
	verifyRefBPS := sample.BitsPerSecond
	if pendingLow && f.steadyBPS > 0 {
		verifyRefBPS = f.steadyBPS
	}
	// D: the node's RTT EMA is fed by real kernel readings only. It is
	// independent of the low-window decision, so it feeds before the grace
	// bookkeeping below.
	if sample.LatencySupported && sample.Latency > 0 {
		f.group.recordLatencyIdentity(f.candidate, f.identity, f.nodeEpoch, sample.Latency)
	}
	graceReason := ""
	if low {
		// P1 grace: the measured rate is the delivery rate, so a brief client
		// throttle (background tab) can dip below the line while the node is
		// fine. A low sample within vaneFastGrace of the last non-low sample
		// is too recent to blame the node, so it writes no evidence; the
		// streak still counts it.
		//
		// §6 backlog: unwritten bytes on the connection are direct proof the
		// client is behind, which is stronger than "it was fast recently", so
		// it wins when both apply.
		//
		// STALL-STREAK: only client backlog excuses a low window from the
		// streak. "recently-fast" still marks the window untrusted (no
		// evidence is written) but no longer skips the count. A bursty node
		// that delivers one fast window every 30s used to refresh the grace
		// forever, so a flow that stalled between bursts never reached the
		// switch threshold and the player stayed stuck on a half-dead node.
		switch {
		// BACKLOG-FIRST: a client that is not reading (background tab, paused
		// player, phone screen off) also goes socket-silent, which is exactly
		// what makes the watchdog synthesize a window. Testing the synthetic
		// case first made this exemption unreachable, so a backgrounded player
		// was judged on its own silence and switched off a healthy node.
		case backlogGraceActive(f.backloggedAt, now):
			graceReason = "client-backlog"
			// BACKLOG-STREAK: a client that is not reading produces low delivery
			// windows that say nothing about the node, so the streak is cleared
			// and a return to the foreground starts from zero.
			f.lowWindows = 0
		case sample.synthetic:
			// STALL-TOLERANCE: a silent window says nothing about the node's
			// rate; the watchdog only synthesizes one after the flow outlived
			// its buffered playback time. It must not touch the streak.
			graceReason = ""
		case f.pacedVerifiedLocked(now) || f.pacedVouchHoldsLocked(sample.BitsPerSecond):
			// VERIFY-PACED: a capacity check measured the node with headroom
			// over this flow, so the client is pacing itself: the window says
			// nothing about the node and starts no streak. Any signal, not
			// just throughput: a loss or latency low on a node with headroom
			// is not node congestion either. The time-based vouch covers the
			// minutes after the check; the rate-based hold covers as long as
			// the flow keeps running at the vouched rate.
			graceReason = "verified-paced"
			f.lowWindows = 0
		case verifyArmed:
			// PENDING-VERIFY: loss, latency and steady-slow lows wait for the
			// capacity verdict. They count for nothing until the node is
			// measured at its limit, and write no evidence either (the
			// window is untrusted while it waits).
			graceReason = "pending-verification"
			f.pendingSignalLows++
			f.pendingSignalBPS = sample.BitsPerSecond
		case !f.lastNonLowAt.IsZero() && now.Sub(f.lastNonLowAt) < vaneFastGrace:
			graceReason = "recently-fast"
			f.lowWindows++
		default:
			f.lowWindows++
		}
	} else {
		// A synthetic window is silence, never a recovery. It only reaches
		// this branch when the low line is disabled (lowThroughputBPS == 0,
		// so its 1 bps is not "below the line"); treating it as healthy
		// stamped lastNonLowAt and cleared the race token of the very race
		// an earlier synthetic window scheduled, so the stall path disabled
		// itself. Recovery bookkeeping is for real windows only.
		if !sample.synthetic {
			// STALL-STREAK: decay instead of reset. A throughput pulse between
			// two silent windows is not a recovery; zeroing the streak let a
			// bursty node hold the flow indefinitely. A healthy flow never
			// accumulates a low window, so decay only changes degraded paths.
			if f.lowWindows > 0 {
				f.lowWindows--
			}
			f.lastNonLowAt = now
			f.resetCapacityVerdictLocked()
			// A healthy real window ends the long-stall episode too: the next
			// silence is a new stall and may fund its own race, or a node that
			// recovered once could never be rescued again.
			f.longStallPending = 0
			f.longStallEscalated = false
			// A healthy window ends the pending episode: the lows it waited on
			// were the client's, not the node's.
			f.pendingSignalLows = 0
			// A recovered flow invalidates any in-flight race: its result belongs
			// to the previous low-window streak, not the next one (RACE-06).
			f.raceToken = 0
		}
	}
	// STEADY-RATE: a real window that was not degraded against the flow
	// itself is the flow's own rate. Synthetic windows carry no rate. The
	// first two windows always seed it: with no steady rate yet the flow
	// cannot be judged against itself.
	if !sample.synthetic && (!countedThroughput || f.steadyWindows < 2) {
		f.updateSteadyLocked(sample.BitsPerSecond)
	}
	// §E: only a qualified sample (real AND trusted) resets the valve's
	// empty-window streak. A synthetic watchdog window or a graced/untrusted
	// one must not — otherwise a silent switched-to flow clears the counter on
	// every tick and cancels the connection's own noteEmptyWindow count, so the
	// valve never re-fires on a bad landing.
	if !sample.synthetic && graceReason == "" {
		f.valveEmptyWindows = 0
	}
	// Only real samples advance the watchdog clock; a synthetic tick must not
	// restart the actual silence while the small-flow gate is still waiting.
	if !sample.synthetic {
		f.lastSampleAt = now
		f.lastSample = sample
		f.hasSample = true
	}
	lowWindows := f.lowWindows
	// BACKLOG-FIRST: a synthetic window that the backlog branch excused
	// (graceReason == "client-backlog") must not drag the streak to the
	// trigger line either, or a backgrounded player still switches itself.
	if sample.synthetic && graceReason == "" {
		// A tolerated stall is already proof the node stopped delivering, so
		// the streak is not consulted: the flow goes straight to the trigger.
		if lowWindows < config.lowWindows {
			lowWindows = config.lowWindows
		}
		// STREAK-WRITEBACK: the plan is committed later, and that last check
		// compares the trigger line against the flow's live streak. Promoting
		// only a local copy made every synthetic trigger look "recovered" at
		// commit time, so a flow that never produced a sample could be judged
		// and then never switched. Still inside the flow lock here.
		f.lowWindows = lowWindows
	}
	// NO-EVIDENCE-PROBE: a synthetic window only earns probe eligibility when
	// the node, not the client, produced the silence. A window the backlog
	// branch excused (graceReason "client-backlog") says nothing about the
	// node, so counting it exhausted the first-window protection exactly when
	// the grace expired and the judgement was finally needed.
	if !sample.synthetic {
		f.syntheticLowWindows = 0
	} else if graceReason != "client-backlog" {
		f.syntheticLowWindows++
	}
	untrusted := sample.untrusted || graceReason != ""
	if low && !untrusted {
		f.lastTrustedLowAt = now
	}
	var handoff *vaneHandoffToken
	if !untrusted && !sample.synthetic && vaneVerdictWindow(sample) >= vaneMinVerdictWindow {
		handoff = f.handoff
		f.handoff = nil
	}
	effectiveDemand := f.effectiveDemandLocked()
	f.mu.Unlock()

	// VERIFY: before a low streak reaches the trigger, ask the node whether
	// it is really the limit. Throughput lows ask against the window rate;
	// pending (loss/latency/steady-slow) lows ask against the flow's own
	// steady rate, which is the rate the node must comfortably beat.
	//
	// P2-2 (#306): a client-graced window (backlog or recently-fast) says
	// nothing about the node, so it must not arm a capacity probe — probing it
	// wrote a paced verdict from the flow's throttled rate and overwrote the
	// steady rate, polluting a healthy steady flow's evidence. A pending-
	// verification window still arms its probe (that is its purpose), and a
	// verified-paced window is already vouched (verifyFlowCapacity early-returns).
	clientGraced := graceReason == "client-backlog" || graceReason == "recently-fast"
	if !sample.synthetic && low && !clientGraced {
		f.group.verifyFlowCapacity(f, sample, now, verifyRefBPS, pendingLow)
	}
	// Family rules still control per-sample diagnostics. Host-scoped rescue
	// leases and preferences use the same evidence and settlement path.
	targetScopedFlow := f.targetScoped
	stateScopedFlow := f.targetStateKey.targetScope != ""
	// SAMPLE-COUNT: a synthetic window is the watchdog's guess about silence,
	// not a measured sample. Counting it made an idle keep-alive look like a
	// slow node: every 5-second tick added one more "low sample" at 1 bps.
	if targetScopedFlow && !sample.synthetic {
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind:          "throughput-sample",
			target:        f.target,
			bucket:        f.targetKey.target,
			port:          f.port,
			from:          f.candidate,
			bps:           sample.BitsPerSecond,
			totalBytes:    sample.TotalBytes,
			age:           sample.Age,
			lowWindows:    lowWindows,
			low:           low,
			lowSignal:     lowSignal,
			latencyMillis: sample.Latency.Milliseconds(),
			lossRate:      sample.LossRate,
		})
		if graceReason != "" {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind:       "low-window-graced",
				reason:     graceReason,
				target:     f.target,
				bucket:     f.targetKey.target,
				port:       f.port,
				from:       f.candidate,
				bps:        sample.BitsPerSecond,
				totalBytes: sample.TotalBytes,
				age:        sample.Age,
				lowWindows: lowWindows,
			})
		}
	}
	// VERIFY-STALL: a flow that goes silent right after a switch is evidence about
	// the node it landed on, even though the synthetic window itself cannot be used
	// as throughput evidence. Without this a landing that returns zero bytes was
	// never cooled, so the next connection was steered onto it again. Synthetic
	// only: a recently-fast graced window says nothing about the node — the
	// client was reading fast 30 seconds ago.
	landingPenaltyEligible := (sample.TotalBytes >= config.minBytes && (sample.synthetic || vaneVerdictWindow(sample) >= vaneMinVerdictWindow)) ||
		(sample.synthetic && sample.silence >= vaneLowVolumeAge)
	if sample.synthetic && landingPenaltyEligible && stateScopedFlow && lowWindows >= vaneVerifyPenaltyLowWindows && f.group.switchMode == vaneSwitchLive {
		f.group.penalizeSlowLanding(f.targetKey, f.candidate, now, "stall-landing", sample.BitsPerSecond, lowWindows)
	}
	// Client throttling and synthetic windows trigger policy, never node-health writes.
	if !untrusted && stateScopedFlow {
		// VERIFY: real bytes only. A node we just landed on that keeps tripping
		// the counter is cooled down; synthetic/graced windows never count.
		if low && landingPenaltyEligible &&
			lowWindows >= vaneVerifyPenaltyLowWindows {
			f.group.penalizeSlowLanding(f.targetKey, f.candidate, now, "slow-landing", sample.BitsPerSecond, lowWindows)
		}
		f.group.recordTargetEvidence(f.targetStateKey, member, sample.BitsPerSecond, lowLoss || lowLatency)
		if low {
			f.group.invalidateTargetPreference(f.targetStateKey, member)
		} else {
			f.group.refreshTargetPreference(f.targetStateKey, member, sample.BitsPerSecond)
		}
		if handoff != nil && f.group.settleTargetHandoff(handoff, member, sample) {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind:       "handoff-reconnect-positive",
				handoffID:  handoff.id,
				leaseID:    handoff.leaseID,
				target:     handoff.target,
				bucket:     handoff.bucket,
				port:       handoff.port,
				from:       handoff.from,
				to:         handoff.to,
				bps:        sample.BitsPerSecond,
				totalBytes: sample.TotalBytes,
				age:        sample.Age,
			})
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind:        "handoff-measured",
				handoffID:   handoff.id,
				leaseID:     handoff.leaseID,
				target:      handoff.target,
				bucket:      handoff.bucket,
				port:        handoff.port,
				from:        handoff.from,
				to:          handoff.to,
				bps:         sample.BitsPerSecond,
				previousBPS: handoff.previousBPS,
				totalBytes:  sample.TotalBytes,
				age:         sample.Age,
				lowWindows:  lowWindows,
			})
		}
	}
	if lowWindows < config.lowWindows || sample.Age < config.minAge {
		return nil
	}
	// SMALL-FLOW: a flow under min-bytes carries little evidence either way,
	// so it only counts as stalled after the long partial-silence window. The
	// ordinary synthetic window is ten seconds of zero bytes, which is a
	// keep-alive going idle, not a stall - judging a telegram API socket or a
	// thumbnail request on it switched those flows every dozen seconds.
	stalledSmallFlow := sample.synthetic && sample.silence >= vaneLowVolumeAge
	if sample.TotalBytes < config.minBytes && !stalledSmallFlow {
		return nil
	}
	creditBits := float64(sample.TotalBytes)*8 - effectiveDemand*sample.Age.Seconds()
	guardBits := effectiveDemand * config.bufferGuard.Seconds()
	// CREDIT-STALL: the credit is a lifetime average (bytes read so far minus
	// what the demand line would have used), so it only answers "was this flow
	// fast on average". A synthetic window is ten seconds of zero bytes: the
	// node stopped delivering, and the credit earned during the fast part of
	// its life must not buy it more patience. Letting it do so is how a
	// connection that downloaded 754 MB and then died kept its slot until the
	// streak reached maxLowWindows.
	// SWITCH-EVIDENCE: below this many bytes a low rate is the request being
	// small, not the node being slow. Target scopes keep the older, lower
	// floor because a video flow proves itself by growing quickly.
	// TARGET-SCOPED: a flow the config never named as a switch candidate has no
	// business being reconnected on a few hundred kilobytes. Its silence is a
	// keep-alive going idle (HTTP/2 to an API host), not a stalled segment, and
	// cutting it also tears down every sibling on the same connection. Only a
	// configured target may use the low-volume exception.
	// TARGET-SCOPE: a flow with no configured domain scope carries too little
	// evidence to justify tearing its connection down, and an API host that
	// keeps a socket alive for minutes would otherwise read as stalled forever.
	// Only a flow that has moved vaneSwitchMinBytes is worth acting on; the
	// small-flow window above does not bypass this.
	if !f.targetScoped && sample.TotalBytes < vaneSwitchMinBytes {
		return nil
	}
	if !sample.synthetic && creditBits < guardBits && lowWindows < config.maxLowWindows {
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind:       "buffer-credit-deferred",
			reason:     "buffer-credit",
			target:     f.target,
			bucket:     f.targetKey.target,
			port:       f.port,
			from:       f.candidate,
			bps:        sample.BitsPerSecond,
			totalBytes: sample.TotalBytes,
			age:        sample.Age,
			lowWindows: lowWindows,
		})
		return nil
	}

	// COOLDOWN-STARVE-01: the observation window armed by an earlier commit must
	// not freeze a flow that is already starving past the credit guard; the
	// switch budget (vaneSwitchBudgetMax per vaneSwitchBudgetWindow) still
	// bounds thrash and is never exempt. Same exemption rides the plan, so the
	// commit gates honor it too. It no longer skips the queued-action recovery
	// or backlog recheck (#306 P2-6): a flow that recovered or that the client
	// left buffering while the close was queued must not commit — only the
	// throttle/cooldown is exempt for a starving plan, not the evidence.
	starving := lowWindows >= config.maxLowWindows && creditBits < guardBits
	plan, reason := f.group.prepareReconnectForNodeDetailedSkipCooldown(f.targetKey, f.target, f.port, f.candidate, f.identity, f.nodeEpoch, sample.BitsPerSecond, starving, f.metadata)
	mode := f.group.switchMode
	if reason != "" && reason != "no-challenger" && reason != "no-evidence-candidate" {
		f.recordReconnectSuppressed(reason, sample, lowWindows)
		return nil
	}

	if mode == vaneSwitchObserve {
		// SMALL-FLOW: observe mode must still report what live mode would
		// decide, but a window is recorded once. A small flow skips the probe,
		// so its skip record replaces the generic suppression and carries the
		// reason the live path would have acted on.
		if smallFlow(sample, f.group.flow) && (reason != "" || !plan.knownGood) {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "small-flow-probe-skipped", reason: reason, target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond, totalBytes: sample.TotalBytes, age: sample.Age,
				lowWindows: lowWindows,
			})
			if reason != "" {
				f.noteStallVerdict(sample)
			}
			return nil
		}
		if reason == "" {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "handoff-would-commit", reason: "baseline", target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond, totalBytes: sample.TotalBytes, age: sample.Age,
				lowWindows: lowWindows,
			})
		} else if reason == "no-evidence-candidate" && f.shouldSkipWeakEvidenceProbe(sample) {
			// NO-EVIDENCE-PROBE (observe): the observe path reports what live
			// mode would decide, but a probe it schedules spends the SAME
			// hourly budget as one the live path schedules. The live path
			// skips a paused player's silent window; the observe path must
			// skip it too or it burns the budget while only reporting.
			f.recordWeakEvidenceSkip(sample, lowWindows)
			return nil
		} else {
			f.recordReconnectSuppressed(reason, sample, lowWindows)
		}
		if reason != "" || !plan.knownGood {
			f.scheduleRaceWithCooldown(sample, lowWindows, reason != "", starving)
		}
		return nil
	}

	if reason == "" && plan.knownGood {
		// #9 LONG-STALL: this immediate plan deliberately does NOT consume the
		// long-stall one shot. It commits straight from existing evidence
		// instead of scheduling a race, so a plan that cannot commit (already
		// aborted, switch budget or cooldown) must be free to retry on the next
		// tick. The aborted flag and the switch budget bound those retries;
		// a long-stall race spends the shot only if its plan commits
		// (settleLongStallRace); scheduling just claims it.
		f.completeReconnectPlan(&plan, sample, lowWindows)
		return f.policyActionForPlan(plan, sample, lowWindows, true)
	}
	// SMALL-FLOW: a flow carrying a few hundred bytes cannot fund a probe.
	// The scores already carry real traffic, so rescue it with the ranked
	// challenger instead of spending up to 8 MB to prove what they say. Without
	// a ranked challenger, leave the small flow alone. One window records one
	// suppression: the small-flow reason already says why nothing happened.
	// A target-scoped LONG-silence synthetic stall is not a keep-alive going
	// idle: the watchdog only synthesizes it for a flow that stayed silent past
	// vaneLongStallSilence with no backlog. Let it reach the race instead of
	// suppressing it; the small-flow economy below the long line (which protects
	// Telegram/thumbnail keep-alives) is unchanged.
	if smallFlow(sample, f.group.flow) && !f.longStallSynthetic(sample) {
		if reason == "" {
			f.completeReconnectPlan(&plan, sample, lowWindows)
			return f.policyActionForPlan(plan, sample, lowWindows, true)
		}
		f.recordReconnectSuppressed("small-flow-no-known-good", sample, lowWindows)
		f.noteStallVerdict(sample)
		return nil
	}
	suppressionRecorded := reason == "no-evidence-candidate"
	if suppressionRecorded {
		// NO-EVIDENCE-PROBE: a probe buys evidence. A silent window that
		// follows a fast burst is a paused player, not a slow node, so the
		// first one does not spend the hourly allowance. A silent window after
		// a low sample, or a second silent window in a row, is a real stall.
		// A skipped window records ONE diagnostic (the skip) — recording the
		// suppression too made every skip look like two events.
		if f.shouldSkipWeakEvidenceProbe(sample) {
			f.recordWeakEvidenceSkip(sample, lowWindows)
			return nil
		}
		f.recordReconnectSuppressed(reason, sample, lowWindows)
	}
	f.scheduleRaceWithCooldown(sample, lowWindows, suppressionRecorded, starving)
	return nil
}

// shouldSkipWeakEvidenceProbe reports whether a silent window that follows a
// fast burst should be treated as a paused player rather than a slow node.
//
// A probe buys evidence. A silent window that follows a fast burst is a
// paused player, not a slow node, so the first one does not spend the hourly
// allowance. A silent window after a low sample, or a second silent window
// in a row, is a real stall.
//
// Both the live and the observe path must use this: the observe path only
// reports what live mode would decide, and a probe it schedules burns the
// same hourly budget as one the live path schedules.
func (f *vaneFlow) shouldSkipWeakEvidenceProbe(sample vaneThroughputObservation) bool {
	f.mu.Lock()
	syntheticStreak := f.syntheticLowWindows
	lastBPS := f.lastSample.BitsPerSecond
	f.mu.Unlock()
	return sample.synthetic && syntheticStreak < vaneNoEvidenceSyntheticFloor &&
		lastBPS > 2*f.group.flow.lowThroughputBPS
}

// recordWeakEvidenceSkip records the one diagnostic a skipped window emits.
func (f *vaneFlow) recordWeakEvidenceSkip(sample vaneThroughputObservation, lowWindows int) {
	f.group.diagnostics.record(vaneDiagnosticRecord{
		kind: "probe-skipped-no-evidence", reason: "weak-evidence",
		target: f.target, bucket: f.targetKey.target, port: f.port,
		from: f.candidate, bps: sample.BitsPerSecond,
		totalBytes: sample.TotalBytes, lowWindows: lowWindows,
	})
}

// smallFlow reports whether a flow has moved too few bytes for a probe to be
// worth its bytes. One probe costs up to 8 MB across the candidates; a keep-alive
// connection carrying a few hundred bytes cannot pay for that, and its score
// already comes from the same real traffic.
func smallFlow(sample vaneThroughputObservation, config vaneFlowConfig) bool {
	return sample.TotalBytes < config.minBytes
}

// longStallSynthetic reports whether a synthetic window is the long-stall
// rescue: a target-scoped flow silent past vaneLongStallSilence with no client
// backlog. It is the one synthetic case allowed past the small-flow economy,
// and the only one that consumes the flow's single escalation.
func (f *vaneFlow) longStallSynthetic(sample vaneThroughputObservation) bool {
	return sample.synthetic && f.targetScoped && sample.silence >= vaneLongStallSilence
}

// noteStallVerdict remembers that the watchdog judged this silent small flow
// and left it alone, so the next ticks of the same silence are skipped
// (STALL-REJUDGE). Real windows never set it: they are measured, not guessed.
func (f *vaneFlow) noteStallVerdict(sample vaneThroughputObservation) {
	if !sample.synthetic {
		return
	}
	now := f.group.clock.Now()
	f.mu.Lock()
	f.stallVerdictAt = now
	f.mu.Unlock()
}

// stallAlreadyJudged reports whether the silence that started at lastRead was
// already judged within vaneStallRejudge. A byte after the verdict starts a
// new silence, which is judged on its own.
func stallAlreadyJudged(verdictAt, lastRead, now time.Time) bool {
	return !verdictAt.IsZero() && !verdictAt.Before(lastRead) && now.Sub(verdictAt) < vaneStallRejudge
}

func (f *vaneFlow) recordReconnectSuppressed(reason string, sample vaneThroughputObservation, lowWindows int) {
	f.group.diagnostics.record(vaneDiagnosticRecord{
		kind: "reconnect-suppressed", reason: reason, target: f.target, bucket: f.targetKey.target,
		port: f.port, from: f.candidate, bps: sample.BitsPerSecond, totalBytes: sample.TotalBytes,
		age: sample.Age, lowWindows: lowWindows,
	})
}

func (f *vaneFlow) completeReconnectPlan(plan *vaneReconnectPlan, sample vaneThroughputObservation, lowWindows int) {
	plan.totalBytes = sample.TotalBytes
	plan.age = sample.Age
	plan.lowWindows = lowWindows
	plan.weakTrigger = sample.synthetic && f.weakTrigger()
	f.group.diagnostics.record(vaneDiagnosticRecord{
		kind: "reconnect-prepared", target: f.target, bucket: f.targetKey.target, port: f.port,
		from: f.candidate, to: plan.challenger, bps: sample.BitsPerSecond, totalBytes: sample.TotalBytes,
		age: sample.Age, lowWindows: lowWindows,
	})
}

func (f *vaneFlow) raceRequest(sample vaneThroughputObservation, lowWindows int) vaneRaceRequest {
	// RESCUE: the race asks for a node that beats the current flow, not one that
	// already reaches demand — a 1 bps flow would otherwise race for nothing.
	required := sample.BitsPerSecond * f.group.flow.challengerRatio
	// RESCUE-FLOOR: the absolute floor is the slow line, never demand.
	if floor := f.group.reconnectFloorLocked(); required < floor {
		required = floor
	}
	f.group.mu.Lock()
	f.group.learning.mu.Lock()
	generation := f.group.learningGeneration
	f.group.learning.mu.Unlock()
	f.group.mu.Unlock()
	return vaneRaceRequest{
		targetKey: f.targetStateKey, target: f.target, port: f.port,
		current:    vaneMemberLease{name: f.candidate, identity: f.identity, epoch: f.nodeEpoch},
		currentBPS: sample.BitsPerSecond, requiredBPS: required, totalBytes: sample.TotalBytes,
		age: sample.Age, lowWindows: lowWindows, generation: generation, requestedAt: f.group.clock.Now(),
	}
}

// scheduleRace schedules the probe race for this flow. suppressionRecorded
// says the caller already recorded a suppression for this window: recording a
// second one here made a single skipped window look like two events.
func (f *vaneFlow) scheduleRaceWithCooldown(sample vaneThroughputObservation, lowWindows int, suppressionRecorded, skipReconnectCooldown bool) {
	token, ok := f.beginRaceToken()
	if !ok {
		return
	}
	request := f.raceRequest(sample, lowWindows)
	// P2-3 (#306): scheduled is not spent. The one shot is claimed for this
	// race (longStallPending) and only a plan that really commits turns the
	// claim into a spent shot (settleLongStallRace). Every outcome that does
	// not commit — no winner, a dropped callback, a stale/recovered/observe
	// verdict, a rejected commit — releases the claim so a later synthetic
	// window can escalate again once cooldown and budget allow. The claim is
	// taken before the goroutine starts so the callback can never settle
	// before the claim exists.
	longStallClaim := f.longStallSynthetic(sample)
	if longStallClaim {
		f.mu.Lock()
		f.longStallPending = token
		f.mu.Unlock()
	}
	scheduled, reason := f.group.scheduleReconnectRace(request, func(result vaneRaceResult) {
		// The race is asynchronous: the flow may have recovered, closed, or
		// started a new low-window round between the trigger and this callback.
		// Only the round that scheduled this race may act on its result.
		closed, recovered, stale := f.raceVerdict(token)
		if closed {
			f.settleLongStallRace(token, false)
			return
		}
		if recovered {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "flow-recovered", handoffID: result.taskID, target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: result.winner.name,
				bps: result.lowerBoundBPS,
			})
			f.settleLongStallRace(token, false)
			return
		}
		if stale {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "race-stale", reason: "stale-generation", handoffID: result.taskID, target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: result.winner.name,
				bps: result.lowerBoundBPS,
			})
			f.settleLongStallRace(token, false)
			return
		}
		if f.group.switchMode == vaneSwitchObserve {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "handoff-would-commit", reason: result.source, handoffID: result.taskID,
				leaseID: vaneRaceLeaseID(result.request.generation, result.taskID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: result.winner.name,
				bps: result.lowerBoundBPS, previousBPS: sample.BitsPerSecond, totalBytes: sample.TotalBytes,
				age: sample.Age, lowWindows: lowWindows,
			})
			f.settleLongStallRace(token, false)
			return
		}
		if f.group.switchMode != vaneSwitchLive {
			f.settleLongStallRace(token, false)
			return
		}
		plan := f.raceReconnectPlan(result, sample, lowWindows, skipReconnectCooldown)
		if longStallClaim {
			plan.longStallToken = token
		}
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind: "handoff-would-commit", reason: result.source, handoffID: result.taskID,
			leaseID: vaneRaceLeaseID(result.request.generation, result.taskID), target: f.target,
			bucket: f.targetKey.target, port: f.port, from: f.candidate, to: result.winner.name,
			bps: result.lowerBoundBPS, previousBPS: sample.BitsPerSecond, totalBytes: sample.TotalBytes,
			age: sample.Age, lowWindows: lowWindows,
		})
		action := f.policyActionForPlan(plan, sample, lowWindows, true)
		if longStallClaim {
			// The synthetic long-stall action is immediate, so a live
			// submitter runs it synchronously. Settle the claim with what the
			// commit actually did; if the submitter dropped the action without
			// running it (aborted flow, nil submitter, connection not open),
			// the deferred check below releases the shot.
			executed := false
			inner := action
			action = func() (committed bool) {
				executed = true
				defer func() { f.settleLongStallRace(token, committed) }()
				return inner()
			}
			defer func() {
				if !executed {
					f.settleLongStallRace(token, false)
				}
			}()
		}
		f.submitPolicyAction(action, vaneActionIsImmediate(sample))
	}, func() {
		f.clearRaceToken(token)
		// P2-3 (#306): the race ended without the callback committing
		// anything (no winner, cancelled, callback dropped). Scheduled is not
		// spent: release the claim so a later synthetic window can retry once
		// the engine's cooldown and budget allow.
		f.settleLongStallRace(token, false)
	})
	if !scheduled {
		f.clearRaceToken(token)
		if longStallClaim {
			f.settleLongStallRace(token, false)
		}
		if !suppressionRecorded && reason != "race-in-flight" && reason != "race-concurrency-cap" && reason != "no-winner-cooldown" {
			f.recordReconnectSuppressed(reason, sample, lowWindows)
		}
		return
	}
	// LONG-STALL: the one shot is claimed only now that the race is really
	// running. Setting it at the decision point (escalateLongStall) burned it
	// on ticks the budget, throttle or cooldown rejected, and nothing ever
	// reset it — the flow could not be rescued again even after its samples
	// recovered. Only the long-stall rescue claims it; an ordinary synthetic
	// window is bounded by the race engine's own limits.
	if longStallClaim {
		f.mu.Lock()
		started := f.createdAt
		f.mu.Unlock()
		// The diagnostic belongs here, not to the decision: a retry tick the
		// budget/cooldown rejected schedules nothing, so counting it made the
		// counter disagree with the number of races actually run.
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind: "long-stall-escalated", reason: "live-silence-no-token",
			target: f.target, bucket: f.targetKey.target, port: f.port, from: f.candidate,
			age: f.group.clock.Now().Sub(started),
		})
	}
}

// raceReconnectPlan is the race path's plan construction point. Unlike
// prepare it has no metadata parameter, so the flow's dial metadata must ride
// the plan from here: commitTargetHandoff's hash-pin check matches PROCESS /
// IN-NAME / IN-USER / SRC rules on plan.metadata, and a nil value falls back
// to the target/port-synthesized metadata, which cannot match those rules.
// Without it a race commit still moved a scope pick considered pinned (the
// A→B→A shape #4 removes). capFallback carries the race's hard-capped verdict
// so commit does not re-reject the winner the cap fail-open waived.
func (f *vaneFlow) raceReconnectPlan(result vaneRaceResult, sample vaneThroughputObservation, lowWindows int, skipReconnectCooldown bool) vaneReconnectPlan {
	return vaneReconnectPlan{
		targetKey: f.targetKey, targetStateKey: f.targetStateKey, target: f.target, port: f.port,
		current: f.candidate, identity: f.identity, nodeEpoch: f.nodeEpoch,
		challenger: result.winner.name, challengerIdentity: result.winner.identity, challengerEpoch: result.winner.epoch,
		generation: result.request.generation, raceID: result.taskID, currentBPS: sample.BitsPerSecond,
		preparedAt: f.group.clock.Now(), totalBytes: sample.TotalBytes, age: sample.Age, lowWindows: lowWindows,
		skipReconnectCooldown: skipReconnectCooldown,
		weakTrigger:           sample.synthetic && f.weakTrigger(),
		capFallback:           result.hardCapped,
		metadata:              f.metadata,
	}
}

func (f *vaneFlow) policyActionForPlan(plan vaneReconnectPlan, sample vaneThroughputObservation, lowWindows int, targetCommit bool) vanePolicyAction {
	return func() bool {
		committed := false
		defer func() {
			if !committed && plan.longStallToken != 0 {
				// P2-3 (#306): a plan that did not commit did not spend the
				// long-stall one shot. Release only the claim this plan owns
				// (plan.longStallToken): an unrelated action failing while a
				// long-stall race is in flight must not clear its claim.
				f.settleLongStallRace(plan.longStallToken, false)
			}
		}()
		f.mu.Lock()
		aborted, closed := f.aborted, f.closed
		backloggedAt := f.backloggedAt
		// SYNC-RECHECK: the queued action can sit in pendingAction while the
		// flow keeps reading. If a fast window ran observe() in between, the
		// low-window streak was reset — the recovery already happened and the
		// close must not fire. Known limit: a flow that only reads via direct
		// reads keeps its old lowWindows here, so this re-check catches
		// recoveries that observe() actually saw, nothing more.
		// §E: valve plans skip this recheck — their flow has not produced any
		// samples, so lowWindows == 0 means "no data", not "recovered".
		lowWindowsNow := f.lowWindows
		// CAPACITY-PACED: a capacity check that landed after this plan was
		// queued proves the node has headroom, so the close it asks for is
		// stale — the #218 cut happened exactly here, 0.5s after the paced
		// verdict. Read under the same lock as the streak, so the verdict
		// and the streak cannot disagree.
		now := f.group.clock.Now()
		capacityPaced := f.pacedVerifiedLocked(now)
		f.mu.Unlock()
		if closed {
			// The connection already won the close race. Do not turn a
			// natural close into a handoff commit.
			return false
		}
		if aborted {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "already-committed", handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		// BACKLOG-RECHECK: the queued action can run after the client went
		// back to buffering (a hidden tab while the close sat in pendingAction).
		// A low window then says nothing about the node, so the close must not
		// fire — the same backlog guard the sibling close already applies. This
		// supersedes the old starving-plan exemption: only the throttle and
		// cooldown are exempt for a starving plan, not the evidence recheck.
		if backlogGraceActive(backloggedAt, now) {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "backlog", handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		// CAPACITY-PACED: a paced verdict proves the node is not the limit, so
		// no queued close may fire on its watch. It is checked before the
		// streak recheck because a paced verdict has already dropped the streak
		// to zero — checking the streak first would mislabel the veto as
		// "recovered". It also applies to starving plans (which only skip the
		// throttle/cooldown). Valve plans skip it: they close a landing that
		// produced no samples, so a paced verdict says nothing about them.
		if !plan.valvePlan && capacityPaced {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "capacity-paced", handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		// P2-6 (#306): skip only a valve plan, not every skipReconnectCooldown
		// plan. A starving plan also carries the skip flag, but its streak
		// recheck must still run — a starving flow has lowWindows >=
		// maxLowWindows, so this fires only if observe() actually reset it (a
		// real recovery). A valve plan has no samples at all, so lowWindows==0
		// there is "no data", not "recovered".
		if !plan.valvePlan && lowWindowsNow < f.group.flow.lowWindows {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "recovered", handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		// 89: the closed/aborted read at the top raced the commit — the
		// flow could close (or commit via a sibling) in between and this
		// plan would still write a handoff for a dead connection. Recheck
		// and commit under f.mu so markClosed/abort cannot interleave;
		// lock order f.mu -> a.mu matches siblingCloseAction.
		f.mu.Lock()
		if f.closed || f.aborted {
			f.mu.Unlock()
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: "closed-before-commit", handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		commitReason := ""
		if targetCommit {
			commitReason = f.group.commitTargetHandoff(plan)
		} else {
			commitReason = f.group.commitReconnectDetailed(plan)
		}
		if commitReason == "" {
			f.abortLocked()
		}
		f.mu.Unlock()
		if commitReason != "" {
			f.group.diagnostics.record(vaneDiagnosticRecord{
				kind: "reconnect-rejected", reason: commitReason, handoffID: plan.raceID,
				leaseID: vaneRaceLeaseID(plan.generation, plan.raceID), target: f.target,
				bucket: f.targetKey.target, port: f.port, from: f.candidate, to: plan.challenger,
				bps: sample.BitsPerSecond,
			})
			return false
		}
		// FANOUT: also close degraded siblings on the node we just left, so
		// parallel streams do not stay stalled after a switch. Each sibling
		// rechecks its own evidence; healthy or unmeasured flows stay open.
		// Do not commit again: this commit wrote the budget, cooldown and hint.
		for _, sibling := range f.group.siblingFlows(plan.targetKey, f.candidate, f.identity, f) {
			sibling.submitPolicyAction(sibling.siblingCloseAction(plan, sample), true)
		}
		committed = true
		return true
	}
}

// settleLongStallRace records the outcome of the long-stall race that holds
// token. Only a plan that actually committed spends the one shot; every other
// outcome (no winner, a dropped callback, a dropped or rejected plan) releases
// the claim so a later synthetic window may escalate again. It is a no-op once
// the claim was already settled or superseded, so the race's done callback can
// call it unconditionally as the no-winner fallback. P2-3 (#306).
func (f *vaneFlow) settleLongStallRace(token uint64, committed bool) {
	if f == nil || token == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.longStallPending != token {
		// A commit still spends the shot even if another path already
		// released the claim; a non-commit has nothing left to settle.
		if committed {
			f.longStallEscalated = true
		}
		return
	}
	f.longStallPending = 0
	f.longStallEscalated = committed
}

// siblingFlows snapshots the other active flows for the same target that
// are still on candidate, so a committed switch can close them too.
func (a *Vane) siblingFlows(targetKey vaneFlowKey, candidate, identity string, exclude *vaneFlow) []*vaneFlow {
	if a == nil {
		return nil
	}
	a.flowsMu.Lock()
	defer a.flowsMu.Unlock()
	var siblings []*vaneFlow
	for flow := range a.flowSet {
		if flow == exclude || flow == nil {
			continue
		}
		if flow.targetKey != targetKey || flow.candidate != candidate || flow.identity != identity {
			continue
		}
		siblings = append(siblings, flow)
	}
	return siblings
}

// siblingFlowsOnTarget snapshots the other active flows delivering to the same
// host:port on the same node. P2-4 (#306): liveness is per-target, not per
// family bucket — a switch can split one bucket across nodes or hosts, and a
// flow stalled on one host must not be excused by a sibling delivering to a
// different host that merely shares the bucket.
func (a *Vane) siblingFlowsOnTarget(target string, port uint16, candidate, identity string, exclude *vaneFlow) []*vaneFlow {
	if a == nil {
		return nil
	}
	a.flowsMu.Lock()
	defer a.flowsMu.Unlock()
	var siblings []*vaneFlow
	for flow := range a.flowSet {
		if flow == exclude || flow == nil {
			continue
		}
		if flow.target != target || flow.port != port || flow.candidate != candidate || flow.identity != identity {
			continue
		}
		siblings = append(siblings, flow)
	}
	return siblings
}

// siblingCloseAction closes a flow without running the commit again. The
// per-flow view is re-checked under the lock so a flow that already recovered,
// closed or committed is left alone.
func (f *vaneFlow) siblingCloseAction(plan vaneReconnectPlan, sample vaneThroughputObservation) vanePolicyAction {
	return func() bool {
		f.mu.Lock()
		if f.aborted || f.closed || !f.needsSiblingCloseLocked(f.group.clock.Now()) {
			f.mu.Unlock()
			return false
		}
		f.group.mu.Lock()
		if f.group.closed {
			f.group.mu.Unlock()
			f.mu.Unlock()
			return false
		}
		f.abortLocked()
		f.group.mu.Unlock()
		target, port, from, low := f.target, f.port, f.candidate, f.lowWindows
		f.mu.Unlock()
		log.Infoln("Vane: reconnect sibling target=%s:%d bucket=%s from=%s to=%s bps=%.0f low-windows=%d", target, port, plan.targetKey.target, from, plan.challenger, sample.BitsPerSecond, low)
		return true
	}
}

// needsSiblingCloseLocked requires this flow's own recent, trusted degradation
// evidence; a sibling's slow sample must not close a healthy or unmeasured flow.
func (f *vaneFlow) needsSiblingCloseLocked(now time.Time) bool {
	if !f.hasSample || f.lastSample.synthetic ||
		f.lastSampleAt.IsZero() || now.Before(f.lastSampleAt) || now.Sub(f.lastSampleAt) > vaneEvidenceMaxAge ||
		f.lowWindows < f.group.flow.lowWindows || f.lastSample.Age < f.group.flow.minAge {
		return false
	}
	// A graced (untrusted) last window is weak evidence on its own, but the
	// STALL-STREAK counter deliberately lets graced windows accumulate. Once
	// the streak has reached the fan-out line the flow really did degrade, so
	// the untrusted flag must not veto the close.
	if f.lastSample.untrusted && f.lowWindows < f.group.flow.maxLowWindows {
		return false
	}
	if backlogGraceActive(f.backloggedAt, now) {
		return false
	}
	if !f.lastNonLowAt.IsZero() && now.Sub(f.lastNonLowAt) < vaneFastGrace {
		return false
	}

	sample := f.lastSample
	low := sample.BitsPerSecond < f.group.flow.lowThroughputBPS ||
		sample.LossSupported && sample.LossRate > vaneDefaultHighLossRate ||
		sample.LatencySupported && sample.Delivered && f.rttDegradedLocked(sample.Latency)
	if !low {
		return false
	}

	minBytes := f.group.flow.minBytes
	if !f.targetScoped && minBytes < vaneSwitchMinBytes {
		minBytes = vaneSwitchMinBytes
	}
	if sample.TotalBytes < minBytes {
		return false
	}
	creditBits := float64(sample.TotalBytes)*8 - f.effectiveDemandLocked()*sample.Age.Seconds()
	guardBits := f.effectiveDemandLocked() * f.group.flow.bufferGuard.Seconds()
	return creditBits >= guardBits || f.lowWindows >= f.group.flow.maxLowWindows
}

func (f *vaneFlow) policyAborted() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aborted
}

// noteEmptyWindow is §E's counter hook: the connection settled a window that
// produced no qualified sample, and reports how long that window was. Only the
// flow the switch was made for counts. A qualified sample resets the streak in
// observe(); two consecutive empty windows fire the valve once.
//
// #299: the window's delivery is judged by RATE, not by an absolute byte
// count. A window that missed the sample gate can still be far longer than the
// nominal 5 s (the conn accumulates a slow flow's segment across gaps up to
// vaneSegmentMaxAge), so 1 KiB delivered over 60 s is ~136 bps — a trickle that
// must count as empty, not delivery. The old absolute 1 KiB floor excused
// 600 B/30 s and 1 KiB/60 s, which reset the streak and — since a trickle
// refreshes last-read — also kept long-stall from ever firing.
//
// The optional strengthening (also feeding the window to observe() as a low
// sample) is deliberately NOT done here: the conn already reports qualified
// windows through the normal window policy, an unqualified window would arrive
// as a synthetic sample on the read path, bypassing the watchdog's per-tick
// slot arbitration and sibling checks and possibly submitting a policy action
// from inside a Read. The valve is the designated rescue for a landing that
// produces no samples, and with the rate fix it now sees these windows
// correctly: two of them re-run prepare with the flow's own pre-switch speed.
func (f *vaneFlow) noteEmptyWindow(windowBytes int64, window time.Duration) {
	if f == nil || !f.switchedTo {
		return
	}
	f.mu.Lock()
	aborted, closed := f.aborted, f.closed
	if aborted || closed {
		f.mu.Unlock()
		return
	}
	// §E: an "empty" window that still delivered bytes at a real rate is a
	// trickling flow, not a dead landing. The conn only calls this hook when
	// the window missed the 32 KiB sample gate, so before this every sub-gate
	// trickle counted — a healthy low-rate landing was re-switched ~10 s after
	// landing. Delivery at or above vaneValveMinWindowBPS resets the streak;
	// anything slower (including a long window that carried a byte count over
	// the old floor) counts toward the valve. A truly dead landing never
	// produces a sample either, but it is caught by the stall path (liveness +
	// silence), not by this counter.
	seconds := window.Seconds()
	if windowBytes >= vaneValveMinWindowBytes && seconds > 0 &&
		float64(windowBytes)*8/seconds >= vaneValveMinWindowBPS {
		f.valveEmptyWindows = 0
		f.mu.Unlock()
		return
	}
	f.valveEmptyWindows++
	trigger := f.valveEmptyWindows >= vaneValveEmptyWindows
	if trigger {
		f.valveEmptyWindows = 0
	}
	f.mu.Unlock()
	if trigger {
		f.runReconnectValve()
	}
}

// runReconnectValve re-runs prepare for the switch that just went bad. The
// re-run starts from the challenger we switched TO (the flow's own node) with
// the pre-switch speed from the handoff token, skips the observation window the
// original commit armed (the switch budget still applies), and closes this flow
// early when a better-evidenced candidate exists. Finding nothing does nothing
// — the next low window (or the next valve fire after the throttle)
// re-evaluates again. The per-target valve throttle keeps this to one run per
// vaneValveThrottle.
func (f *vaneFlow) runReconnectValve() {
	f.reconnectValve(false)
}

func (f *vaneFlow) reconnectValve(stalled bool) bool {
	return f.reconnectValveSettle(stalled, nil)
}

// reconnectValveSettle is reconnectValve with an outcome hook: settle reports
// whether the submitted action actually committed, so a caller holding a
// one-shot claim (recoverUnmeasuredHandoff) can release it when the valve
// found no challenger, the action was dropped, or the commit was rejected.
// On the stalled path the valve throttle stamp is likewise only a
// reservation until a commit lands: a failed recovery releases its own
// stamp instead of blocking the ordinary valve for a whole throttle window.
func (f *vaneFlow) reconnectValveSettle(stalled bool, settle func(committed bool)) bool {
	f.mu.Lock()
	currentBPS, token := f.valveCurrentBPS, f.handoff
	blocked := f.closed || f.aborted || backlogGraceActive(f.backloggedAt, f.group.clock.Now())
	f.mu.Unlock()
	if currentBPS <= 0 || blocked || token == nil || !f.group.handoffPending(token) {
		return false
	}
	now := f.group.clock.Now()
	f.group.mu.Lock()
	if until, ok := f.group.valveLastRun[f.targetStateKey]; !stalled && ok && now.Sub(until) < vaneValveThrottle {
		f.group.mu.Unlock()
		return false
	}
	f.group.valveLastRun[f.targetStateKey] = now
	f.group.mu.Unlock()
	// Only the stalled (unmeasured-recovery) path releases its stamp on
	// failure: it bypasses the throttle check, so stamping first would
	// block the ordinary valve for a whole window over a run that never
	// committed. The ordinary valve keeps its stamp even when it finds
	// nothing — one prepare re-run per target per window is its design.
	releaseThrottle := func() {
		if !stalled {
			return
		}
		f.group.mu.Lock()
		if until, ok := f.group.valveLastRun[f.targetStateKey]; ok && until.Equal(now) {
			delete(f.group.valveLastRun, f.targetStateKey)
		}
		f.group.mu.Unlock()
	}

	plan, reason := f.group.prepareReconnectForNodeDetailedSkipCooldown(
		f.targetKey, f.target, f.port, f.candidate, f.identity, f.nodeEpoch, currentBPS, true, f.metadata)
	f.group.diagnostics.record(vaneDiagnosticRecord{
		kind: "reconnect-valve", reason: reason,
		target: f.target, bucket: f.targetKey.target, port: f.port,
		from: f.candidate, to: plan.challenger,
		bps: currentBPS,
	})
	if reason != "" {
		releaseThrottle()
		return false
	}
	// §E-BAR: a valve re-run has no new samples from the landing — the flow
	// produced nothing to judge it by — so a second switch within seconds
	// of the first may only go to a challenger with fresh real-traffic
	// evidence above the bar (knownGood: beats the pre-switch speed by the
	// challenger ratio and clears demand). A capability-only challenger
	// clearing the 5M floor is not enough to move a landing that may simply
	// be trickling. The stall path (stalled=true) keeps the lower bar: it
	// carries actual stall evidence, not just silence.
	if !stalled && !plan.knownGood {
		f.group.diagnostics.record(vaneDiagnosticRecord{
			kind: "reconnect-valve", reason: "no-known-good-challenger",
			target: f.target, bucket: f.targetKey.target, port: f.port,
			from: f.candidate, to: plan.challenger,
			bps: currentBPS,
		})
		releaseThrottle()
		return false
	}
	// The early close rides the normal commit path with the §E skip flag; the
	// sample below only feeds the diagnostics on the rejection paths.
	// Recovery commits recheck this owner under the commit lock, after any
	// queued action or health check has allowed a landing sample to settle.
	plan.expectedHandoff = token
	plan.valvePlan = true
	sample := vaneThroughputObservation{BitsPerSecond: currentBPS, Age: f.group.clock.Now().Sub(now)}
	action := f.policyActionForPlan(plan, sample, 0, false)
	executed := false
	f.submitPolicyAction(func() bool {
		executed = true
		committed := f.group.handoffPending(token) && action()
		if !committed {
			releaseThrottle()
		}
		if settle != nil {
			settle(committed)
		}
		return committed
	}, true)
	if !executed {
		// The submitter dropped the action (aborted flow, nil submitter,
		// observe mode): nothing committed, so neither the throttle stamp
		// nor the caller's one-shot claim may stay spent.
		releaseThrottle()
		if settle != nil {
			settle(false)
		}
		return false
	}
	return true
}

// beginRaceToken reserves this flow's race round before the engine is called.
// The callback can then tell whether its result still belongs to the current
// low-window streak; a token must never be derived from raceToken itself
// because recovery/close resets that field.
func (f *vaneFlow) beginRaceToken() (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.aborted || f.raceToken != 0 {
		return 0, false
	}
	f.raceSeq++
	if f.raceSeq == 0 {
		f.raceSeq = 1
	}
	f.raceToken = f.raceSeq
	return f.raceToken, true
}

func (f *vaneFlow) clearRaceToken(token uint64) {
	if token == 0 {
		return
	}
	f.mu.Lock()
	if f.raceToken == token {
		f.raceToken = 0
	}
	f.mu.Unlock()
}

// raceVerdict answers closed/recovered/stale in one lock acquisition; separate
// reads would leave gaps between the three checks.
func (f *vaneFlow) raceVerdict(token uint64) (closed, recovered, stale bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Only a natural close invalidates observation; commits recheck aborted.
	return f.closed, f.lowWindows < f.group.flow.lowWindows, f.raceToken != token
}

// markClosed is called at natural-close ownership. It invalidates any race
// result that has not been submitted yet.
func (f *vaneFlow) markClosed() {
	f.mu.Lock()
	f.closed = true
	f.raceToken = 0
	// CAPACITY-EPOCH: a capacity check still in flight must not write a
	// limited verdict (or target evidence) for a connection that is gone.
	f.capacityEpoch++
	f.mu.Unlock()
}

// abortLocked marks the flow as handed off to a challenger or closed as a
// degraded sibling. The caller holds f.mu.
//
// CAPACITY-EPOCH: an aborted flow's low episode is over exactly like a closed
// one's. A capacity check still in flight must not book a limited verdict,
// confirm pending evidence, or drop a streak/race for a connection that is
// already leaving.
func (f *vaneFlow) abortLocked() {
	f.aborted = true
	f.capacityEpoch++
}

type vaneFlowHealth struct {
	proxy C.Proxy
	alive bool
	delay uint16
}

type vaneChallenger struct {
	proxy         C.Proxy
	knownGood     bool
	throughputBPS float64
	scoreMicros   int64
	delay         uint16
	// §C: the evidence value that admitted this candidate (target tier >
	// node throughput > capability). Admission only used to gate candidates;
	// this ranks admitted candidates whose evidence differs.
	evidenceBPS float64
	// hardCapped marks a challenger whose RTT EMA exceeds the pick latency
	// cap. prepare drops those from the candidate pool (fail open only when
	// the whole pool is capped) — see the LATENCY-CAP block after the loop.
	hardCapped bool
}

type vaneReconnectPlan struct {
	targetKey          vaneFlowKey
	target             string
	port               uint16
	current            string
	identity           string
	nodeEpoch          uint64
	challenger         string
	challengerIdentity string
	challengerEpoch    uint64
	targetStateKey     vaneTargetKey
	generation         uint64
	raceID             uint64
	knownGood          bool
	currentBPS         float64
	preparedAt         time.Time
	totalBytes         int64
	age                time.Duration
	lowWindows         int
	// §E: set on valve-triggered and starving plans. The prepare and commit
	// ledger gates lift the observation window for it (never the budget).
	skipReconnectCooldown bool
	// valvePlan marks a §E re-evaluation valve plan, whose flow has produced no
	// samples yet. The execution-time recovery recheck (SYNC-RECHECK) skips it
	// because lowWindows == 0 there means "no data", not "recovered". It is
	// distinct from skipReconnectCooldown, which starving plans also carry but
	// whose recovery recheck must still run (#306 P2-6).
	valvePlan bool
	// weakTrigger marks a plan that only a synthetic window asked for while no
	// trusted low real window backs it. Its commit rests the node briefly and
	// without switch debt; the rest is upgraded when the reconnect claims the
	// handoff lease (IDLE-SOCKET).
	weakTrigger bool
	// Only a still-unmeasured handoff may authorize its recovery commit.
	expectedHandoff *vaneHandoffToken
	// capFallback is true when every challenger in the pool was latency-hard-
	// capped, so this plan exists only through the fail-open path: commit
	// must not re-reject the challenger on the cap prepare already waived.
	capFallback bool
	// metadata is the dial-side request pick matched the hash rules on; the
	// commit hash-pin re-check uses the same values so PROCESS / IN-NAME /
	// SRC rules match the same request pick saw (PIN-METADATA).
	metadata *C.Metadata
	// longStallToken is the race token of the long-stall claim this plan owns
	// (0 = none). Only that claim may be released when the action fails: an
	// unconditional clear would drop a long-stall race another action is still
	// running.
	longStallToken uint64
}

// SWITCH-LEDGER: one record per target answers every "may we switch again?"
// question. The previous model kept four overlapping tables: per-node
// reconnects, per-node budgets, per-target budgets and per-candidate slow
// cooldowns. Any one of them could reject, so the reason a stuck flow reported
// depended on which table happened to be populated, and switching away from a
// bad node armed a ten-minute freeze on the target instead of on the node.
// Two rules live here (throttle and budget). The third, no-backtrack, falls out
// of the five-minute node cooldown every switch writes: a node we just left is
// not a candidate, so A->B->A cannot happen.
const (
	// SWITCH-THROTTLE: after a switch the target observes the landing for
	// vaneSwitchThrottle before another switch may commit.
	// vaneStarvingBPS marks a flow as dead rather than merely slow. Only a dead
	// flow is exempt from the observation window; a slow one still waits it out,
	// otherwise every low window would re-open the switch and the group would
	// thrash again.
	vaneStarvingBPS    = float64(1_000_000)
	vaneSwitchThrottle = 15 * time.Second
	// SWITCH-BUDGET: at most vaneSwitchBudgetMax switches per host per
	// vaneSwitchBudgetWindow. A starving flow gets vaneSwitchBudgetStarvingExtra
	// more (a bounded allowance, not a full skip). The quota is per host, not
	// per family bucket, so one stalled shard cannot lock out its siblings.
	vaneSwitchBudgetWindow = 10 * time.Minute
	vaneSwitchBudgetMax    = 20
	// vaneSwitchBudgetStarvingExtra is the extra quota a dead flow (bps below
	// vaneStarvingBPS) may spend in one window before the budget brakes it again.
	vaneSwitchBudgetStarvingExtra = 4
	// SWITCH-AWAY-COOLDOWN: the node we leave sits out this long on every
	// target. This is what makes no-backtrack structural rather than a rule.
	vaneSwitchAwayCooldown = 5 * time.Minute
	// vaneWeakSwitchAwayCooldown is the rest a switch asks for when nothing
	// but silence triggered it and no trusted low window ever said the node
	// is slow (weakTrigger). An idle keep-alive socket looks exactly like
	// that, so the node sits out only as long as a stalled player needs to
	// rebuild its connection — the sticky gap. The full rest and the switch
	// debt are charged once a reconnect claims the handoff.
	vaneWeakSwitchAwayCooldown = vaneStickyTTL
	// VERIFY: a landing is judged on real bytes, not the probe.
	vaneVerifyPenaltyLowWindows = 2
	vaneVerifyPenaltyCooldown   = 10 * time.Minute
	// vaneVerifyPenaltyWindow is how long a landing stays under verification.
	// A zero-sample flow only trips its own branch after 90 s of silence, so a
	// 60 s window would miss the exact case this penalty exists for.
	vaneVerifyPenaltyWindow = 5 * time.Minute
)

type vaneSwitchLedger struct {
	lastSwitch time.Time
	// VERIFY: the node we just landed on and when.
	verifyNode string
	verifyAt   time.Time
}

// vaneSwitchBudget is the per-host switch quota: one counter/window per host so
// one shard exhausting its quota cannot lock out its siblings on the same bucket.
type vaneSwitchBudget struct {
	windowFrom time.Time
	count      int
}

// ledgerBudgetLocked reads the configured switch budget, falling back to the
// built-in defaults so a zero value keeps the production behaviour.
func (a *Vane) ledgerBudgetLocked() (int, time.Duration) {
	window := a.flow.budgetWindow
	if window <= 0 {
		window = vaneSwitchBudgetWindow
	}
	return a.flow.budgetMax, window
}

// ledgerThrottleReasonLocked reports the brake that applies right now. It draws
// on two stores with different scopes and exemptions:
//
//   - switch-observing (vaneSwitchThrottle): read from the per-bucket ledger,
//     skipped when skipObserve is set. That window exists so a fresh switch is
//     not second-guessed, but a starving flow or a valve re-run is evidence the
//     switch failed, and waiting it out leaves the player stalled.
//   - target-budget (vaneSwitchBudgetMax per vaneSwitchBudgetWindow): read from
//     the per-host budget. A starving flow (bps below vaneStarvingBPS) is granted
//     vaneSwitchBudgetStarvingExtra more switches before the brake — a bounded
//     allowance, not a full skip: an unbounded exemption once let a starving flow
//     commit a ninth switch inside a full window and thrash.
//
// The budget is read even when lastSwitch is zero: a no-gain settlement clears
// only the observation window and keeps the budget count.
func (a *Vane) ledgerThrottleReasonLocked(bucketKey vaneFlowKey, budgetKey vaneFlowKey, starving bool, skipObserve bool, now time.Time) string {
	limit, window := a.ledgerBudgetLocked()
	if limit <= 0 {
		// SWITCH-BUDGET: a zero budget forbids switching at all.
		return "target-budget"
	}
	if starving {
		limit += vaneSwitchBudgetStarvingExtra
	}
	if ledger, ok := a.ledger[bucketKey]; ok {
		if !skipObserve && !ledger.lastSwitch.IsZero() && now.Sub(ledger.lastSwitch) < vaneSwitchThrottle {
			return "switch-observing"
		}
	}
	if budget, ok := a.budget[budgetKey]; ok {
		if !budget.windowFrom.IsZero() && now.Sub(budget.windowFrom) < window && budget.count >= limit {
			return "target-budget"
		}
	}
	return ""
}

// noteSwitchLocked records a committed switch: it arms the per-bucket observation
// window and landing marker, and consumes per-host budget.
func (a *Vane) noteSwitchLocked(bucketKey vaneFlowKey, budgetKey vaneFlowKey, node string, now time.Time) {
	if a.ledger == nil {
		a.ledger = make(map[vaneFlowKey]vaneSwitchLedger)
	}
	if a.budget == nil {
		a.budget = make(map[vaneFlowKey]vaneSwitchBudget)
	}
	ledger := a.ledger[bucketKey]
	ledger.lastSwitch = now
	ledger.verifyNode = node
	ledger.verifyAt = now
	a.ledger[bucketKey] = ledger

	_, window := a.ledgerBudgetLocked()
	budget := a.budget[budgetKey]
	if budget.windowFrom.IsZero() || now.Sub(budget.windowFrom) >= window {
		budget.windowFrom = now
		budget.count = 0
	}
	budget.count++
	a.budget[budgetKey] = budget
}

// clearLandingLocked drops the verification marker once the landing proves
// itself.
func (a *Vane) clearLandingLocked(targetKey vaneFlowKey, node string) {
	ledger, ok := a.ledger[targetKey]
	if !ok || ledger.verifyNode != node {
		return
	}
	ledger.verifyNode = ""
	ledger.verifyAt = time.Time{}
	a.ledger[targetKey] = ledger
}

// nodeCoolingLocked reports whether a node sits on its own cooldown, which
// applies to every target because the node is the failing unit.
//
// KNOWN RESIDUAL: this read is by display name only, so after a provider
// rebind the old endpoint's cooldown still parks the new one. Callers that
// know the incarnation gate with nodeCoolingForIdentityLocked instead
// (prepare, commitReconnectDetailed, commitTargetHandoff, the race prefilter).
// The remaining caller is penalizeSlowLanding (which has no identity for the
// ledger's verifyNode and is conservative in the safe direction: a new
// incarnation is not double-penalized).
func (a *Vane) nodeCoolingLocked(name string, now time.Time) bool {
	state := a.nodes[name]
	return state != nil && state.cooldown.After(now)
}

// nodeCoolingForIdentityLocked is nodeCoolingLocked for callers that know the
// incarnation they are gating. A cooldown recorded on the endpoint a provider
// rebind replaced must not park the new one (pick's
// candidateCoolingLockedWithCleanup is identity-checked; these commit-side
// gates were not). An empty identity keeps the name-wide read, and an
// identity-less state row — a rest recorded before the node's identity was
// known — cools by name for every incarnation until adoptCooledOrphanLocked
// merges it. That is the same reading pick's cooldownUntilLockedWithCleanup
// and candidateCoolingLockedWithCleanup already used; this gate required an
// exact identity match, so the commit side could switch onto a node pick
// considered cooling (#270 item 49).
func (a *Vane) nodeCoolingForIdentityLocked(name, identity string, now time.Time) bool {
	if identity == "" {
		return a.nodeCoolingLocked(name, now)
	}
	state := a.nodes[name]
	return state != nil && (state.identity == "" || state.identity == identity) && state.cooldown.After(now)
}

// sharedStateWritableLocked reports whether this group may still write node
// state it shares with its reload successor. RELOAD-FENCE: reload generations
// share one canonical *vaneNodeState per node (cooldown, switchAway), and old
// connections keep feeding the retired group's flows after a reload. A closed
// group, or one whose learning generation was superseded, must not cool a node
// or charge the ledger: its verdict would steer the successor's picks. Same
// fence the target commit and the racing settlement already apply. Caller
// holds a.mu and a.learning.mu.
//
// OBSERVE-EXEMPT (#270 item 13, verified by design): the pure observation
// writers (observeConnect/Response/Throughput, recordCumulativeLoss,
// recordLatency) deliberately do NOT take this fence. A retired generation's
// in-flight connections still produce real measurements of the shared node,
// and fencing them would discard that evidence; only verdicts that steer
// the successor (cooling, ledger, target commit, racing settlement) are
// fenced. Do not "fix" the asymmetry without revisiting that decision.
func (a *Vane) sharedStateWritableLocked() bool {
	return !a.closed && a.learningGeneration == a.learning.generation
}

// coolNodeLocked puts a node on cooldown across every target. The node state
// is shared across reload generations, so the caller holds a.mu and
// a.learning.mu (in that order) and has checked sharedStateWritableLocked.
func (a *Vane) coolNodeLocked(name string, until time.Time, switched bool) {
	if name == "" {
		return
	}
	now := a.clock.Now()
	state := a.nodes[name]
	identity := a.nodeIdentities[name]
	if identity == "" {
		// The current provider set may not be known yet (or the node was
		// removed). Reuse an existing durable identity recorded under this
		// name if there is one, rather than minting an empty-identity row
		// that restore would reject and no proxy could ever match.
		identity = a.learningNodeIdentityByNameLocked(name)
	}
	// AGE BEFORE REFRESH (#306 P2-13 review): the path below advances
	// lastObservedAt, and a stale debt read back after that refresh would look
	// fresh. Discard it first so a >7-day-old strike neither lengthens this rest
	// nor survives into the persisted row.
	if state != nil && !vaneFreshness(state.lastObservedAt, now) {
		state.switchAway = 0
	}
	if state == nil && identity != "" {
		// A durable row can exist without a live a.nodes binding; age it before
		// ensureNodeIdentityEpochLocked restamps its lastObservedAt.
		if prior := a.learning.nodes[vaneLearningNodeKey(name, identity)]; prior != nil && !vaneFreshness(prior.lastObservedAt, now) {
			prior.switchAway = 0
		}
	}
	if state == nil {
		// NODE-COOL (#306 P2-12): a node that has not served traffic yet has no
		// state row, but the switch that just left it still needs its cooling
		// recorded — and that verdict must live in the learning state too, or a
		// restart forgets the debt while an a.nodes-only row split-brains against
		// the durable cache. Take the same unified path every other writer uses:
		// it creates the learning node (and its epoch) and binds a.nodes for the
		// current identity.
		if identity == "" {
			// IDENTITY-LESS: keep the live cooldown on a memory-only row for this
			// generation. Writing it to the learning store would create a
			// durable orphan that cannot be restored or bound.
			state = &vaneNodeState{name: name, lastObservedAt: now}
			a.nodes[name] = state
			a.ensureNodeControlLocked(name, now)
		} else {
			state = a.ensureNodeIdentityEpochLocked(name, identity, 0, now)
			if state == nil {
				return
			}
			if a.nodes[name] == nil {
				// The identity is not the current one for this generation, so the
				// unified path deliberately did not bind a.nodes. Bind it here to
				// the same learning row so the live cooldown check sees the rest
				// without creating a second row.
				a.nodes[name] = state
				a.ensureNodeControlLocked(name, now)
			}
		}
	} else if state.identity == "" && identity != "" {
		// ADOPT (#306 P2-12 review): this live row was created identity-less, but
		// the identity is known now. Merge it into the durable learning row so its
		// live debt is not stranded in a memory-only orphan that a restart drops.
		state = a.adoptCooledOrphanLocked(name, identity, state, now)
		if state == nil {
			return
		}
	}
	state.lastObservedAt = now
	// SWITCH-SCORE: only a real switch away extends the next rest, so a
	// chronic offender spends longer out of the pool than a node that failed
	// once. A penalty (slow landing, slow settle) cools the node without
	// adding debt, or the same failure would be counted three times.
	if switched {
		// SATURATE: restore caps the debt at vaneLearningMaximumCounter, so the
		// live increment must stop there too — cap+1 would be persisted and the
		// next restore would drop the node's whole counter group as corrupt
		// (#304).
		state.switchAway = vaneSaturatingAddInt(state.switchAway, 1)
	}
	base := until.Sub(now)
	if base > 0 && switched {
		extra := state.switchAway / 2
		if extra > 3 {
			extra = 3
		}
		if extended := now.Add(base + time.Duration(extra)*base); extended.After(until) {
			until = extended
		}
	}
	if until.After(state.cooldown) {
		state.cooldown = until
	}
	// PERSIST (#306 P2-12 review): the debt and the learning row's LastSeen
	// changed; schedule a save so a restart sees the cooled verdict. Caller
	// holds a.mu and a.learning.mu.
	a.learning.markDirtyLocked(now)
}

// adoptCooledOrphanLocked merges a memory-only cooled row into the durable
// learning row for a now-known identity (#306 P2-12 review). The live row's
// debt and cooldown are what cooling itself earned, so they migrate; the decay
// metric layers are re-learned from live traffic and are left to the durable
// row. maxRate, totals and the other latency/total fields are deliberately not
// migrated either: they are the durable row's own evidence and the orphan
// never carried them. Callers hold a.mu and a.learning.mu.
func (a *Vane) adoptCooledOrphanLocked(name, identity string, orphan *vaneNodeState, now time.Time) *vaneNodeState {
	if orphan == nil {
		return nil
	}
	key := vaneLearningNodeKey(name, identity)
	durable := a.learning.nodes[key]
	if durable == nil {
		epoch := a.learning.nodeEpochs[key]
		if epoch == 0 {
			epoch = 1
			a.learning.nodeEpochs[key] = epoch
		}
		durable = &vaneNodeState{name: name, identity: identity, epoch: epoch}
		a.learning.nodes[key] = durable
	}
	// AGE (#311 review blocker): the durable target row may be an old row whose
	// debt already expired by the 7-day window. Age it before merging the fresh
	// orphan's debt, or the old strikes are resurrected and stack on top of it.
	if !vaneFreshness(durable.lastObservedAt, now) {
		durable.switchAway = 0
	}
	if orphan.switchAway > durable.switchAway {
		durable.switchAway = orphan.switchAway
	}
	if orphan.cooldown.After(durable.cooldown) {
		durable.cooldown = orphan.cooldown
	}
	if orphan.countersAt.After(durable.countersAt) {
		durable.successCount, durable.failureCount, durable.countersAt = orphan.successCount, orphan.failureCount, orphan.countersAt
	}
	if orphan.cumulAt.After(durable.cumulAt) {
		durable.cumulSent, durable.cumulRetrans, durable.cumulAt = orphan.cumulSent, orphan.cumulRetrans, orphan.cumulAt
	}
	if orphan.lastObservedAt.After(durable.lastObservedAt) {
		durable.lastObservedAt = orphan.lastObservedAt
	}
	durable.name = name
	durable.identity = identity
	a.nodes[name] = durable
	a.ensureNodeControlLocked(name, now)
	return durable
}

// learningNodeIdentityByNameLocked returns the most recently observed durable
// identity recorded under a display name, preferring the lexicographically
// smaller identity on equal timestamps so the choice is deterministic. Callers
// hold a.mu and a.learning.mu.
func (a *Vane) learningNodeIdentityByNameLocked(name string) string {
	identity := ""
	var newest time.Time
	for _, candidate := range a.learning.nodes {
		if candidate == nil || candidate.name != name || candidate.identity == "" {
			continue
		}
		if identity == "" || candidate.lastObservedAt.After(newest) ||
			(candidate.lastObservedAt.Equal(newest) && candidate.identity < identity) {
			identity, newest = candidate.identity, candidate.lastObservedAt
		}
	}
	return identity
}

// penalizeSlowLanding cools down a node we just switched onto but which is
// already tripping the low-window counter. VERIFY: a capability probe can be
// wildly optimistic (a free node once probed at 18Mbps yet delivered only
// 4Mbps of real video), so a bad landing is judged on real bytes. The penalty
// lands on the node, not on the target, because the node is what failed.
func (a *Vane) penalizeSlowLanding(targetKey vaneFlowKey, candidate string, now time.Time, reason string, bps float64, lowWindows int) {
	a.mu.Lock()
	// RELOAD-FENCE: the cooldown below lands on the node state the reload
	// successor reads, so it needs the learning lock and a live group.
	a.learning.mu.Lock()
	if !a.sharedStateWritableLocked() {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	ledger, ok := a.ledger[targetKey]
	if !ok || ledger.verifyNode != candidate || now.Sub(ledger.verifyAt) > vaneVerifyPenaltyWindow {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	if a.nodeCoolingLocked(candidate, now) {
		a.learning.mu.Unlock()
		a.mu.Unlock()
		return
	}
	a.coolNodeLocked(candidate, now.Add(vaneVerifyPenaltyCooldown), false)
	a.learning.mu.Unlock()
	a.mu.Unlock()
	a.diagnostics.record(vaneDiagnosticRecord{
		kind:       "verify-penalty",
		target:     targetKey.target,
		port:       targetKey.port,
		to:         candidate,
		reason:     reason,
		bps:        bps,
		lowWindows: lowWindows,
	})
}

type vaneLockedProxyProvider interface {
	ProxiesWithLock() ([]C.Proxy, func())
}

func (a *Vane) lockVaneIdentities(expected map[string]string) (func(), bool) {
	providers := append([]P.ProxyProvider(nil), a.providers...)
	sort.SliceStable(providers, func(i, j int) bool { return providers[i].Name() < providers[j].Name() })
	releases := make([]func(), 0, len(providers))
	found := make(map[string]bool, len(expected))
	releaseAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	lastProvider := ""
	for _, provider := range providers {
		if provider.Name() == lastProvider {
			continue
		}
		lastProvider = provider.Name()
		lockable, ok := provider.(vaneLockedProxyProvider)
		if !ok {
			releaseAll()
			return func() {}, false
		}
		proxies, release := lockable.ProxiesWithLock()
		releases = append(releases, release)
		for _, proxy := range proxies {
			if identity, wanted := expected[proxy.Name()]; wanted && vaneProxyPersistentIdentity(proxy) == identity {
				found[proxy.Name()] = true
			}
		}
	}
	for name := range expected {
		if !found[name] {
			releaseAll()
			return func() {}, false
		}
	}
	return releaseAll, true
}

func (a *Vane) vaneIdentityCurrent(name, identity string, nodeEpoch uint64) bool {
	if identity == "" {
		return true
	}
	release, current := a.lockVaneIdentities(map[string]string{name: identity})
	if !current {
		return false
	}
	defer release()
	a.mu.Lock()
	a.learning.mu.Lock()
	state := a.nodes[name]
	stateCurrent := state != nil && state.identity == identity && state.epoch == nodeEpoch
	a.learning.mu.Unlock()
	a.mu.Unlock()
	return stateCurrent
}

func (a *Vane) prepareReconnectDetailed(targetKey vaneFlowKey, target string, port uint16, current string, currentBPS float64, metadata ...*C.Metadata) (vaneReconnectPlan, string) {
	return a.prepareReconnectForNodeDetailed(targetKey, target, port, current, "", 0, currentBPS, metadata...)
}

func (a *Vane) prepareReconnectForNodeDetailed(targetKey vaneFlowKey, target string, port uint16, current, identity string, nodeEpoch uint64, currentBPS float64, metadata ...*C.Metadata) (vaneReconnectPlan, string) {
	return a.prepareReconnectForNodeDetailedSkipCooldown(targetKey, target, port, current, identity, nodeEpoch, currentBPS, false, metadata...)
}

// prepareReconnectForNodeDetailedSkipCooldown is the §E valve and starving
// entry: the re-run must bypass the observation window the original commit
// armed (the flag rides the plan so both commit checks honor it too). The
// switch budget is not bypassed.
func (a *Vane) prepareReconnectForNodeDetailedSkipCooldown(targetKey vaneFlowKey, target string, port uint16, current, identity string, nodeEpoch uint64, currentBPS float64, skipReconnectCooldown bool, metadata ...*C.Metadata) (vaneReconnectPlan, string) {
	var requestMeta *C.Metadata
	if len(metadata) > 0 {
		requestMeta = metadata[0]
	}
	proxies := a.GetProxies(false)
	health := make([]vaneFlowHealth, 0, len(proxies))
	for _, proxy := range proxies {
		health = append(health, vaneFlowHealth{
			proxy: proxy,
			alive: proxy.AliveForTestUrl(a.testURL),
			delay: proxy.LastDelayForTestUrl(a.testURL),
		})
	}
	if identity != "" {
		release, current := a.lockVaneIdentities(map[string]string{current: identity})
		if !current {
			return vaneReconnectPlan{}, "stale-node-identity"
		}
		defer release()
	}
	now := a.clock.Now()
	// CHAIN-01: capability evidence is read before a.mu; no path may hold
	// racingRuntime.mu together with a.mu (see snapshotFreshCapabilities).
	capSnapshot := a.snapshotFreshCapabilities(now)
	defer releaseVaneFreshCapabilities(capSnapshot)
	// RESCUE: demand is the bar the *current* flow has to clear, never the bar
	// a rescue challenger has to clear. A 1 bps flow must be allowed to move to
	// any node that beats the slow line by the challenger ratio.
	requiredBPS := currentBPS * a.flow.challengerRatio
	improvementBar := a.reconnectFloorLocked()
	if requiredBPS > improvementBar {
		improvementBar = requiredBPS
	}

	a.mu.Lock()
	a.learning.mu.Lock()
	defer func() {
		a.learning.mu.Unlock()
		a.mu.Unlock()
	}()
	if identity != "" {
		state := a.nodes[current]
		if state == nil || state.identity != identity || state.epoch != nodeEpoch {
			return vaneReconnectPlan{}, "stale-node-identity"
		}
	}
	a.pruneFlowStateLocked(now)
	// WEAK-HANDOFF-DEBT: materialize any deferred weak-handoff debt (the
	// prune above may have just recorded one) before ranking challengers,
	// or prepare could re-select the unrested old node until the next pick
	// or watchdog tick applied it. Live only: observe mode never steers.
	if a.switchMode == vaneSwitchLive {
		a.applyWeakHandoffDebtsLocked()
	}
	// §E: the valve's re-run carries its own skip flag — the observation window
	// it would hit was armed by the very commit being re-evaluated.
	// SWITCH-LEDGER: throttle and budget are the only target-wide gates left.
	// LEDGER-BUDGET: the skip flag only lifts the observation window; the
	// budget still applies to valve and starving plans.
	if reason := a.ledgerThrottleReasonLocked(targetKey, budgetKeyForTarget(target, port), currentBPS < vaneStarvingBPS, skipReconnectCooldown || currentBPS < vaneStarvingBPS, now); reason != "" {
		return vaneReconnectPlan{}, reason
	}

	// BASELINE-COOLDOWN-001: the progressive target backoff gates the baseline
	// path too — a challenger parked by a failed handoff for this target must
	// not come back through the baseline snapshot.
	stateKey := a.flowStateKeyForTarget(target, port)

	// HASH-PIN: a pinned scope has one exit; switching this flow away from
	// the pinned node is undone by the next pick. Refuse before spending
	// budget, cooling the node, or arming a hint. The commit paths re-check
	// the same condition for plans built elsewhere (the race path never
	// calls prepare).
	if a.hashPinnedCurrentLocked(target, port, current, proxies, requestMeta, now) {
		return vaneReconnectPlan{}, "hash-pinned"
	}

	candidates := make([]vaneChallenger, 0, len(health))
	scoring := vaneScoringForLow(a.flow.lowThroughputBPS)
	sawEvidenceFiltered := false
	// CENSUS: capFallback must be pick's verdict over pick's whole pool, not
	// over the evidence-admitted subset built below (#306 P2-1). vaneCapPoolFor
	// shares pick's exact health/transport rule, so the two cannot disagree.
	capPool := a.vaneCapPoolForLocked(proxies, vaneTransportTCP, now)
	for _, item := range health {
		proxy := item.proxy
		if proxy.Name() == current || !item.alive {
			continue
		}
		challengerIdentity := vaneProxyPersistentIdentity(proxy)
		if a.nodeCoolingForIdentityLocked(proxy.Name(), challengerIdentity, now) {
			continue
		}
		// Same lease shape (name + identity + epoch) the failure records are
		// keyed by, built the way the racing snapshot builds its lookup lease.
		member := a.memberLeaseLocked(proxy.Name(), challengerIdentity)
		if member.epoch == 0 {
			if epoch := a.learning.nodeEpochs[vaneLearningNodeKey(member.name, member.identity)]; epoch != 0 {
				member.epoch = epoch
			}
		}
		if _, blocked := a.targetMemberBlockedLocked(stateKey, member, now); blocked {
			continue
		}
		dialKey := vaneCooldownKey{transport: vaneTransportTCP, target: target, port: port, candidate: proxy.Name(), identity: challengerIdentity}
		if a.cooldownUntilLocked(dialKey, now, false).After(now) {
			continue
		}

		// SNAPSHOT: the identity-checked lookup pick uses (learning fallback,
		// stateTTL and future-stamp validation included). A bare
		// a.nodes[proxy.Name()] reused a same-name state bound to a different
		// identity after a provider rebind and never saw learning-only nodes.
		snapshot := a.vaneSnapshotForLocked(proxy.Name(), challengerIdentity, now)
		// IDENTITY: the throughput row is name-keyed and can outlive a rebind;
		// reading it by name handed the new endpoint the old one's knownGood
		// promotion (the same gap the snapshot read above closes for metrics).
		recent := a.nodeControlThroughputLocked(proxy.Name(), challengerIdentity)
		throughputBPS := 0.0
		knownGood := false
		freshThroughput := recent.bitsPerSecond > 0 && !recent.observedAt.IsZero() && now.Sub(recent.observedAt) <= vaneEvidenceMaxAge
		if freshThroughput {
			throughputBPS = recent.bitsPerSecond
			knownGood = throughputBPS >= a.flow.lowThroughputBPS && throughputBPS >= a.flow.demandBPS && throughputBPS >= currentBPS*a.flow.challengerRatio
			if state := a.vaneNodeStateLocked(proxy.Name(), challengerIdentity, now, false); state != nil {
				if rate, ok := state.cumulLossRate(now); ok && rate > vaneDefaultHighLossRate {
					// B.3: a node that keeps retransmitting on a long horizon is
					// not a knownGood candidate however fast one probe looked.
					// Its capability probe still counts, just below this tier.
					knownGood = false
				}
			}
		}
		// CHAIN-01: real traffic first, capability cache only when there is no
		// fresh real-traffic sample. A candidate below the close bar is not a
		// valid reason to break the current flow. A never-selected candidate
		// has no node state, so its lease epoch is 0; try both the computed
		// lease and its zero-epoch form, because a probe that never selected
		// the challenger wrote its record under epoch 0.
		// §B: target-scoped real traffic outranks both node tiers, as at commit.
		// DEGRADED-EXCLUDE: a fresh degraded target record ("fast but bad for
		// this target") is a veto, not a fall-through to node evidence. Every
		// commit gate (checkChallengerEvidenceLocked, the §L branch,
		// commitTargetHandoff) rejects it, so admitting it here re-picked the
		// same doomed challenger each window and a qualified one never got its
		// turn until the record aged out.
		bestEvidence := 0.0
		targetBPS, targetFresh, targetDegraded := a.targetEvidenceLocked(stateKey, member, now)
		if targetFresh && targetDegraded {
			sawEvidenceFiltered = true
			continue
		}
		// TARGET-GUARDS: the loss and stall records the race uses to filter
		// and park challengers bind the baseline too, otherwise a knownGood
		// pick committed straight onto a node the race would never choose for
		// this target. Same lock (a.mu, held above) and same key as
		// targetMemberBlockedLocked. A skipped candidate leaves the plan, so
		// the flow falls through to scheduleRace — where a frequent staller is
		// only parked and the all-cooling fallback can still pick it — and the
		// small-flow rescue, which ranks this same plan, cannot pick it either.
		if guard, ok := a.targetFailures[vaneTargetFailureKey{target: stateKey, member: member}]; ok {
			if guard.stallFrequent(now) {
				sawEvidenceFiltered = true
				continue
			}
			// A lossy member stays admissible only on fresh, non-degraded
			// real traffic for this target: that traffic already cleared the
			// bar under the measured loss. Node-level throughput and
			// capability probes say nothing about this path's retransmits.
			if guard.lossDegraded(now) && !targetFresh {
				sawEvidenceFiltered = true
				continue
			}
		}
		if targetFresh {
			bestEvidence = targetBPS
		} else if freshThroughput {
			bestEvidence = recent.bitsPerSecond
		} else if capRec, ok := capSnapshot[member]; ok && !capRec.demoted {
			bestEvidence = capRec.bps
		} else if _, exactDemoted := capSnapshot[member]; !exactDemoted {
			zeroEpoch := member
			zeroEpoch.epoch = 0
			if capRec, ok := capSnapshot[zeroEpoch]; ok && !capRec.demoted {
				bestEvidence = capRec.bps
			}
		}
		if bestEvidence < improvementBar {
			sawEvidenceFiltered = true
			continue
		}
		if !knownGood && item.delay == 0 {
			continue
		}
		candidates = append(candidates, vaneChallenger{
			proxy:         proxy,
			knownGood:     knownGood,
			throughputBPS: throughputBPS,
			scoreMicros:   scoreVaneMetricsPartsWith(scoring, snapshot).total,
			delay:         item.delay,
			evidenceBPS:   bestEvidence,
			hardCapped:    vaneLatencyHardCapped(snapshot),
		})
	}
	// LATENCY-CAP: pick refuses a node whose RTT EMA exceeds the hard cap,
	// but prepare never checked it — a capped challenger could be selected and
	// committed (cool the current node, spend budget, arm a hint) only for the
	// next pick to reject the hint. Filter capped candidates out of the pool.
	// capFallback is pick's verdict over pick's pool (census above): the old
	// "no uncapped challenger left after evidence admission" read disagreed
	// with pick and committed a hint pick then refused (#306 P2-1). It rides
	// the plan so commit does not re-reject a challenger the fallback waived.
	capFallback := capPool.fallback()
	if !capFallback {
		uncapped := candidates[:0]
		for _, candidate := range candidates {
			if !candidate.hardCapped {
				uncapped = append(uncapped, candidate)
			}
		}
		candidates = uncapped
	}
	if len(candidates) == 0 {
		if sawEvidenceFiltered {
			vaneLogAsync(false, fmt.Sprintf("Vane: suppress reconnect target=%s:%d node=%s reason=no-evidence-candidate", target, port, current))
			return vaneReconnectPlan{}, "no-evidence-candidate"
		}
		vaneLogAsync(false, fmt.Sprintf("Vane: suppress reconnect target=%s:%d node=%s reason=no-challenger", target, port, current))
		return vaneReconnectPlan{}, "no-challenger"
	}

	sort.Slice(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if left.knownGood != right.knownGood {
			return left.knownGood
		}
		if left.knownGood {
			if left.scoreMicros != right.scoreMicros {
				return left.scoreMicros > right.scoreMicros
			}
			if left.throughputBPS != right.throughputBPS {
				return left.throughputBPS > right.throughputBPS
			}
		}
		// §C: among candidates of the same knownGood class, higher admitted
		// evidence wins before delay. For knownGood pairs this is a no-op
		// (evidenceBPS == throughputBPS, already compared above); it ranks
		// capability/target-admitted candidates by what admitted them.
		if left.evidenceBPS != right.evidenceBPS {
			return left.evidenceBPS > right.evidenceBPS
		}
		if left.delay != right.delay {
			return left.delay < right.delay
		}
		return left.proxy.Name() < right.proxy.Name()
	})

	return vaneReconnectPlan{
		targetKey:          targetKey,
		target:             target,
		port:               port,
		current:            current,
		identity:           identity,
		nodeEpoch:          nodeEpoch,
		challenger:         candidates[0].proxy.Name(),
		challengerIdentity: vaneProxyPersistentIdentity(candidates[0].proxy),
		challengerEpoch: func() uint64 {
			if state := a.nodes[candidates[0].proxy.Name()]; state != nil && state.identity == vaneProxyPersistentIdentity(candidates[0].proxy) {
				return state.epoch
			}
			return a.learning.nodeEpochs[vaneLearningNodeKey(candidates[0].proxy.Name(), vaneProxyPersistentIdentity(candidates[0].proxy))]
		}(),
		targetStateKey: stateKey,
		generation:     a.learningGeneration,
		knownGood:      candidates[0].knownGood,
		currentBPS:     currentBPS,
		preparedAt:     now,
		// §E: valve-triggered plans carry the skip so both commit checks and
		// the execution-time recovery recheck honor it.
		skipReconnectCooldown: skipReconnectCooldown,
		capFallback:           capFallback,
		metadata:              requestMeta,
	}, ""
}

func (a *Vane) commitReconnect(plan vaneReconnectPlan) bool {
	return a.commitReconnectDetailed(plan) == ""
}

func (a *Vane) commitReconnectDetailed(plan vaneReconnectPlan) string {
	memberHealthy := false
	var challengerProxy C.Proxy
	proxies := a.GetProxies(false)
	for _, proxy := range proxies {
		if proxy.Name() == plan.challenger && proxy.AliveForTestUrl(a.testURL) &&
			(plan.challengerIdentity == "" || vaneProxyPersistentIdentity(proxy) == plan.challengerIdentity) {
			memberHealthy = true
			challengerProxy = proxy
		}
	}
	if !memberHealthy {
		return "challenger-unhealthy"
	}
	if plan.identity != "" {
		release, current := a.lockVaneIdentities(map[string]string{
			plan.current:    plan.identity,
			plan.challenger: plan.challengerIdentity,
		})
		if !current {
			return "stale-node-identity"
		}
		defer release()
	}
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
	// RELOAD-FENCE: a group whose learning generation was superseded must not
	// cool the shared node state or arm a hint for a pool it no longer owns.
	if !a.sharedStateWritableLocked() {
		return "stale-generation"
	}
	if plan.identity != "" {
		state := a.nodes[plan.current]
		if state == nil || state.identity != plan.identity || state.epoch != plan.nodeEpoch {
			return "stale-node-identity"
		}
	}
	a.pruneFlowStateLocked(now)
	if plan.expectedHandoff != nil && a.claimedHandoffLocked(plan.expectedHandoff, now) == nil {
		return "stale-handoff"
	}
	// HASH-PIN: same refusal as commitTargetHandoff — a pinned scope keeps
	// its one exit, and the baseline commit must not move it either.
	if a.hashPinnedCurrentLocked(plan.target, plan.port, plan.current, proxies, plan.metadata, now) {
		return "hash-pinned"
	}
	// LATENCY-CAP: prepare waives the cap only for a fully capped pool
	// (capFallback). Otherwise the challenger must still be under the cap at
	// commit time: a fresh RTT EMA above it is refused before any cooldown,
	// budget spend or hint write.
	if !plan.capFallback && vaneLatencyHardCapped(a.vaneSnapshotForLocked(plan.challenger, plan.challengerIdentity, now)) {
		return "challenger-latency-capped"
	}
	if now.Sub(plan.preparedAt) > a.flow.hintTTL {
		return "plan-expired"
	}
	// LEDGER-BUDGET: the skip flag lifts the observation window only.
	if reason := a.ledgerThrottleReasonLocked(plan.targetKey, budgetKeyForTarget(plan.target, plan.port), plan.currentBPS < vaneStarvingBPS, plan.skipReconnectCooldown || plan.currentBPS < vaneStarvingBPS, now); reason != "" {
		return reason
	}
	dialKey := vaneCooldownKey{transport: vaneTransportTCP, target: plan.target, port: plan.port, candidate: plan.challenger, identity: plan.challengerIdentity}
	if a.cooldownUntilLocked(dialKey, now, false).After(now) {
		return "candidate-cooldown"
	}
	// BASELINE-COOLDOWN-001: re-check the progressive target block at commit
	// time — the challenger may have entered its backoff window between
	// prepare and commit. Same lease shape (name + identity + epoch) the
	// failure records are keyed by, with the freshest epoch for this identity.
	challengerEpoch := plan.challengerEpoch
	if state := a.nodes[plan.challenger]; state != nil && state.identity == plan.challengerIdentity {
		challengerEpoch = state.epoch
	}
	if _, blocked := a.targetMemberBlockedLocked(plan.targetStateKey, vaneMemberLease{
		name: plan.challenger, identity: plan.challengerIdentity, epoch: challengerEpoch,
	}, now); blocked {
		return "candidate-blocked"
	}
	if a.nodeCoolingForIdentityLocked(plan.challenger, plan.challengerIdentity, now) {
		return "challenger-slow-cooldown"
	}
	// CHAIN-08: a plan admitted on fresh throughput must still have fresh
	// evidence at commit. The old check silently skipped when nodeControls was
	// missing (for example after a reload replaced the same-named node).
	// IDENTITY: read the row for this incarnation only — after a rebind the
	// previous endpoint's sample must not admit the new one.
	recent := a.nodeControlThroughputLocked(plan.challenger, plan.challengerIdentity)
	if plan.knownGood && (recent.bitsPerSecond <= 0 || recent.observedAt.IsZero() ||
		now.Sub(recent.observedAt) > vaneEvidenceMaxAge) {
		return "challenger-no-evidence"
	}
	// CHAIN-04: re-check the same admission lines at commit, including demand
	// for plans that were admitted on throughput.
	if recent.bitsPerSecond > 0 && !recent.observedAt.IsZero() &&
		now.Sub(recent.observedAt) <= vaneEvidenceMaxAge &&
		(recent.bitsPerSecond < a.flow.lowThroughputBPS ||
			recent.bitsPerSecond < plan.currentBPS*a.flow.challengerRatio) {
		// §L exemption: a fresh target-tier measurement at or above the bar is
		// the authority (target > node), and checkChallengerEvidenceLocked
		// below would accept the plan through that tier. Vetoing here would
		// let the node-level signal override the more specific one — with a
		// configured low-throughput-bps above the node sample, that inversion
		// would kill exactly the plans §B admits on target evidence alone.
		to := vaneMemberLease{name: plan.challenger, identity: plan.challengerIdentity, epoch: plan.challengerEpoch}
		// RESCUE: the bar is "clearly better than the current flow", not
		// "reaches demand". demand decides whether the current flow is good
		// enough; once it is not, a challenger that clears the slow line and
		// the ratio rescues the user even if it cannot reach demand.
		bar := a.reconnectFloorLocked()
		if required := plan.currentBPS * a.flow.challengerRatio; required > bar {
			bar = required
		}
		if targetBPS, targetFresh, degraded := a.targetEvidenceLocked(plan.targetStateKey, to, now); !(targetFresh && !degraded && targetBPS >= bar) {
			return "challenger-evidence-degraded"
		}
	}
	// CHAIN-01: the challenger must still have fresh evidence above the close
	// bar when the close happens, across all evidence tiers. This also covers
	// the prepare->commit expiry window for non-knownGood (capability) plans.
	if reason := a.checkChallengerEvidenceLocked(plan, capSnapshot, now); reason != "" {
		return reason
	}
	// SWITCH-AWAY: the node we leave is not a candidate for five minutes on
	// every target, which is what makes A->B->A impossible.
	a.coolNodeLocked(plan.current, now.Add(vaneSwitchAwayCooldown), true)
	handoff := a.diagnostics.recordReconnectCommit(vaneDiagnosticRecord{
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
	challengerState := a.ensureProxyNodeLocked(challengerProxy, now)
	if old := a.hints[plan.targetKey].handoff; old != nil {
		a.discardHandoffLocked(old, "hint-replaced")
	}
	if handoff != nil {
		handoff.targetKey = plan.targetStateKey
		handoff.baseline = true
		handoff.fromLease = a.memberLeaseLocked(plan.current, a.nodeIdentities[plan.current])
		handoff.toLease = vaneMemberLease{name: plan.challenger, identity: challengerState.identity, epoch: challengerState.epoch}
		a.registerHandoffLocked(handoff, now.Add(vaneHandoffTTL), false)
	}
	// A baseline handoff is claimed by the same buffered reconnect as a
	// target-scoped one, so it gets the same lease lifetime; a plain hint
	// (no token) keeps the short hint TTL.
	hintTTL := a.flow.hintTTL
	if handoff != nil {
		hintTTL = vaneHandoffTTL
	}
	a.hints[plan.targetKey] = vaneHint{
		candidate: plan.challenger,
		identity:  plan.challengerIdentity,
		expiresAt: now.Add(hintTTL),
		handoff:   handoff,
	}
	a.noteSwitchLocked(plan.targetKey, budgetKeyForTarget(plan.target, plan.port), plan.challenger, now)
	// A baseline commit may have replaced a prior handoff hint above, recording
	// the old node's deferred weak-handoff debt; materialize it now.
	a.applyWeakHandoffDebtsLocked()
	return ""
}

// checkChallengerEvidenceLocked reports "" when the challenger still has fresh
// evidence above the CHAIN-01 close bar, or the rejection reason. Caller holds
// a.mu (+ learning.mu); caps was snapshotted before any lock (see
// snapshotFreshCapabilities). Tiers, priority-ordered: fresh target-level real
// traffic first (most specific direct measurement), then fresh node-level real
// traffic, capability cache only when there is no fresh real traffic at all.
// The target tier is REQUIRED: a target-evidence race winner never writes the
// capability cache (runReconnectRace returns early), so without this tier commit
// would veto a legitimate winner. The bar mirrors RACE-01's required
// (max(currentBPS x challengerRatio, the 5 Mbps slow line)): demand is
// deliberately absent — it gates the current flow, not its rescue. KnownGood
// plans are NOT exempt:
// the target tier can still veto them (deliberate target-level strictness).
func (a *Vane) checkChallengerEvidenceLocked(plan vaneReconnectPlan, caps map[vaneMemberLease]vaneFreshCapability, now time.Time) string {
	lease := vaneMemberLease{name: plan.challenger, identity: plan.challengerIdentity, epoch: plan.challengerEpoch}
	best := 0.0
	if plan.targetStateKey.targetScope != "" {
		if bps, fresh, degraded := a.targetEvidenceLocked(plan.targetStateKey, lease, now); fresh && degraded {
			// A target-scoped "bad for this target" record outranks every
			// generic tier below it; do not fall through to node evidence.
			return "challenger-evidence-degraded"
		} else if fresh {
			best = bps
		}
	}
	if best <= 0 {
		// IDENTITY: only this incarnation's own sample counts; a same-name
		// rebind must not inherit the previous endpoint's throughput.
		if recent := a.nodeControlThroughputLocked(plan.challenger, plan.challengerIdentity); recent.bitsPerSecond > 0 &&
			!recent.observedAt.IsZero() && now.Sub(recent.observedAt) <= vaneEvidenceMaxAge {
			best = recent.bitsPerSecond
		}
	}
	if best <= 0 {
		if capRec, ok := caps[lease]; ok {
			if !capRec.demoted {
				best = capRec.bps
			}
		} else {
			// A never-selected challenger has no node state, so its plan may
			// carry a zero epoch while the probe wrote its record under epoch 0.
			zeroEpoch := lease
			zeroEpoch.epoch = 0
			if capRec, ok := caps[zeroEpoch]; ok && !capRec.demoted {
				best = capRec.bps
			}
		}
	}
	if best <= 0 {
		return "challenger-no-evidence"
	}
	// RESCUE: demand is not a floor for the challenger. A starving flow is
	// rescued by any challenger that clears the slow line and the ratio; the
	// old demand floor kept a dead flow alive because no candidate could
	// reach a bar that only the dead flow's own demand defined.
	bar := a.reconnectFloorLocked()
	requiredBPS := plan.currentBPS * a.flow.challengerRatio
	if requiredBPS > bar {
		bar = requiredBPS
	}
	if best < bar {
		return "challenger-evidence-degraded"
	}
	return ""
}

func (a *Vane) targetScopeKey(target string, port uint16) vaneFlowKey {
	host := normalizeVaneTarget(target)
	for _, domain := range a.flow.domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return vaneFlowKey{target: vaneScopeDomainSuffixPrefix + domain, port: port}
		}
	}
	// Match metadata is built lazily: plain-domain and GEOSITE scopes never
	// need it, and most picks resolve before the family-rule fallback.
	var metadata *C.Metadata
	// Round8 item 3: RULE-SET entries are checked after plain domains, and a
	// hit scopes by the provider name — "scope is what the config names", so
	// one provider per service or one provider for all streaming is the
	// user's choice.
	for _, name := range a.flow.ruleSets {
		provider, ok := tunnel.RuleProviderByName(name)
		if !ok {
			continue
		}
		if metadata == nil {
			metadata = vaneScopeMetadata(host, target)
		}
		if provider.Match(metadata, C.RuleMatchHelper{}) {
			return vaneFlowKey{target: vaneScopeRuleSetPrefix + name, port: port}
		}
	}
	// Round8.5: GEOSITE entries resolve against the shared GeoSite database —
	// no extra download — and scope by the category name. Fail-closed like
	// every geodata path: a missing database is "no match", never an error.
	for _, category := range a.flow.geoSites {
		if vaneGeoRuleLoadSuppressed(vaneRuleGeoSite, category) {
			continue
		}
		matcher, err := geodata.LoadGeoSiteMatcher(category)
		if err != nil {
			noteVaneGeoRuleLoadFailure(vaneRuleGeoSite, category)
			continue
		}
		if matcher.ApplyDomain(host) {
			return vaneFlowKey{target: vaneScopeGeoSitePrefix + category, port: port}
		}
	}
	// A flow that matches a family rule resolves to that family as its scope;
	// rule that carries a target identity is gate-eligible with that identity
	// as the scope, so the rule set only needs to be named once (in
	// families) and reconnect-domains can stay empty. The match is
	// re-run against the host alone so the scope is a pure function of
	// (target, port) and agrees at every call site; the gate lists above keep
	// precedence, so existing configs behave exactly as before. Rules without
	// a target identity (NETWORK, DST-PORT, ...) yield no scope and fall
	// through to the empty key below.
	if len(a.rules) > 0 {
		if metadata == nil {
			metadata = vaneScopeMetadata(host, target)
		}
		if rule, ok := matchVaneFamilyRule(metadata, a.rules); ok && rule.scope() != "" {
			if scope := rule.scope(); scope != "" {
				return vaneFlowKey{target: scope, port: port}
			}
		}
	}
	return vaneFlowKey{port: port}
}

// vaneScopeMetadata builds the synthetic metadata family matching runs on.
// IP targets carry no domain, so every family match would run on an empty
// host and yield an empty scope. Fill DstIP when the target parses as one:
// GEOIP family rules (and IP-CIDR rules inside providers) then see the
// address, giving IP-only services like Telegram MTProto the same family
// memory domain flows get. Only IP-shaped targets reach ParseAddr — a
// hostname containing letters or hyphens can never parse, and paying the
// parse (plus its error allocation) per scope resolution was pure waste.
func vaneScopeMetadata(host, target string) *C.Metadata {
	metadata := &C.Metadata{Host: host}
	if vaneTargetMayBeIP(target) {
		if addr, err := netip.ParseAddr(target); err == nil {
			metadata.DstIP = addr
		}
	}
	return metadata
}

func vaneTargetMayBeIP(target string) bool {
	if strings.Contains(target, ":") {
		return true // IPv6 (possibly zoned); hostnames never contain a colon
	}
	hasDigit := false
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if c != '.' {
			return false
		}
	}
	return hasDigit
}

func normalizeVaneTarget(target string) string {
	normalized, valid := normalizeVaneDomain(target)
	if !valid {
		return ""
	}
	return normalized
}

func (a *Vane) takeHintLocked(target string, port uint16, candidates []vaneRankedProxy, allowCapped bool, now time.Time, claimHandoff bool) (C.Proxy, *vaneHandoffToken) {
	if target == "" {
		return nil, nil
	}
	// HINT-KEY: read with the key the commit wrote (the flow's targetKey). The
	// old family-only key was empty for every other host, so a baseline or
	// valve commit there closed the flow, cooled the node and spent budget,
	// yet the reconnect never saw the challenger or claimed its handoff.
	key := a.flowKeyForTarget(target, port)
	a.pruneHandoffsLocked(now)
	hint, ok := a.hints[key]
	if !ok {
		return nil, nil
	}
	if !hint.expiresAt.After(now) {
		delete(a.hints, key)
		return nil, nil
	}
	for i := range candidates {
		candidate := &candidates[i]
		if candidate.name != hint.candidate ||
			(hint.identity != "" && candidate.identity != hint.identity) {
			continue
		}
		if !a.selectionCandidateUsableLocked(candidate, vaneTransportTCP, target, port, now, allowCapped, true) {
			return nil, nil
		}
		var handoff *vaneHandoffToken
		if claimHandoff && hint.handoff != nil &&
			hint.handoff.target == normalizeVaneTarget(target) &&
			hint.handoff.port == port && hint.handoff.to == candidate.name &&
			a.claimHandoffLocked(hint.handoff, now) {
			handoff = hint.handoff
		}
		return candidate.proxy, handoff
	}
	return nil, nil
}

func (a *Vane) flowCooldownUntilLocked(target string, port uint16, candidate string, now time.Time) time.Time {
	return a.cooldownUntilLockedWithCleanup(target, port, candidate, "", now, true)
}

// cooldownUntilLockedWithCleanup reports the node's own cooldown. NODE-COOLDOWN:
// the failing unit is the node, so its cooldown applies to every target.
func (a *Vane) cooldownUntilLockedWithCleanup(target string, port uint16, candidate, identity string, now time.Time, cleanup bool) time.Time {
	_ = target
	_ = port
	_ = cleanup
	state := a.nodes[candidate]
	if state == nil || !state.cooldown.After(now) {
		return time.Time{}
	}
	if identity != "" && state.identity != "" && state.identity != identity {
		return time.Time{}
	}
	return state.cooldown
}

func (a *Vane) flowCandidateCoolingLocked(candidate string, now time.Time) bool {
	return a.candidateCoolingLockedWithCleanup(candidate, "", now, true)
}

func (a *Vane) candidateCoolingLockedWithCleanup(candidate, identity string, now time.Time, cleanup bool) bool {
	_ = cleanup
	state := a.nodes[candidate]
	if state == nil || !state.cooldown.After(now) {
		return false
	}
	return identity == "" || state.identity == "" || state.identity == identity
}

func (a *Vane) pruneFlowStateLocked(now time.Time) {
	a.pruneHandoffsLocked(now)
	for key, hint := range a.hints {
		if !hint.expiresAt.After(now) {
			a.discardHandoffLocked(hint.handoff, "hint-expired")
			delete(a.hints, key)
		}
	}
	// SWITCH-LEDGER: the per-bucket record holds the observation window and the
	// landing marker; the per-host quota lives in a.budget. Each map is pruned by
	// its own liveness so neither grows without bound.
	_, budgetWindow := a.ledgerBudgetLocked()
	for key, budget := range a.budget {
		if budget.windowFrom.IsZero() || now.Sub(budget.windowFrom) >= budgetWindow {
			delete(a.budget, key)
		}
	}
	for key, ledger := range a.ledger {
		throttleLive := !ledger.lastSwitch.IsZero() && now.Sub(ledger.lastSwitch) < vaneSwitchThrottle
		verifyLive := ledger.verifyNode != "" && now.Sub(ledger.verifyAt) <= vaneVerifyPenaltyWindow
		if !throttleLive && !verifyLive {
			delete(a.ledger, key)
		}
	}
	// §E: expired valve throttle entries fall out with the rest.
	for key, until := range a.valveLastRun {
		if now.Sub(until) >= vaneValveThrottle {
			delete(a.valveLastRun, key)
		}
	}
	for key, choice := range a.stickiness {
		if !choice.expiresAt.After(now) {
			delete(a.stickiness, key)
		}
	}
}
