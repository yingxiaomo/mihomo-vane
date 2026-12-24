package outboundgroup

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
)

// vaneRuleNameKey identifies a configured rule name for the warn-once and
// negative-cache maps below.
type vaneRuleNameKey struct {
	kind  vaneRuleKind
	value string
}

// vaneUnresolvableRuleWarned records the (kind, value) pairs already warned
// about, so a permanently unresolvable RULE-SET/GEOSITE/GEOIP name logs once
// per process instead of once per flow (#246). The keys come from the user's
// own config, not from traffic, so the map stays config-sized.
var vaneUnresolvableRuleWarned sync.Map

// vaneGeoRuleRetryInterval bounds how long a failed GEOSITE/GEOIP load is
// negatively cached (#265). The geodata loader forgets load errors, so a
// misspelled category retried the database load on every match; the negative
// cache turns that into one attempt per interval. The TTL also bounds the
// damage if the database is fixed or arrives late: the rule recovers within
// a minute without a restart.
const vaneGeoRuleRetryInterval = time.Minute

// vaneGeoRuleLoadFailedUntil maps a rule name to the time its next geodata
// load attempt is allowed. Config-sized, like the warned map.
var vaneGeoRuleLoadFailedUntil sync.Map

func vaneGeoRuleLoadSuppressed(kind vaneRuleKind, value string) bool {
	until, ok := vaneGeoRuleLoadFailedUntil.Load(vaneRuleNameKey{kind, strings.ToLower(value)})
	return ok && time.Now().Before(until.(time.Time))
}

func noteVaneGeoRuleLoadFailure(kind vaneRuleKind, value string) {
	vaneGeoRuleLoadFailedUntil.Store(vaneRuleNameKey{kind, strings.ToLower(value)}, time.Now().Add(vaneGeoRuleRetryInterval))
}

// clearVaneGeoRuleLoadFailure drops the negative entry after a successful
// load, so a config reload that fixes the database revives the rule at once
// instead of waiting out the retry interval.
func clearVaneGeoRuleLoadFailure(kind vaneRuleKind, value string) {
	key := vaneRuleNameKey{kind, strings.ToLower(value)}
	if _, ok := vaneGeoRuleLoadFailedUntil.Load(key); ok {
		vaneGeoRuleLoadFailedUntil.Delete(key)
	}
}

// warnVaneUnresolvableRuleOnce logs the first time a configured name cannot
// be resolved. The match itself stays fail-open (false, never an error) —
// providers register asynchronously, so a first failure may only mean "not
// registered yet" — but a name that never resolves is otherwise
// indistinguishable from a typo, and the rule would silently never match.
func warnVaneUnresolvableRuleOnce(kind vaneRuleKind, value, detail string) {
	key := vaneRuleNameKey{kind, value}
	if _, loaded := vaneUnresolvableRuleWarned.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	name := map[vaneRuleKind]string{
		vaneRuleRuleSet: "RULE-SET",
		vaneRuleGeoSite: "GEOSITE",
		vaneRuleGeoIP:   "GEOIP",
	}[kind]
	log.Warnln("Vane family rule %s %q did not resolve (%s); the rule never matches until it does — check the spelling if it never appears", name, value, detail)
}

// prewarmVaneGeoRules resolves every GEOSITE/GEOIP rule's geodata matcher once
// at construction time, before any selection lock is taken. The geodata loader
// caches its result (singleflight with StoreResult), so a rule's first match on
// the selection path becomes a cache hit instead of a database parse under
// a.mu/learning.mu. Failures are logged once and left to the per-match
// fail-closed path: a missing database must never break group construction.
func prewarmVaneGeoRules(rules []vaneFamilyRule) {
	for _, rule := range rules {
		switch rule.kind {
		case vaneRuleGeoSite:
			if _, err := geodata.LoadGeoSiteMatcher(rule.value); err != nil {
				noteVaneGeoRuleLoadFailure(rule.kind, rule.value)
				warnVaneUnresolvableRuleOnce(rule.kind, rule.value, err.Error())
			} else {
				clearVaneGeoRuleLoadFailure(rule.kind, rule.value)
			}
		case vaneRuleGeoIP:
			if _, err := geodata.LoadGeoIPMatcher(rule.value); err != nil {
				noteVaneGeoRuleLoadFailure(rule.kind, rule.value)
				warnVaneUnresolvableRuleOnce(rule.kind, rule.value, err.Error())
			} else {
				clearVaneGeoRuleLoadFailure(rule.kind, rule.value)
			}
		}
	}
}

// prewarmVaneGeoSites resolves the reconnect-domains GEOSITE categories once at
// construction. targetScopeKey loads them lazily inside the pick lock, so an
// un-warmed category would parse the database under a.mu+learning.mu on its
// first hit; the loader caches a success, so prewarming turns that into a cache
// hit. This is the reconnect-domains counterpart of prewarmVaneGeoRules (#254).
func prewarmVaneGeoSites(categories []string) {
	for _, category := range categories {
		if _, err := geodata.LoadGeoSiteMatcher(category); err != nil {
			noteVaneGeoRuleLoadFailure(vaneRuleGeoSite, category)
			warnVaneUnresolvableRuleOnce(vaneRuleGeoSite, category, err.Error())
		} else {
			clearVaneGeoRuleLoadFailure(vaneRuleGeoSite, category)
		}
	}
}

// parseVaneTransport is the persistence-side counterpart of
// vaneTransport.String (round6 item 3).
func parseVaneTransport(value string) (vaneTransport, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "tcp":
		return vaneTransportTCP, true
	case "udp":
		return vaneTransportUDP, true
	}
	return vaneTransportTCP, false
}

// normalizeVaneDomain validates and canonicalizes a configured domain (and a
// runtime host). The old check only rejected empty/leading-dot/double-dot
// spellings, so never-matching entries loaded silently: "*.example.com",
// "example.com:443", "https://example.com", "DOMAIN-SUFFIX,example.com" in
// reconnect-domains, embedded spaces, and over-long labels all became scopes
// no host could ever equal. Labels must now be LDH-ish: letters (unicode
// included, so an IDN host spelled in unicode still matches), digits,
// hyphens not at a label edge, and underscores (some real hosts carry them).
// A single trailing root dot is still accepted and stripped.
func normalizeVaneDomain(value string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.TrimSuffix(normalized, ".")
	if normalized == "" || len(normalized) > 253 {
		return "", false
	}
	for _, label := range strings.Split(normalized, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return "", false
			}
		}
	}
	return normalized, true
}

type vaneRuleKind uint8

const (
	vaneRuleInvalid vaneRuleKind = iota
	vaneRuleDomain
	vaneRuleDomainSuffix
	vaneRuleNetwork
	vaneRuleDstPort
	vaneRuleInName
	vaneRuleInUser
	vaneRuleProcess
	vaneRuleProcessPath
	vaneRuleDSCP
	vaneRuleRuleSet
	vaneRuleGeoSite
	vaneRuleGeoIP
)

type vaneUintRange struct {
	first uint64
	last  uint64
}

func (r vaneUintRange) contains(value uint64) bool {
	return value >= r.first && value <= r.last
}

// vaneFamilyRule is the parsed, I/O-free form used on the selection path.
// Config strings use TYPE,payload and are evaluated in slice order.
type vaneFamilyRule struct {
	kind    vaneRuleKind
	value   string
	values  []string
	ranges  []vaneUintRange
	network C.NetWork
}

func parseVaneFamilyRules(raw []string) ([]vaneFamilyRule, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	rules := make([]vaneFamilyRule, 0, len(raw))
	for i, text := range raw {
		rule, err := parseVaneFamilyRule(text)
		if err != nil {
			return nil, fmt.Errorf("vane family rule %d: %w", i, err)
		}
		// FAMILY-SCOPE: a family names target identity so every member of the
		// family shares one exit. A scope-less rule (NETWORK/DST-PORT/PROCESS/
		// DSCP/...) claims a family by a property that carries no name: it
		// matched on the synthetic metadata (NetWork always TCP), shadowed
		// every later DOMAIN/GEOSITE rule and silently routed the whole pool to
		// one exit. hash-rules already reject these; families must fail fast at
		// construction, naming the offending rule index (P2-15).
		if rule.scope() == "" {
			return nil, fmt.Errorf("vane family rule %d: %s carries no scope (a family rule must name a DOMAIN/GEOSITE/GEOIP/RULE-SET/DOMAIN-SUFFIX)", i, familyRuleTypeName(text))
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// familyRuleTypeName returns the upper-cased type token of a validated
// TYPE,payload rule string, for error messages. The caller only invokes it
// after parseVaneFamilyRule succeeded, so the split is well-formed.
func familyRuleTypeName(text string) string {
	if comma := strings.IndexByte(text, ','); comma >= 0 {
		text = text[:comma]
	}
	return strings.ToUpper(strings.TrimSpace(text))
}

func parseVaneFamilyRule(text string) (vaneFamilyRule, error) {
	parts := strings.Split(text, ",")
	if len(parts) != 2 {
		return vaneFamilyRule{}, fmt.Errorf("expected TYPE,payload, got %q", text)
	}
	// FAMILY: exactly two fields; a third one is an error:
	// "GEOSITE,telegram,youtube" would otherwise read as two names while
	// matching only the first.

	rule, err := parseVaneRulePayload(parts[0], parts[1])
	if err != nil {
		return vaneFamilyRule{}, err
	}
	return rule, nil
}

// parseVaneHashRules parses the two-part hash-rules list. The hash key is the
// rule's set name, so the type must be one that carries a scope at all.
func parseVaneHashRules(raw []string) ([]vaneFamilyRule, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	rules := make([]vaneFamilyRule, 0, len(raw))
	for i, text := range raw {
		parts := strings.Split(text, ",")
		if len(parts) != 2 {
			return nil, fmt.Errorf("vane hash rule %d: expected TYPE,payload", i)
		}
		rule, err := parseVaneRulePayload(parts[0], parts[1])
		if err != nil {
			return nil, fmt.Errorf("vane hash rule %d: %w", i, err)
		}
		if rule.scope() == "" {
			return nil, fmt.Errorf("vane hash rule %d: %s carries no rule-set name", i, strings.ToUpper(strings.TrimSpace(parts[0])))
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func parseVaneRulePayload(typeText, payloadText string) (vaneFamilyRule, error) {
	ruleType := strings.ToUpper(strings.TrimSpace(typeText))
	payload := strings.TrimSpace(payloadText)
	if payload == "" {
		return vaneFamilyRule{}, fmt.Errorf("empty payload for %s", ruleType)
	}

	rule := vaneFamilyRule{}
	switch ruleType {
	case "DOMAIN":
		rule.kind = vaneRuleDomain
		var valid bool
		rule.value, valid = normalizeVaneDomain(payload)
		if !valid {
			return vaneFamilyRule{}, fmt.Errorf("invalid DOMAIN payload %q", payload)
		}
	case "DOMAIN-SUFFIX":
		rule.kind = vaneRuleDomainSuffix
		var valid bool
		rule.value, valid = normalizeVaneDomain(payload)
		if !valid {
			return vaneFamilyRule{}, fmt.Errorf("invalid DOMAIN-SUFFIX payload %q", payload)
		}
	case "NETWORK":
		rule.kind = vaneRuleNetwork
		switch strings.ToLower(payload) {
		case "tcp":
			rule.network = C.TCP
		case "udp":
			rule.network = C.UDP
		default:
			return vaneFamilyRule{}, fmt.Errorf("unsupported network %q", payload)
		}
	case "RULE-SET":
		// The provider name is stored verbatim and resolved lazily at match
		// time: rule providers register asynchronously, so an unregistered
		// name is "no match", never a construction error.
		rule.kind = vaneRuleRuleSet
		rule.value = payload
	case "GEOSITE":
		// `!` negation and `@attr` suffixes are the geodata loader's own
		// syntax, parsed there — not here. The loader lowercases the whole
		// category, so store it lowercased (#313 PR-E 33): the scope and
		// negative-cache key then agree across config casings.
		rule.kind = vaneRuleGeoSite
		rule.value = strings.ToLower(payload)
	case "GEOIP":
		// AUDIT-2026-11-28 follow-up: Telegram MTProto dials hardcoded IPs
		// with no SNI, so domain-only families left every IP flow without
		// family memory. GEOIP scopes by the geoip category and matches
		// metadata.DstIP; the category is stored verbatim and resolved
		// lazily at match time (missing database = "no match", never an
		// error), like every geodata path.
		rule.kind = vaneRuleGeoIP
		rule.value = strings.ToLower(payload)
	case "DST-PORT":
		rule.kind = vaneRuleDstPort
		ranges, err := parseVaneUintRanges(payload, math.MaxUint16)
		if err != nil {
			return vaneFamilyRule{}, fmt.Errorf("invalid DST-PORT payload %q: %w", payload, err)
		}
		rule.ranges = ranges
	case "IN-NAME":
		rule.kind = vaneRuleInName
		values, err := parseVaneAlternatives(payload)
		if err != nil {
			return vaneFamilyRule{}, err
		}
		rule.values = values
	case "IN-USER":
		rule.kind = vaneRuleInUser
		values, err := parseVaneAlternatives(payload)
		if err != nil {
			return vaneFamilyRule{}, err
		}
		rule.values = values
	case "PROCESS":
		rule.kind = vaneRuleProcess
		rule.value = payload
	case "PROCESS-PATH":
		rule.kind = vaneRuleProcessPath
		rule.value = payload
	case "DSCP":
		rule.kind = vaneRuleDSCP
		ranges, err := parseVaneUintRanges(payload, 63)
		if err != nil {
			return vaneFamilyRule{}, fmt.Errorf("invalid DSCP payload %q: %w", payload, err)
		}
		rule.ranges = ranges
	default:
		return vaneFamilyRule{}, fmt.Errorf("unsupported rule type %q", ruleType)
	}
	return rule, nil
}

func parseVaneAlternatives(payload string) ([]string, error) {
	parts := strings.Split(payload, "/")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value == "" {
			return nil, fmt.Errorf("empty alternative in payload %q", payload)
		}
		values = append(values, value)
	}
	return values, nil
}

func parseVaneUintRanges(payload string, maximum uint64) ([]vaneUintRange, error) {
	parts := strings.Split(payload, "/")
	ranges := make([]vaneUintRange, 0, len(parts))
	for _, part := range parts {
		bounds := strings.Split(strings.TrimSpace(part), "-")
		if len(bounds) < 1 || len(bounds) > 2 || bounds[0] == "" {
			return nil, fmt.Errorf("invalid range %q", part)
		}
		first, err := strconv.ParseUint(strings.TrimSpace(bounds[0]), 10, 64)
		if err != nil || first > maximum {
			return nil, fmt.Errorf("invalid range start %q", bounds[0])
		}
		last := first
		if len(bounds) == 2 {
			if bounds[1] == "" {
				return nil, fmt.Errorf("invalid range end")
			}
			last, err = strconv.ParseUint(strings.TrimSpace(bounds[1]), 10, 64)
			if err != nil || last > maximum || last < first {
				return nil, fmt.Errorf("invalid range end %q", bounds[1])
			}
		}
		ranges = append(ranges, vaneUintRange{first: first, last: last})
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("empty ranges")
	}
	return ranges, nil
}

// String renders the rule back to its TYPE,payload config spelling for the
// diagnostics payload. Values/ranges join with "/" as configured.
func (r vaneFamilyRule) String() string {
	name := map[vaneRuleKind]string{
		vaneRuleDomain: "DOMAIN", vaneRuleDomainSuffix: "DOMAIN-SUFFIX",
		vaneRuleNetwork: "NETWORK", vaneRuleDstPort: "DST-PORT",
		vaneRuleInName: "IN-NAME", vaneRuleInUser: "IN-USER",
		vaneRuleProcess: "PROCESS", vaneRuleProcessPath: "PROCESS-PATH",
		vaneRuleDSCP: "DSCP", vaneRuleRuleSet: "RULE-SET",
		vaneRuleGeoSite: "GEOSITE", vaneRuleGeoIP: "GEOIP",
	}[r.kind]
	if name == "" {
		return ""
	}
	payload := r.value
	switch {
	case len(r.values) > 0:
		payload = strings.Join(r.values, "/")
	case len(r.ranges) > 0:
		parts := make([]string, 0, len(r.ranges))
		for _, r := range r.ranges {
			if r.first == r.last {
				parts = append(parts, strconv.FormatUint(r.first, 10))
			} else {
				parts = append(parts, strconv.FormatUint(r.first, 10)+"-"+strconv.FormatUint(r.last, 10))
			}
		}
		payload = strings.Join(parts, "/")
	case r.kind == vaneRuleNetwork:
		payload = strings.ToLower(r.network.String())
	}
	return name + "," + payload
}

func vaneRenderRules(rules []vaneFamilyRule) []string {
	rendered := make([]string, 0, len(rules))
	for _, rule := range rules {
		rendered = append(rendered, rule.String())
	}
	return rendered
}

func matchVaneFamilyRule(metadata *C.Metadata, rules []vaneFamilyRule) (vaneFamilyRule, bool) {
	if metadata == nil {
		return vaneFamilyRule{}, false
	}
	for _, rule := range rules {
		if rule.matches(metadata) {
			return rule, true
		}
	}
	return vaneFamilyRule{}, false
}

// Scope keys are namespaced by the kind of rule that produced them. The
// bare value used to be the whole key, so a reconnect domain "youtube", a
// GEOSITE,youtube category, a RULE-SET provider named youtube and a raw
// host youtube all shared hints, sticky choices, target evidence and the
// persisted target record. Spellings that denote the same set share a
// prefix on purpose: a reconnect domain is a suffix match, so it shares
// "domain-suffix:" with a family DOMAIN-SUFFIX of the same value, and
// reconnect GEOSITE/RULE-SET entries share with the family forms.
const (
	vaneScopeDomainPrefix       = "domain:"
	vaneScopeDomainSuffixPrefix = "domain-suffix:"
	vaneScopeRuleSetPrefix      = "ruleset:"
	vaneScopeGeoSitePrefix      = "geosite:"
	vaneScopeGeoIPPrefix        = "geoip:"
	vaneScopeHostPrefix         = "host:"
)

var vaneScopePrefixes = []string{
	vaneScopeDomainSuffixPrefix, vaneScopeDomainPrefix, vaneScopeRuleSetPrefix,
	vaneScopeGeoSitePrefix, vaneScopeGeoIPPrefix, vaneScopeHostPrefix,
}

// vaneLegacyScopeValue strips one scope prefix, returning the bare value
// older builds persisted as the whole target scope.
func vaneLegacyScopeValue(scope string) (string, bool) {
	for _, prefix := range vaneScopePrefixes {
		if strings.HasPrefix(scope, prefix) {
			return scope[len(prefix):], true
		}
	}
	return "", false
}

func vaneHostScope(target string) string {
	return vaneScopeHostPrefix + target
}

// scope returns the gate scope this rule carries, namespaced by rule kind:
// the domain for DOMAIN / DOMAIN-SUFFIX, the provider name for RULE-SET,
// the category name for GEOSITE / GEOIP. Rules that match on something
// other than a target identity (NETWORK, DST-PORT, IN-NAME, IN-USER,
// PROCESS, PROCESS-PATH, DSCP) carry no scope and return "".
func (r vaneFamilyRule) scope() string {
	switch r.kind {
	case vaneRuleDomain:
		return vaneScopeDomainPrefix + r.value
	case vaneRuleDomainSuffix:
		return vaneScopeDomainSuffixPrefix + r.value
	case vaneRuleRuleSet:
		return vaneScopeRuleSetPrefix + r.value
	case vaneRuleGeoSite:
		return vaneScopeGeoSitePrefix + r.value
	case vaneRuleGeoIP:
		return vaneScopeGeoIPPrefix + r.value
	default:
		return ""
	}
}

func (r vaneFamilyRule) matches(metadata *C.Metadata) bool {
	if metadata == nil {
		return false
	}

	switch r.kind {
	case vaneRuleGeoIP:
		if !metadata.DstIP.IsValid() {
			return false
		}
		if vaneGeoRuleLoadSuppressed(r.kind, r.value) {
			return false
		}
		matcher, err := geodata.LoadGeoIPMatcher(r.value)
		if err != nil {
			noteVaneGeoRuleLoadFailure(r.kind, r.value)
			warnVaneUnresolvableRuleOnce(r.kind, r.value, err.Error())
			return false
		}
		// A success after the retry interval must clear the negative entry
		// (#313 PR-E 33), or a later transient failure is suppressed by a
		// stamp that predates the recovery.
		clearVaneGeoRuleLoadFailure(r.kind, r.value)
		return matcher.Match(metadata.DstIP)
	case vaneRuleDomain:
		host, valid := normalizeVaneDomain(metadata.RuleHost())
		return valid && host == r.value
	case vaneRuleDomainSuffix:
		host, valid := normalizeVaneDomain(metadata.RuleHost())
		return valid && (host == r.value || strings.HasSuffix(host, "."+r.value))
	case vaneRuleNetwork:
		return metadata.NetWork == r.network
	case vaneRuleDstPort:
		return metadata.DstPort != 0 && vaneRangesContain(r.ranges, uint64(metadata.DstPort))
	case vaneRuleInName:
		return vaneStringsContain(r.values, metadata.InName)
	case vaneRuleInUser:
		return vaneStringsContain(r.values, metadata.InUser)
	case vaneRuleProcess:
		return strings.EqualFold(metadata.Process, r.value)
	case vaneRuleProcessPath:
		return strings.EqualFold(metadata.ProcessPath, r.value)
	case vaneRuleDSCP:
		// Metadata does not carry a separate DSCP-presence bit. Treat the
		// zero value as unknown so an omitted field cannot satisfy a rule.
		return metadata.DSCP != 0 && vaneRangesContain(r.ranges, uint64(metadata.DSCP))
	case vaneRuleRuleSet:
		// Looked up from the tunnel registry on every match, mirroring the
		// main engine's RuleSet.getProvider: registration, updates and
		// removals are all reflected without rebuilding the group.
		provider, ok := tunnel.RuleProviderByName(r.value)
		if !ok {
			warnVaneUnresolvableRuleOnce(r.kind, r.value, "no provider registered under that name")
			return false
		}
		return provider.Match(metadata, C.RuleMatchHelper{})
	case vaneRuleGeoSite:
		// Fail-closed: without a GeoSite database the load errors and the
		// rule never matches — construction is not affected and no error
		// reaches the selection path.
		host, valid := normalizeVaneDomain(metadata.RuleHost())
		if !valid {
			return false
		}
		if vaneGeoRuleLoadSuppressed(r.kind, r.value) {
			return false
		}
		matcher, err := geodata.LoadGeoSiteMatcher(r.value)
		if err != nil {
			noteVaneGeoRuleLoadFailure(r.kind, r.value)
			warnVaneUnresolvableRuleOnce(r.kind, r.value, err.Error())
			return false
		}
		clearVaneGeoRuleLoadFailure(r.kind, r.value)
		return matcher.ApplyDomain(host)
	default:
		return false
	}
}

func vaneStringsContain(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func vaneRangesContain(ranges []vaneUintRange, target uint64) bool {
	for _, valueRange := range ranges {
		if valueRange.contains(target) {
			return true
		}
	}
	return false
}

type vaneClock interface {
	Now() time.Time
}

type vaneSystemClock struct{}

func (vaneSystemClock) Now() time.Time { return time.Now() }

type vaneMetricKind uint8

const (
	vaneMetricFailure vaneMetricKind = iota
	vaneMetricConnect
	vaneMetricResponse
	vaneMetricThroughput
	vaneMetricJitter
	// C batch: node profile dimensions. loss is the lifetime retransmission
	// ratio (B.3); the rest are raw counters that say "this node has been
	// proven" rather than "this node is fast right now".
	vaneMetricLoss
	vaneMetricLatency
	vaneMetricSuccess
	vaneMetricMaxRate
	vaneMetricDuration
	vaneMetricDownloadTotal
)

const vaneMinimumEvidence = 1e-6

type vaneMetricSpec struct {
	fastHalfLife time.Duration
	slowHalfLife time.Duration
	confidenceK  float64
	missingCost  float64
}

func vaneSpec(kind vaneMetricKind) vaneMetricSpec {
	switch kind {
	case vaneMetricFailure:
		return vaneMetricSpec{2 * time.Minute, 30 * time.Minute, 8, 0.35}
	case vaneMetricConnect:
		return vaneMetricSpec{5 * time.Minute, 2 * time.Hour, 6, 0.55}
	case vaneMetricResponse:
		return vaneMetricSpec{5 * time.Minute, 2 * time.Hour, 6, 0.55}
	case vaneMetricThroughput:
		// 0.80 (2.0/10) is the prior on the DEFAULT 5M..100M curve only. An
		// unmeasured line is not assumed fast — the old 0.60 neutral let
		// "never measured" outrank a node a probe showed to be merely
		// ordinary, so exploring a node could only hurt it (#253) — but the
		// cost is not the invariant: vaneScoringForLow re-derives it from the
		// constant vaneUnmeasuredThroughputBPS so the rate it stands for does
		// not move with the configured slow line (#299).
		return vaneMetricSpec{10 * time.Minute, 6 * time.Hour, 4, 0.80}
	case vaneMetricJitter:
		return vaneMetricSpec{5 * time.Minute, 2 * time.Hour, 6, 0.55}
	case vaneMetricLoss:
		// halfLife/confidenceK unused: this dimension uses the 7-day profile
		// window and computes confidence inline (cumulSent/1000).
		return vaneMetricSpec{10 * time.Minute, 6 * time.Hour, 1000, 0.50}
	case vaneMetricLatency:
		// halfLife/confidenceK unused: this dimension uses the 7-day profile
		// window and computes confidence inline (latencySamples/10).
		return vaneMetricSpec{10 * time.Minute, 6 * time.Hour, 10, 0.50}
	case vaneMetricSuccess:
		return vaneMetricSpec{2 * time.Minute, 30 * time.Minute, 10, 0.50}
	case vaneMetricMaxRate:
		// A peak rate is a lower bound proven by one sample, so a seen peak
		// keeps confidence 1. But "never proven" must not sit at the 5.0/10
		// neutral and outrank a proven-ordinary peak (#253): 0.78 => 2.2/10
		// until a peak is observed. Like throughput, 0.78 is the DEFAULT
		// 5M..100M value; vaneScoringForLow re-derives it from
		// vaneUnmeasuredMaxRateBPS (#299).
		return vaneMetricSpec{10 * time.Minute, 6 * time.Hour, 1, 0.78}
	case vaneMetricDuration:
		return vaneMetricSpec{5 * time.Minute, 2 * time.Hour, 10, 0.50}
	case vaneMetricDownloadTotal:
		return vaneMetricSpec{10 * time.Minute, 6 * time.Hour, 1, 0.50}
	default:
		return vaneMetricSpec{}
	}
}

type vaneDecayLayer struct {
	weight    float64
	sum       float64
	updatedAt time.Time
	valid     bool
}

func (l *vaneDecayLayer) observe(now time.Time, halfLife time.Duration, value, quality float64) {
	if quality <= 0 || math.IsNaN(quality) || math.IsInf(quality, 0) ||
		math.IsNaN(value) || math.IsInf(value, 0) {
		return
	}
	if !l.valid {
		l.weight = quality
		l.sum = quality * value
		l.updatedAt = now
		l.valid = true
		return
	}

	decay := vaneDecay(now, l.updatedAt, halfLife)
	l.weight = decay*l.weight + quality
	l.sum = decay*l.sum + quality*value
	// A wall-clock rollback is a zero interval, not a move of the decay origin.
	// Keeping updatedAt in the future (until the wall clock catches up) is
	// deliberate: see TestVaneMetricsDecayAndValidity/MET-03.
	if !now.Before(l.updatedAt) {
		l.updatedAt = now
	}
}

func (l vaneDecayLayer) decayed(now time.Time, halfLife time.Duration) vaneDecayLayer {
	if !l.valid {
		return l
	}
	decay := vaneDecay(now, l.updatedAt, halfLife)
	l.weight *= decay
	l.sum *= decay
	return l
}

func vaneDecay(now, updatedAt time.Time, halfLife time.Duration) float64 {
	if halfLife <= 0 || !now.After(updatedAt) {
		return 1
	}
	return math.Exp2(-float64(now.Sub(updatedAt)) / float64(halfLife))
}

type vaneDualMetric struct {
	fast vaneDecayLayer
	slow vaneDecayLayer
}

type vaneJitterTracker struct {
	mean      vaneDualMetric
	deviation vaneDualMetric
	samples   int
}

func (t *vaneJitterTracker) observeLatency(now time.Time, elapsedMillis float64) {
	if math.IsNaN(elapsedMillis) || math.IsInf(elapsedMillis, 0) || elapsedMillis < 0 {
		return
	}
	// mean.estimate needs two samples, so the first TWO latencies see an invalid
	// mean and fall back to elapsed itself — their deltas are 0 and they seed the
	// deviation at 0. Confidence is low that early, so this only makes the first
	// couple of jitter readings optimistic, not wrong; documented so the "first
	// sample's delta is always 0" shorthand is not mistaken for one sample.
	meanMillis := elapsedMillis
	if estimate := t.mean.estimate(vaneMetricJitter, now); estimate.valid && estimate.value > 0 {
		meanMillis = estimate.value
	}
	delta := elapsedMillis - meanMillis
	t.mean.observe(vaneMetricJitter, now, elapsedMillis, 1)
	t.deviation.observe(vaneMetricJitter, now, delta*delta, 1)
	// SATURATE: restore rejects a sample count above vaneLearningMaximumCounter,
	// so the live increment must never write one (#304).
	t.samples = vaneSaturatingAddInt(t.samples, 1)
}

func (t *vaneJitterTracker) estimate(now time.Time) vaneMetricEstimate {
	if t.samples < 2 {
		return vaneMetricEstimate{}
	}
	mean := t.mean.estimate(vaneMetricJitter, now)
	deviation := t.deviation.estimate(vaneMetricJitter, now)
	if !mean.valid || !deviation.valid || mean.value <= 0 {
		return vaneMetricEstimate{}
	}
	evidence := math.Min(mean.evidence, deviation.evidence)
	if evidence <= 0 {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{value: math.Sqrt(math.Max(deviation.value, 0)), evidence: evidence,
		confidence: 1 - math.Exp(-evidence/vaneSpec(vaneMetricJitter).confidenceK), valid: true}
}

func (m *vaneDualMetric) observe(kind vaneMetricKind, now time.Time, value, quality float64) {
	spec := vaneSpec(kind)
	m.fast.observe(now, spec.fastHalfLife, value, quality)
	m.slow.observe(now, spec.slowHalfLife, value, quality)
}

type vaneMetricEstimate struct {
	value      float64
	evidence   float64
	confidence float64
	valid      bool
}

func (m *vaneDualMetric) estimate(kind vaneMetricKind, now time.Time) vaneMetricEstimate {
	spec := vaneSpec(kind)
	fastWeight, fastSum := m.fast.weight, m.fast.sum
	if m.fast.valid {
		decay := vaneDecay(now, m.fast.updatedAt, spec.fastHalfLife)
		fastWeight *= decay
		fastSum *= decay
	}
	slowWeight, slowSum := m.slow.weight, m.slow.sum
	if m.slow.valid {
		decay := vaneDecay(now, m.slow.updatedAt, spec.slowHalfLife)
		slowWeight *= decay
		slowSum *= decay
	}

	var weightedSum, evidence float64
	if m.fast.valid && fastWeight >= vaneMinimumEvidence {
		weightedSum += 0.7 * fastSum
		evidence += 0.7 * fastWeight
	}
	if m.slow.valid && slowWeight >= vaneMinimumEvidence {
		weightedSum += 0.3 * slowSum
		evidence += 0.3 * slowWeight
	}
	if evidence <= 0 {
		return vaneMetricEstimate{}
	}
	return vaneMetricEstimate{
		value:      weightedSum / evidence,
		evidence:   evidence,
		confidence: 1 - math.Exp(-evidence/spec.confidenceK),
		valid:      true,
	}
}

// vaneMetrics keeps each observation family independent. TCP and UDP use
// separate instances; UDP simply never observes response or throughput.
type vaneMetrics struct {
	failure    vaneDualMetric
	connect    vaneDualMetric
	response   vaneDualMetric
	throughput vaneDualMetric
	jitter     vaneJitterTracker
	// profile carries the passive percentile/peak/hourly throughput distribution.
	// It feeds on the raw sample below; scoring never reads it.
	profile vaneThroughputProfile
}

func (m *vaneMetrics) observeFailure(now time.Time, failed bool) {
	value := 0.0
	if failed {
		value = 1
	}
	m.failure.observe(vaneMetricFailure, now, value, 1)
}

func (m *vaneMetrics) observeConnect(now time.Time, elapsed time.Duration) {
	m.connect.observe(vaneMetricConnect, now, vaneLogClamp(durationMillis(elapsed), 1, 30_000), 1)
	// Connect and response have different baselines; pooling them creates artificial jitter.
	m.jitter.observeLatency(now, durationMillis(elapsed))
}

func (m *vaneMetrics) observeResponse(now time.Time, elapsed time.Duration) {
	m.response.observe(vaneMetricResponse, now, vaneLogClamp(durationMillis(elapsed), 1, 60_000), 1)
}

func (m *vaneMetrics) observeThroughput(now time.Time, bitsPerSecond float64) {
	m.throughput.observe(vaneMetricThroughput, now, vaneLogClamp(bitsPerSecond, 8_192, 1_000_000_000), 1)
	// The profile takes the raw sample — the log clamp stays a scoring
	// concern only.
	m.profile.observe(now, bitsPerSecond)
}

func durationMillis(elapsed time.Duration) float64 {
	return float64(elapsed) / float64(time.Millisecond)
}

func vaneLogClamp(value, minimum, maximum float64) float64 {
	return math.Log(vaneClamp(value, minimum, maximum))
}

// vaneClamp bounds value to [minimum, maximum]. NaN has no order against
// either bound, so both comparisons below are false and it would pass
// through untouched into score totals and coverage micros, where the
// float-to-int conversion is architecture-dependent. Treat NaN as the
// minimum: every caller reads the low end as "no evidence" (confidence,
// coverage, score) or the slowest rate (log clamp), never as a good result
// worth fabricating (#270 item 12).
func vaneClamp(value, minimum, maximum float64) float64 {
	if math.IsNaN(value) || value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

type vaneMetricsSnapshot struct {
	failure    vaneMetricEstimate
	connect    vaneMetricEstimate
	response   vaneMetricEstimate
	throughput vaneMetricEstimate
	// jitter is the RMSE of one-step prediction residuals against the previous
	// mean (not a strict σ — the first sample's delta is always 0), in raw
	// milliseconds.
	jitter vaneMetricEstimate
	// Node profile dimensions (C batch). They live on the node, not on the
	// per-transport EMA, so vaneMetrics.snapshot leaves them invalid and
	// vaneNodeState.snapshot fills them.
	loss          vaneMetricEstimate
	latency       vaneMetricEstimate
	success       vaneMetricEstimate
	maxRate       vaneMetricEstimate
	duration      vaneMetricEstimate
	downloadTotal vaneMetricEstimate
	// probeHint carries a racing-probe throughput reading with the probe
	// evidence confidence (1 = inside the TTL, fading to 0 over the second
	// TTL). The throughput dimension blends it with the learned cost by
	// confidence so that an ageing probe decays back to what the node was
	// learning, not to the neutral missing cost (which would let a stale
	// slow probe wash a proven-fast node's score down to the middle of the
	// scale).
	probeHint vaneMetricEstimate
	// latencyStale marks the latency EMA as older than vaneEvidenceMaxAge.
	// The hard cap is a selection filter, so it must not rest on evidence
	// nothing can refresh: a capped node is excluded from pick, race,
	// reprobe and exploration, so it can never earn the fresh sample that
	// would lift the cap (CAP-REHAB). The staleness is computed where the
	// clock is known (vaneNodeState.snapshot) and read by
	// vaneLatencyHardCapped, which has no clock of its own.
	latencyStale bool
}

func (m *vaneMetrics) snapshot(now time.Time) vaneMetricsSnapshot {
	return vaneMetricsSnapshot{
		failure:    m.failure.estimate(vaneMetricFailure, now),
		connect:    m.connect.estimate(vaneMetricConnect, now),
		response:   m.response.estimate(vaneMetricResponse, now),
		throughput: m.throughput.estimate(vaneMetricThroughput, now),
		jitter:     m.jitter.estimate(now),
	}
}

type vaneScoringConfig struct {
	failureWeight       float64
	connectWeight       float64
	responseWeight      float64
	throughputWeight    float64
	jitterWeight        float64
	lossWeight          float64
	latencyWeight       float64
	successWeight       float64
	maxRateWeight       float64
	durationWeight      float64
	downloadTotalWeight float64
	connectGoodMillis   float64
	connectBadMillis    float64
	responseGoodMillis  float64
	responseBadMillis   float64
	jitterGoodMillis    float64
	jitterBadMillis     float64
	throughputLowBPS    float64
	throughputHighBPS   float64
	// throughputMissingCost / maxRateMissingCost are the "never measured"
	// fallbacks for the two rate dimensions. They are NOT constants: both are
	// derived from throughputLowBPS/throughputHighBPS and one fixed equivalent
	// rate (vaneUnmeasuredThroughputBPS / vaneUnmeasuredMaxRateBPS), so moving
	// the slow line re-prices the same assumed rate instead of moving the
	// assumed rate with it (#299).
	throughputMissingCost float64
	maxRateMissingCost    float64
	latencyGoodMillis     float64
	latencyBadMillis      float64
	durationGoodSeconds   float64
	durationBadSeconds    float64
}

// normalized keeps the eleven weights summing to 1.0 while preserving their
// relative sizes, so adding dimensions never inflates a score.
func (c vaneScoringConfig) normalized() vaneScoringConfig {
	total := c.failureWeight + c.connectWeight + c.responseWeight + c.throughputWeight + c.jitterWeight +
		c.lossWeight + c.latencyWeight + c.successWeight + c.maxRateWeight + c.durationWeight + c.downloadTotalWeight
	if total <= 0 {
		return c
	}
	c.failureWeight /= total
	c.connectWeight /= total
	c.responseWeight /= total
	c.throughputWeight /= total
	c.jitterWeight /= total
	c.lossWeight /= total
	c.latencyWeight /= total
	c.successWeight /= total
	c.maxRateWeight /= total
	c.durationWeight /= total
	c.downloadTotalWeight /= total
	return c
}

// vaneScoringConfigSum is the assertion surface for SCORE-WEIGHT-01.
func vaneScoringConfigSum(scoring vaneScoringConfig) float64 {
	return scoring.failureWeight + scoring.connectWeight + scoring.responseWeight + scoring.throughputWeight +
		scoring.jitterWeight + scoring.lossWeight + scoring.latencyWeight + scoring.successWeight +
		scoring.maxRateWeight + scoring.durationWeight + scoring.downloadTotalWeight
}

// vaneWeightSet is the raw weight table: throughput > latency > loss >
// everything else (owner's order). normalized() divides by the sum, so these
// need not add up to 1.0.
type vaneWeightSet struct {
	throughput, latency, loss, failure, response, jitter, connect float64
	success, maxRate, duration, downloadTotal                     float64
}

// BANDWIDTH-FIRST but balanced: throughput (steady+peak) is still the largest
// block at 40%, while latency/loss/failure keep real influence so a single
// fast burst cannot outrank a healthy node forever.
var vaneWeights = vaneWeightSet{0.30, 0.17, 0.12, 0.08, 0.06, 0.05, 0.05, 0.03, 0.10, 0.02, 0.02}

// vaneFlatScoring is built once: vaneWeights is never mutated, and the
// normalized config is a pure function of it. Rebuilding (and renormalizing)
// it per candidate was pure waste on the pick path.
var vaneFlatScoring = buildVaneScoringFlat()

func vaneScoringFlat() vaneScoringConfig { return vaneFlatScoring }

const (
	// The default throughput curve's anchors. vaneScoringForLow moves the low
	// one; the high one is fixed.
	vaneDefaultThroughputLowBPS  = float64(vaneDefaultLowThroughputBPS)
	vaneDefaultThroughputHighBPS = 100_000_000.0
)

// vaneUnmeasuredThroughputBPS / vaneUnmeasuredMaxRateBPS are the fixed
// "never measured" equivalent rates behind the two rate dimensions' missing
// priors. The prior used to be a fixed COST (0.80 / 0.78) on a curve whose low
// anchor moves with the configured slow line, so the rate the cost stood for
// moved with it: on a 20M slow line the throughput prior priced ~27.6 Mbps and
// the peak prior ~28.5 Mbps, so a node proven at 21 Mbps scored 0.3/10 on the
// peak dimension while an unmeasured one sat at 2.2/10 — probing it made it
// WORSE, and recordMaxRate only raises its value, so it could not recover for
// the 7-day profile window (#299).
//
// Inverting the default 5M..100M curve once fixes the RATE instead. The 0.80
// prior means ~9.10 Mbps (about 1.82x the default 5 Mbps slow line) and 0.78
// means ~9.66 Mbps; both are deliberately below the default curve's middle, so
// an unmeasured line is still assumed slow, but it stays the same assumed rate
// when the anchor moves: moving the anchor can re-price it on the curve, never
// re-rank it against measured evidence.
var (
	vaneUnmeasuredThroughputBPS = vaneUnmeasuredRateForPrior(
		vaneSpec(vaneMetricThroughput).missingCost, vaneDefaultThroughputLowBPS, vaneDefaultThroughputHighBPS,
	)
	vaneUnmeasuredMaxRateBPS = vaneUnmeasuredRateForPrior(
		vaneSpec(vaneMetricMaxRate).missingCost, vaneDefaultThroughputLowBPS, vaneDefaultThroughputHighBPS,
	)
)

// vaneUnmeasuredRateForPrior inverts vaneThroughputCost: the rate whose cost is
// prior on the (low, high) curve. It is the one place the two rate dimensions'
// default priors (0.80 / 0.78) are turned into a rate.
func vaneUnmeasuredRateForPrior(prior, low, high float64) float64 {
	if !(prior > 0 && prior < 1 && low > 0 && high > low) {
		return low
	}
	return math.Exp(math.Log(high) - prior*math.Log(high/low))
}

// vaneUnmeasuredCost prices a fixed equivalent rate on the given anchors. The
// clamp is deliberate: an anchor above the assumed rate bottoms the dimension
// out at the slow line's own cost instead of inventing a better-than-the-line
// prior.
func vaneUnmeasuredCost(rate, low, high float64) float64 {
	return vaneClamp(vaneThroughputCost(math.Log(rate), low, high), 0, 1)
}

// vaneScoringForLow returns the flat scoring config with the throughput
// curve's low anchor moved to the configured slow line (low-throughput-bps),
// so ranking and the low-window trigger judge the same rate the same way.
// For a positive slow line no higher than 50M, a full-confidence throughput
// estimate at that line with no probe hint scores 0; a zero or invalid line
// keeps the default 5M scale, and a line above 50M clamps the scoring anchor
// to 50M. The high anchor stays at 100M — a fast line in absolute terms — so
// only the slope between the anchors steepens. The maxRate dimension shares
// these anchors and moves with them: a peak rate below the slow line is the
// same inconsistency. The default config returns the cached flat config
// unchanged, bit for bit (the struct is returned as-is; the two derived rate
// priors sit ~4e-15 off the old 0.80/0.78 literals, so only score totals — not
// each float dimension — stay bit-equal to pre-#299).
func vaneScoringForLow(lowBPS float64) vaneScoringConfig {
	anchor := lowBPS
	if !(anchor > 0) {
		// Explicit low-throughput-bps: 0 turns the trigger off; scoring
		// keeps the default scale rather than flattening the curve.
		anchor = float64(vaneDefaultLowThroughputBPS)
	}
	if max := vaneFlatScoring.throughputHighBPS / 2; anchor > max {
		// Keep at least a ln2 slope: an anchor at or above the high anchor
		// divides by zero or inverts the curve, and one just below it
		// turns ranking into a step function.
		anchor = max
	}
	if anchor == vaneFlatScoring.throughputLowBPS {
		return vaneFlatScoring
	}
	scoring := vaneFlatScoring
	scoring.throughputLowBPS = anchor
	// Re-derive both rate dimensions' missing priors from the fixed equivalent
	// rates on the moved curve (#299). A fixed cost here would make the
	// assumed rate drift with the anchor.
	scoring.throughputMissingCost = vaneUnmeasuredCost(vaneUnmeasuredThroughputBPS, anchor, scoring.throughputHighBPS)
	scoring.maxRateMissingCost = vaneUnmeasuredCost(vaneUnmeasuredMaxRateBPS, anchor, scoring.throughputHighBPS)
	return scoring
}

func buildVaneScoringFlat() vaneScoringConfig {
	weights := vaneWeights
	scoring := vaneScoringConfig{}
	scoring.throughputWeight = weights.throughput
	scoring.latencyWeight = weights.latency
	scoring.lossWeight = weights.loss
	scoring.failureWeight = weights.failure
	scoring.responseWeight = weights.response
	scoring.jitterWeight = weights.jitter
	scoring.connectWeight = weights.connect
	scoring.successWeight = weights.success
	scoring.maxRateWeight = weights.maxRate
	scoring.durationWeight = weights.duration
	scoring.downloadTotalWeight = weights.downloadTotal
	scoring.connectGoodMillis, scoring.connectBadMillis = 50, 1500
	scoring.responseGoodMillis, scoring.responseBadMillis = 200, 3000
	// 5Mbps still plays 1080p and 100Mbps is a fast line; the ratio matches the
	// old 1-20Mbps curve (ln 20), so the cost slope stays and only the position
	// moves, which is what separates a 20Mbps node from a 90Mbps one.
	scoring.throughputLowBPS, scoring.throughputHighBPS = vaneDefaultThroughputLowBPS, vaneDefaultThroughputHighBPS
	scoring.throughputMissingCost = vaneUnmeasuredCost(vaneUnmeasuredThroughputBPS, scoring.throughputLowBPS, scoring.throughputHighBPS)
	scoring.maxRateMissingCost = vaneUnmeasuredCost(vaneUnmeasuredMaxRateBPS, scoring.throughputLowBPS, scoring.throughputHighBPS)
	scoring.jitterGoodMillis, scoring.jitterBadMillis = 3, 100
	// 50ms is a healthy CDN path; 500ms is the high-latency line.
	scoring.latencyGoodMillis, scoring.latencyBadMillis = 50, 500
	scoring.durationGoodSeconds = 10
	scoring.durationBadSeconds = 300
	return scoring.normalized()
}

// scoreVaneMetricsFlat scores a snapshot with the single flat weight table.
// The result is a 0-10 rate in micro-units: 10_000_000 is full marks.
func scoreVaneMetricsFlat(snapshot vaneMetricsSnapshot) int64 {
	return scoreVaneMetricsPartsWith(vaneScoringFlat(), snapshot).total
}

// vaneScoreParts keeps each dimension's 0-10 rate so a pick can be explained in
// the log; total is the only thing ranking compares. Dimension fields are the
// unweighted rate on a 0-10 scale (10 = best); total is the weighted sum in
// micro-units of that scale: 10_000_000 = full marks.
type vaneScoreParts struct {
	total                                                         int64
	throughput, latency, loss, failure, response, jitter, connect float64
	success, maxRate, duration, downloadTotal                     float64
	// throughputMissing marks that the throughput rate came from the neutral
	// missingCost fallback rather than a measured sample; explain() suffixes it
	// with '*' so a log reader can tell "no sample" from "measured slow/fast".
	throughputMissing bool
}

// explain renders the dimension rates in the scoring order, values in [0,10].
func (p vaneScoreParts) explain() string {
	tp := fmt.Sprintf("%.1f", p.throughput)
	if p.throughputMissing {
		tp += "*"
	}
	return fmt.Sprintf(
		"tp=%s rtt=%.1f loss=%.1f fail=%.1f resp=%.1f jit=%.1f conn=%.1f succ=%.1f peak=%.1f dur=%.1f vol=%.1f",
		tp, p.latency, p.loss, p.failure, p.response, p.jitter,
		p.connect, p.success, p.maxRate, p.duration, p.downloadTotal,
	)
}

func scoreVaneMetricsPartsWith(config vaneScoringConfig, snapshot vaneMetricsSnapshot) vaneScoreParts {
	failure := vaneMetricCost(snapshot.failure, vaneMetricFailure, func(value float64) float64 {
		return vaneClamp(value, 0, 1)
	})
	connect := vaneMetricCost(snapshot.connect, vaneMetricConnect, func(value float64) float64 {
		return vaneLatencyCost(value, config.connectGoodMillis, config.connectBadMillis)
	})
	response := vaneMetricCost(snapshot.response, vaneMetricResponse, func(value float64) float64 {
		return vaneLatencyCost(value, config.responseGoodMillis, config.responseBadMillis)
	})
	throughput := vaneMetricCostWithMissing(snapshot.throughput, config.throughputMissingCost, func(value float64) float64 {
		return vaneThroughputCostOf(config, value)
	})
	// PROBE-HINT-BLEND: a racing probe measures a steady rate on the node's
	// own line, so it is a better throughput signal than the app-limited
	// learned EMA — but only while the evidence is fresh. As it fades we
	// interpolate back towards the LEARNED cost, not towards the neutral
	// missing cost: vaneMetricCostWithMissing mixes confidence decay towards
	// missing, and for throughput missing is 0.80 (a low 2.0/10, #253) on the
	// DEFAULT 5M..100M curve only — #299 re-derives it per anchor, so on a
	// 20M slow line it is 1.0 (0/10) — and a stale slow probe would drag a
	// proven-fast node even further down; blending towards the learned cost
	// instead avoids that (PROBE-EVIDENCE-DECAY, 2026-12-03).
	hasProbeHint := snapshot.probeHint.valid && snapshot.probeHint.confidence > 0
	if hasProbeHint {
		hintCost := vaneThroughputCostOf(config, snapshot.probeHint.value)
		confidence := vaneClamp(snapshot.probeHint.confidence, 0, 1)
		// As the probe fades the weight drops and the learned estimate takes
		// over again.
		throughput = vaneClamp(throughput+(hintCost-throughput)*confidence, 0, 1)
	}
	// CAPACITY-FROM-PROBES: the passive percentile used to floor this
	// dimension. It measured what the client asked for (2026-12-02: 92% of
	// all windows under 5Mbps, a 5s median), so it floored every node that
	// carried ordinary traffic and erased the difference between nodes.
	throughputMissing := (!snapshot.throughput.valid || snapshot.throughput.confidence <= 0) && !hasProbeHint
	jitter := vaneMetricCost(snapshot.jitter, vaneMetricJitter, func(value float64) float64 {
		return vaneJitterCost(value, config.jitterGoodMillis, config.jitterBadMillis)
	})

	loss := vaneMetricCost(snapshot.loss, vaneMetricLoss, vaneLossCost)
	latency := vaneMetricCost(snapshot.latency, vaneMetricLatency, func(value float64) float64 {
		return vaneLatencyCost(value, config.latencyGoodMillis, config.latencyBadMillis)
	})
	success := vaneMetricCost(snapshot.success, vaneMetricSuccess, func(value float64) float64 {
		return 1 - vaneClamp(value, 0, 1)
	})
	maxRate := vaneMetricCostWithMissing(snapshot.maxRate, config.maxRateMissingCost, func(value float64) float64 {
		return vaneThroughputCostOf(config, value)
	})
	duration := vaneMetricCost(snapshot.duration, vaneMetricDuration, func(value float64) float64 {
		return vaneDurationCost(value, config.durationGoodSeconds, config.durationBadSeconds)
	})
	downloadTotal := vaneMetricCost(snapshot.downloadTotal, vaneMetricDownloadTotal, vaneDownloadTotalCost)

	// Every cost is in [0,1] with 0 best. The public score flips that to a
	// 0-10 rate, so 10 is best and ranking sorts descending.
	parts := vaneScoreParts{
		throughput:        10 * (1 - throughput),
		throughputMissing: throughputMissing,
		latency:           10 * (1 - latency),
		loss:              10 * (1 - loss),
		failure:           10 * (1 - failure),
		response:          10 * (1 - response),
		jitter:            10 * (1 - jitter),
		connect:           10 * (1 - connect),
		success:           10 * (1 - success),
		maxRate:           10 * (1 - maxRate),
		duration:          10 * (1 - duration),
		downloadTotal:     10 * (1 - downloadTotal),
	}
	score := config.failureWeight*parts.failure + config.connectWeight*parts.connect +
		config.responseWeight*parts.response + config.throughputWeight*parts.throughput +
		config.jitterWeight*parts.jitter + config.lossWeight*parts.loss +
		config.latencyWeight*parts.latency + config.successWeight*parts.success +
		config.maxRateWeight*parts.maxRate + config.durationWeight*parts.duration +
		config.downloadTotalWeight*parts.downloadTotal
	parts.total = int64(math.Round(vaneClamp(score, 0, 10) * 1_000_000))
	return parts
}
func vaneMetricCost(estimate vaneMetricEstimate, kind vaneMetricKind, observed func(float64) float64) float64 {
	return vaneMetricCostWithMissing(estimate, vaneSpec(kind).missingCost, observed)
}

// vaneMetricCostWithMissing is vaneMetricCost with the missing fallback passed
// in: the two rate dimensions derive theirs from the current anchors (#299).
func vaneMetricCostWithMissing(estimate vaneMetricEstimate, missing float64, observed func(float64) float64) float64 {
	if !estimate.valid {
		return missing
	}
	confidence := vaneClamp(estimate.confidence, 0, 1)
	return confidence*vaneClamp(observed(estimate.value), 0, 1) + (1-confidence)*missing
}

// vaneThroughputCostOf prices a log-rate on the config's throughput curve.
func vaneThroughputCostOf(config vaneScoringConfig, logBPS float64) float64 {
	return vaneClamp(vaneThroughputCost(logBPS, config.throughputLowBPS, config.throughputHighBPS), 0, 1)
}

// vaneLearnedThroughputCost is the blended throughput cost the pick scores for
// the node's learned estimate alone (no probe hint). A cap-hit floor may only
// be written when it prices below this (#299).
func vaneLearnedThroughputCost(config vaneScoringConfig, snapshot vaneMetricsSnapshot) float64 {
	return vaneMetricCostWithMissing(snapshot.throughput, config.throughputMissingCost, func(value float64) float64 {
		return vaneThroughputCostOf(config, value)
	})
}

// vaneLossCost: under 1% retransmission is healthy, over 5% is degraded — the
// same line the reconnect path uses, so scoring and switching agree.
func vaneLossCost(rate float64) float64 {
	return vaneClamp((rate-0.01)/0.04, 0, 1)
}

// vaneDurationCost maps the mean socket lifetime onto a cost on a log scale
// between the good (10s) and bad (300s) anchors: a socket at or under the good
// anchor scores the neutral missing cost (0.5) and one at or over the bad
// anchor the best (0); longer survival reads as stability. DURATION-SMOOTH
// (#253): the low end sits at neutral, not the worst. The old linear curve
// scored every socket under 10s at 1.0 (0/10), punishing nodes for carrying
// ordinary short connections; "unproven" must mean neutral, not worst. The log
// scale also removes the steep linear cliff right above the 10s anchor.
func vaneDurationCost(seconds, good, bad float64) float64 {
	if seconds <= 0 || good <= 0 || bad <= good {
		return 0.5
	}
	return 0.5 * (1 - vaneClamp((math.Log(seconds)-math.Log(good))/(math.Log(bad)-math.Log(good)), 0, 1))
}

// vaneDownloadTotalCost takes log10(bytes) and is a smooth, monotone
// "more proven = better" curve with no cliff: a node that has only pushed a
// few bytes scores the neutral missing cost (0.5, the same as "never
// measured"), 10 MiB (10^7) sits at 0.25, and 100 MiB (10^8) or more is fully
// proven (0). DOWNLOAD-TOTAL-SMOOTH (#253): the old curve pinned everything
// under 1 MiB at the worst (1.0) and dropped to ~0.1/10 the moment a node
// crossed 1 MiB. Anchoring the low end at the neutral cost removes that cliff
// and means measuring a little never ranks a node below leaving it unmeasured.
func vaneDownloadTotalCost(logBytes float64) float64 {
	return 0.5 * (1 - vaneClamp((logBytes-6)/2, 0, 1))
}

// vaneLatencyHardCapMs is a hard pick-time filter: a node whose live-window
// RTT EMA exceeds it is not ranked at all. 500ms keeps a pathological path
// out while letting long-haul nodes compete on measured throughput: on the
// 2026-12-06 router pool 56 of 154 healthy nodes measured more than 350ms
// health-check delay (p90 482ms) and only 12 more than 500ms, so 350 removed
// a third of the pool before the throughput score could judge it.
const vaneLatencyHardCapMs = 500.0

// vaneLatencyHardCapMinConfidence is the evidence floor for the hard cap. The
// latency EMA's confidence is samples/10, so 0.5 means at least five samples:
// one 600ms spike (confidence 0.1) must not bench a node for the whole
// vaneProfileAgeReset window, because a capped node is excluded from every path
// that could produce the next sample (CAP-REHAB).
const vaneLatencyHardCapMinConfidence = 0.5

// vaneLatencyHardCapped reports whether the node's live-window RTT EMA
// exceeds the hard cap. Pick and race share this one formula so the two
// selection paths cannot drift apart: a capped node must not win a race
// (or the capability-cache fast path) that pick would never have chosen.
//
// Two evidence guards keep the cap from becoming a one-way door:
//   - confidence must reach vaneLatencyHardCapMinConfidence, so a single slow
//     sample cannot lock a node;
//   - the latency evidence must be younger than vaneEvidenceMaxAge. A capped
//     node is filtered out of pick, race, reprobe and exploration, so nothing
//     would ever refresh its EMA; without the age guard an old spike would
//     hold the cap for the full seven-day profile window. Stale evidence is
//     treated as no evidence, which gives the node a bounded chance to earn
//     fresh samples. latencySamples is not reset by the unseal, so one fresh
//     sample is enough to cap the node again (the EMA still carries ~80% of
//     the old value); that is deliberate — a node still slow after the age
//     guard lapses must not keep a free pass.
func vaneLatencyHardCapped(snapshot vaneMetricsSnapshot) bool {
	if !snapshot.latency.valid || snapshot.latencyStale ||
		snapshot.latency.confidence < vaneLatencyHardCapMinConfidence {
		return false
	}
	return snapshot.latency.value > math.Log(vaneLatencyHardCapMs)
}

// Latency estimates are already in log(milliseconds).
func vaneLatencyCost(logMillis, goodMillis, badMillis float64) float64 {
	return vaneClamp((logMillis-math.Log(goodMillis))/math.Log(badMillis/goodMillis), 0, 1)
}

// Jitter is σ in raw milliseconds; its anchors share the latency log scale.
func vaneJitterCost(sigmaMillis, goodMillis, badMillis float64) float64 {
	if sigmaMillis <= 0 {
		return 0
	}
	return vaneLatencyCost(math.Log(sigmaMillis), goodMillis, badMillis)
}

// Throughput estimates are already in log(bits/second).
func vaneThroughputCost(logBPS, lowBPS, highBPS float64) float64 {
	return vaneClamp((math.Log(highBPS)-logBPS)/math.Log(highBPS/lowBPS), 0, 1)
}

type vaneCandidateScore struct {
	name        string
	scoreMicros int64
	// switchAway is how often this node has been left behind by a switch
	// without serving a full term (SWITCH-SCORE). It only breaks ties: the
	// score still decides, because a node that is merely unlucky must not lose
	// to one that is slow.
	switchAway int
}

func compareVaneCandidateScores(left, right vaneCandidateScore) int {
	// Scores are a 0-10 rate: higher wins, so the sort order is descending.
	if left.scoreMicros > right.scoreMicros {
		return -1
	}
	if left.scoreMicros < right.scoreMicros {
		return 1
	}
	// SWITCH-SCORE: equal scores are common when most candidates have no
	// throughput sample, so a node that keeps getting replaced should lose the
	// tie. This must be a total order for sort.Slice: the earlier +1 grace
	// window compared neighbours only, so a=3, b=2, c=1 ranked a<b, b<c yet
	// a>c - and the most-switched candidate could sort first.
	if left.switchAway != right.switchAway {
		if left.switchAway < right.switchAway {
			return -1
		}
		return 1
	}
	return strings.Compare(left.name, right.name)
}
