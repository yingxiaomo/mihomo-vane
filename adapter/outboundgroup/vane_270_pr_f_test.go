package outboundgroup

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	A "github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// #313 PR-F item 31/66: never-matching domain spellings must fail at
// construction instead of loading as scopes no host can equal.
func TestVaneDomainValidationRejectsNeverMatchingSpellings(t *testing.T) {
	for _, domain := range []string{
		"*.example.com", "example.com:443", "https://example.com",
		"DOMAIN-SUFFIX,example.com", "exa mple.com", "-bad.example.com",
		"bad-.example.com", "example..com", ".example.com", "example.com..",
		"exam|ple.com", "example.com/path",
	} {
		_, valid := normalizeVaneDomain(domain)
		require.False(t, valid, domain)
	}
	for _, domain := range []string{
		"example.com", "example.com.", "a.b-c_d.example", "localhost",
		"rr1---sn.googlevideo.com", "1.2.3.4",
	} {
		_, valid := normalizeVaneDomain(domain)
		require.True(t, valid, domain)
	}

	fallback := newVaneTestProxy("fallback", true, false)
	_, err := NewVane(GroupCommonOption{Name: "vane"}, VaneOption{
		Families: []string{"DOMAIN-SUFFIX,*.example.com"},
	}, fallback, nil)
	require.Error(t, err)
	_, err = NewVane(GroupCommonOption{Name: "vane"}, VaneOption{
		ReconnectDomains: []string{"DOMAIN-SUFFIX,example.com"},
	}, fallback, nil)
	require.Error(t, err)
}

func parseVaneGroupForPRF(t *testing.T, extra map[string]any) (ProxyGroup, error) {
	t.Helper()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	config := map[string]any{
		"name": "pr-f", "type": "vane", "proxies": []string{"alpha", "beta"},
	}
	for key, value := range extra {
		config[key] = value
	}
	return ParseProxyGroup(config, map[string]C.Proxy{
		"COMPATIBLE": newVaneTestProxy("COMPATIBLE", true, false),
		"alpha":      alpha, "beta": beta,
	}, map[string]P.ProxyProvider{}, nil, nil)
}

// #313 PR-F items 64/65/76: case-variant duplicates, explicit nulls and
// weak-typed reinterpretations fail fast; plain decimal spellings and
// integral JSON floats stay legal.
func TestVaneOptionValueValidation(t *testing.T) {
	rejected := []map[string]any{
		{"switch-margin": 0.5, "Switch-Margin": 2.0}, // 64 duplicate variant
		{"name": "pr-f", "NAME": "other"},            // 64 common key variant
		{"switch-margin": nil},                       // 65 explicit null
		{"vane": nil},                                // 65 explicit null
		{"families": nil},                            // 65 explicit null
		{"target-cooldown": "0x10"},                  // 76 hex string
		{"target-cooldown": 1.9},                     // 76 fractional truncation
		{"target-cooldown": -0.5},                    // 76 truncation past negative check
		{"exploration": 1},                           // 76 bool from int
		{"vane": 0},                                  // 76 bool from int
		{"racing-url": 123},                          // 76 string from int
		{"reconnect-domains": []any{123}},            // 76 domain from int
		{"reconnect-domains": []any{nil}},            // 76 null element
		{"demand-bps": true},                         // 76 bandwidth from bool
		{"demand-bps": "0x1p4M"},                     // 76 hex float bandwidth
		{"demand-bps": "1_000M"},                     // 76 underscore bandwidth
		{"demand-bps": 1.5},                          // 76 fractional bit count
		{"switch-margin": "NaN"},                     // 76 NaN spelling
		{"interval": -5},                             // 76 negative health interval
		{"interval": "010x"},                         // 76 malformed interval
		{"max-states": uint64(1) << 63},              // 76 uint wrap
		{"max-states": vaneMaximumMaxStates + 1},     // 76 archive cap ceiling
	}
	for _, extra := range rejected {
		_, err := parseVaneGroupForPRF(t, extra)
		require.Error(t, err, "%v", extra)
	}

	accepted := []map[string]any{
		{"target-cooldown": "010"},       // decimal string: ten, not octal eight
		{"target-cooldown": float64(30)}, // integral JSON float
		{"switch-margin": "0.5"},         // decimal string
		{"demand-bps": "1.5M"},           // whole bit count after suffix
		{"demand-bps": 10_000_000},       // plain count
		{"exploration": true, "exploration-interval": 32},
		{"Switch-Margin": 1.5}, // single case variant still decodes
		{"max-states": vaneMaximumMaxStates},
	}
	for _, extra := range accepted {
		group, err := parseVaneGroupForPRF(t, extra)
		require.NoError(t, err, "%v", extra)
		require.NoError(t, group.(*Vane).Close())
	}

	group, err := parseVaneGroupForPRF(t, map[string]any{"target-cooldown": "010"})
	require.NoError(t, err)
	require.Equal(t, 10*time.Second, group.(*Vane).targetCooldown)
	require.NoError(t, group.(*Vane).Close())
}

// #313 PR-F item 63: Commit after Close must not mount the dead group or
// fence the live successor sharing the learning owner.
func TestVaneCommitAfterCloseDoesNotFenceLiveGroup(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	owner := newVaneLearningState("pr-f-commit", clock, nil, time.Hour, 16)

	live, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	live.attachLearningState(owner, activateVaneLearningState(owner, time.Hour, 16))
	live.learningActivated = true
	t.Cleanup(func() { _ = live.Close() })
	generation := owner.generation

	dead, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	require.NoError(t, dead.Close())
	batch := &VaneLearningActivation{entries: []vaneLearningActivationEntry{{group: dead, owner: owner}}}
	batch.Commit()

	require.Equal(t, generation, owner.generation, "commit on a closed group must not bump the shared generation")
	require.False(t, dead.learningActivated)
	require.Equal(t, vanePickNoFence, live.pickFence(), "live group must stay unfenced")

	// Prepare on a closed group acquires nothing.
	prepared := PrepareVaneLearningStates(map[string]C.Proxy{"dead": A.NewProxy(dead)})
	require.Empty(t, prepared.entries)
}

// #313 PR-F item 67: racing-url validation and query redaction.
func TestVaneRacingURLValidationAndRedaction(t *testing.T) {
	for _, raw := range []string{
		"https://example.com:99999/probe",
		"https://example.com:0/probe",
		"https://exa_mple.com/probe",
		"https://example.com/probe?bytes=abc",
		"https://example.com/probe?bytes=0",
		"https://example.com/probe?bytes=-5",
		"https://example.com/probe#frag",
		"https://example.com/probe#",
		"http://example.com/probe",
		"https://user:pass@example.com/probe",
	} {
		_, err := newVaneRacingConfig(VaneOption{RacingURL: raw})
		require.Error(t, err, raw)
	}
	for _, raw := range []string{
		"https://example.com/probe?bytes=33554432",
		"HTTPS://example.com/probe",
		"https://127.0.0.1:8443/probe",
		"https://example.com./probe",
	} {
		_, err := newVaneRacingConfig(VaneOption{RacingURL: raw})
		require.NoError(t, err, raw)
	}

	config, err := newVaneRacingConfig(VaneOption{RacingURL: "https://example.com/probe?token=secret&bytes=1024"})
	require.NoError(t, err)
	redacted := vaneRacingURLForDiagnostics(config.url)
	require.NotContains(t, redacted, "secret")
	require.NotContains(t, redacted, "bytes")
	require.Contains(t, redacted, "example.com/probe")
}

// #313 PR-F item 68: diagnostics list exactly the tcp and udp scopes.
func TestVaneExplorationDiagnosticsScopesAreTCPAndUDP(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 16, time.Hour,
		newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true))
	enableVaneExplorationForTest(group, 2)
	t.Cleanup(func() { _ = group.Close() })

	scopes := group.VaneDiagnostics().Runtime.ExplorationScopes
	require.Len(t, scopes, 2)
	require.Equal(t, "tcp", scopes[0].Transport)
	require.Equal(t, "udp", scopes[1].Transport)
}

// #313 PR-F item 69: Now/Unwrap answer from the anchor, not a full ranking.
func TestVaneNowUnwrapUseAnchorNotRanking(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close() })

	// Beta carries heavy failure evidence: a ranking pick would leave it,
	// but the anchor is what "now" reports until selection commits anew.
	setVaneFailureForTest(group, "beta", vaneTransportTCP, clock.Now(), 1)
	group.mu.Lock()
	group.anchors[vaneAnchorKey{transport: vaneTransportTCP}] = vaneAnchor{name: "beta"}
	group.mu.Unlock()

	require.Equal(t, "beta", group.Now())
	require.Equal(t, "beta", group.Unwrap(&C.Metadata{Host: "example.com", DstPort: 443, NetWork: C.TCP}, false).Name())
	payload, err := group.MarshalJSON()
	require.NoError(t, err)
	require.Contains(t, string(payload), `"now":"beta"`)

	// A dead anchor falls back to the first live member.
	beta.alive = false
	require.Equal(t, "alpha", group.Now())
}

// #313 PR-F item 70: installing identities is serialized and the pick path
// re-reads the current pool, so an older snapshot cannot overwrite a newer
// install; duplicate names cannot mask a stale entry.
func TestVaneRefreshNodeIdentitiesCurrentPoolWins(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, provider := newVaneGroupForTest(clock, 16, time.Hour, alpha, beta)
	t.Cleanup(func() { _ = group.Close() })

	replacement := newVaneTestProxy("beta", true, true)
	replacement.identity = "test:beta-replacement"
	provider.setProxies(alpha, replacement)
	group.refreshNodeIdentitiesCurrent()
	require.Equal(t, "test:beta-replacement", group.nodeIdentities["beta"])

	// Duplicate-name pool: the stale beta entry must be dropped even though
	// every listed proxy matches an existing map entry.
	group.refreshNodeIdentities([]C.Proxy{alpha, alpha})
	_, hasBeta := group.nodeIdentities["beta"]
	require.False(t, hasBeta)
	require.Len(t, group.nodeIdentities, 1)
}

// #313 PR-F item 72: diagnostics JSON shape and additive fields.
func TestVaneDiagnosticsShapeAndAdditiveFields(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	group.rules = []vaneFamilyRule{{kind: vaneRuleDomainSuffix, value: "googlevideo.com"}}
	group.flow.domains = nil
	t.Cleanup(func() { _ = group.Close() })

	snapshot := group.VaneDiagnostics()
	require.Equal(t, []string{"DOMAIN-SUFFIX,googlevideo.com"}, snapshot.Config.Families)
	require.Equal(t, 0.5, snapshot.Config.SwitchMargin)
	require.Equal(t, 16, snapshot.Config.MaxStates)
	require.Equal(t, 1, snapshot.Runtime.MemberCount)
	require.Equal(t, "alpha", snapshot.Runtime.Now)
	require.False(t, snapshot.Runtime.Closed)

	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)
	text := string(payload)
	for _, fragment := range []string{
		`"flowDomains":[]`, `"families":[`, `"hashRules":[]`,
		`"suppressions":{}`, `"activeFlows":{}`, `"throughputProfiles":{}`,
		`"distributions":{}`, `"probeInvalidReasons":{}`,
	} {
		require.Contains(t, text, fragment)
	}
	require.NotContains(t, text, "0001-01-01", "zero times must be omitted, not rendered")
	require.NotContains(t, text, `"flowDomains":null`)
}

// #313 PR-F item 75: scope keys are namespaced by rule kind; a legacy bare
// persisted scope is adopted once and then written back namespaced.
func TestVaneScopeKeysAreNamespacedByKind(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	t.Cleanup(func() { _ = group.Close() })
	group.flow.domains = []string{"youtube"}
	group.flow.geoSites = []string{"youtube"}
	group.rules = []vaneFamilyRule{{kind: vaneRuleGeoIP, value: "youtube"}}

	// The plain domain wins precedence and carries its kind.
	key := group.targetScopeKey("www.youtube", 443)
	require.Equal(t, "domain-suffix:youtube", key.target)

	domainRule := vaneFamilyRule{kind: vaneRuleDomain, value: "youtube"}
	suffixRule := vaneFamilyRule{kind: vaneRuleDomainSuffix, value: "youtube"}
	geoRule := vaneFamilyRule{kind: vaneRuleGeoSite, value: "youtube"}
	setRule := vaneFamilyRule{kind: vaneRuleRuleSet, value: "youtube"}
	require.Equal(t, "domain:youtube", domainRule.scope())
	require.Equal(t, "domain-suffix:youtube", suffixRule.scope())
	require.Equal(t, "geosite:youtube", geoRule.scope())
	require.Equal(t, "ruleset:youtube", setRule.scope())
	require.NotEqual(t, vaneHostScope("youtube"), suffixRule.scope())

	// Legacy bare row: adopted by the first namespaced scope, gone for the
	// second kind.
	state := newVaneLearningState("pr-f-scope", clock, nil, time.Hour, 16)
	now := clock.Now()
	state.pushTarget(vanePersistedTarget{
		Transport: "tcp", TargetScope: "youtube", Port: 443,
		Candidate: "alpha", Identity: "test:alpha",
		LossSamples: 3, LastObservedAt: now,
	}, now)
	seed, ok := state.seedTarget(vaneTransportTCP, "geosite:youtube", 443, "alpha", "test:alpha")
	require.True(t, ok)
	require.Equal(t, int64(3), seed.LossSamples)
	_, ok = state.seedTarget(vaneTransportTCP, "ruleset:youtube", 443, "alpha", "test:alpha")
	require.False(t, ok, "the legacy row must be consumed once")
}

// #313 PR-F item 78: a Close landing during post-dial bookkeeping must not
// deliver the connection.
func TestVaneCloseDuringDeliveryDropsConnection(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	underlying := &vaneConnTestConn{readFunc: func(p []byte) (int, error) { return len(p), nil }}
	alpha.dialConn = underlying
	group, _ := newVaneGroupForTest(clock, 16, time.Hour, alpha)
	group.flow.enabled = true
	group.flow.domains = []string{"example.com"}
	group.beforeDeliverHook = func() { _ = group.Close() }

	metadata := &C.Metadata{Host: "www.example.com", DstPort: 443, NetWork: C.TCP}
	conn, err := group.DialContext(context.Background(), metadata)
	require.Nil(t, conn)
	require.ErrorIs(t, err, errVaneClosed)
	underlying.mu.Lock()
	closes := underlying.closeCalls
	underlying.mu.Unlock()
	require.Equal(t, 1, closes, "the undelivered raw conn must be closed exactly once")
	group.flowsMu.Lock()
	flowCount := len(group.flowSet)
	group.flowsMu.Unlock()
	require.Zero(t, flowCount, "no flow may stay registered on the closed group")
}
