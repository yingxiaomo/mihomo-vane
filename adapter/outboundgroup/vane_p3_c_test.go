package outboundgroup

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

// collectVaneLogLines drains sub for wait and returns the payloads containing
// substr. The log is process-global, so callers filter on a unique substring.
func collectVaneLogLines(t *testing.T, sub <-chan log.Event, substr string, wait time.Duration) []string {
	t.Helper()
	var lines []string
	deadline := time.After(wait)
	for {
		select {
		case event := <-sub:
			if strings.Contains(event.Payload, substr) {
				lines = append(lines, event.Payload)
			}
		case <-deadline:
			return lines
		}
	}
}

// #246: a typo'd RULE-SET/GEOSITE/GEOIP name used to never match and never
// say so. The match stays fail-open, but the first unresolvable attempt now
// warns once per (kind, value).
func TestVaneP3C_UnresolvableRuleWarnsOnce(t *testing.T) {
	unique := func(prefix string) string {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}

	t.Run("RULE-SET typo warns once", func(t *testing.T) {
		name := unique("telegarm")
		rule := vaneFamilyRule{kind: vaneRuleRuleSet, value: name}
		metadata := &C.Metadata{Host: "example.test"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		// Filter on the warn itself, not the bare name: the geodata loader
		// also logs the name on its own line.
		warn := `Vane family rule RULE-SET "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
	})

	t.Run("GEOSITE typo warns once", func(t *testing.T) {
		name := unique("category-typo")
		rule := vaneFamilyRule{kind: vaneRuleGeoSite, value: name}
		metadata := &C.Metadata{Host: "api.openai.com"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		warn := `Vane family rule GEOSITE "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
	})

	t.Run("GEOIP typo warns once, missing IP does not warn", func(t *testing.T) {
		oldHome := C.Path.HomeDir()
		C.SetHomeDir(t.TempDir())
		t.Cleanup(func() { C.SetHomeDir(oldHome) })
		name := unique("category-typo")
		rule := vaneFamilyRule{kind: vaneRuleGeoIP, value: name}
		metadata := &C.Metadata{DstIP: netip.MustParseAddr("8.8.8.8")}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		warn := `Vane family rule GEOIP "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
		// No DstIP is a different "no match" — the category is never even
		// loaded, so it must not warn.
		require.False(t, vaneFamilyMatches(&C.Metadata{}, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond))
	})

	t.Run("registered provider matches with no warning", func(t *testing.T) {
		name := unique("streaming")
		oldProviders := tunnel.RuleProviders()
		oldRules := tunnel.Rules()
		provider := RP.NewRuleSetProvider(name, P.Domain, P.YamlRule, 0, nil,
			[]string{"+.streaming-provider.test"}, nil, nil)
		tunnel.UpdateRules(nil, nil, map[string]P.RuleProvider{name: provider})
		defer tunnel.UpdateRules(oldRules, nil, oldProviders)

		metadata := &C.Metadata{Host: "media.streaming-provider.test"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.True(t, vaneFamilyMatches(metadata, []vaneFamilyRule{
			{kind: vaneRuleRuleSet, value: name},
		}))
		require.Empty(t, collectVaneLogLines(t, sub, name, 300*time.Millisecond),
			"a resolvable name never warns")
	})
}
