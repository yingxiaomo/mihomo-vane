package outboundgroup

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// TestVanePrewarmGeoRulesFailClosed: prewarming GEOSITE/GEOIP rules on a host
// with no geodata database must not panic, must be safe to call repeatedly, and
// must leave matching fail-closed exactly as before. Non-geo rules are ignored.
func TestVanePrewarmGeoRulesFailClosed(t *testing.T) {
	geoSite := vaneFamilyRule{kind: vaneRuleGeoSite, value: "category-openai"}
	geoIP := vaneFamilyRule{kind: vaneRuleGeoIP, value: "telegram"}
	domain := vaneFamilyRule{kind: vaneRuleDomain, value: "example.test"}
	network := vaneFamilyRule{kind: vaneRuleNetwork}

	// Repeated and nil calls must be no-ops for anything but the geodata rules.
	require.NotPanics(t, func() {
		prewarmVaneGeoRules([]vaneFamilyRule{geoSite, geoIP, domain, network})
		prewarmVaneGeoRules([]vaneFamilyRule{geoSite, geoIP})
		prewarmVaneGeoRules(nil)
	})

	// No database: both geodata rules stay fail-closed and quiet.
	metadata := &C.Metadata{Host: "api.openai.com"}
	require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{geoSite}),
		"GEOSITE stays fail-closed without a database")
	require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{geoIP}),
		"GEOIP needs a DstIP and stays fail-closed without a database")

	// Prewarming a non-geo rule leaves the ordinary match path untouched.
	require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{domain}))
}
