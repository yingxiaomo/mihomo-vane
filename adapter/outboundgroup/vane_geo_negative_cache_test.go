package outboundgroup

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// failingGeoLoader counts database reads and fails for any list whose name
// contains "bad", mimicking a misspelled category: the real loader forgets
// load errors, so without a negative cache every match retries the read.
type failingGeoLoader struct {
	siteLoads *atomic.Int32
	ipLoads   *atomic.Int32
}

func (f failingGeoLoader) LoadSiteByPath(_, list string) ([]*router.Domain, error) {
	f.siteLoads.Add(1)
	if strings.Contains(list, "bad") {
		return nil, errors.New("list not found")
	}
	return []*router.Domain{{Type: router.Domain_Full, Value: "warmed." + list + ".example"}}, nil
}
func (f failingGeoLoader) LoadSiteByBytes([]byte, string) ([]*router.Domain, error) {
	return nil, nil
}
func (f failingGeoLoader) LoadIPByPath(_, country string) ([]*router.CIDR, error) {
	f.ipLoads.Add(1)
	if strings.Contains(country, "bad") {
		return nil, errors.New("country not found")
	}
	return []*router.CIDR{{Ip: []byte{203, 0, 113, 0}, Prefix: 24}}, nil
}
func (f failingGeoLoader) LoadIPByBytes([]byte, string) ([]*router.CIDR, error) {
	return nil, nil
}

func installFailingGeoLoader(t *testing.T, siteLoads, ipLoads *atomic.Int32) {
	t.Helper()
	old := geodata.LoaderName()
	geodata.RegisterGeoDataLoaderImplementationCreator("vane-negative-cache-test", func() geodata.LoaderImplementation {
		return failingGeoLoader{siteLoads: siteLoads, ipLoads: ipLoads}
	})
	geodata.SetLoader("vane-negative-cache-test")
	t.Cleanup(func() { geodata.SetLoader(old) })
}

// TestVaneGeoRuleNegativeCache pins #265: a misspelled GEOSITE/GEOIP name
// must not retry the geodata load on every match. The first failure is
// remembered for vaneGeoRuleRetryInterval; correct names are unaffected, a
// prewarm failure suppresses the first match too, and once the interval
// passes the load is retried (a fixed database recovers without restart).
func TestVaneGeoRuleNegativeCache(t *testing.T) {
	var siteLoads, ipLoads atomic.Int32
	installFailingGeoLoader(t, &siteLoads, &ipLoads)

	badSite := vaneFamilyRule{kind: vaneRuleGeoSite, value: "vane-neg-bad-site"}
	metadata := &C.Metadata{Host: "example.com"}
	require.False(t, badSite.matches(metadata))
	require.Equal(t, int32(1), siteLoads.Load(), "first match attempts the load")
	require.False(t, badSite.matches(metadata))
	require.False(t, badSite.matches(metadata))
	require.Equal(t, int32(1), siteLoads.Load(), "misspelled GEOSITE name must not retry the load per match")

	badIP := vaneFamilyRule{kind: vaneRuleGeoIP, value: "vane-neg-bad-ip"}
	ipMetadata := &C.Metadata{DstIP: netip.MustParseAddr("203.0.113.7")}
	require.False(t, badIP.matches(ipMetadata))
	require.False(t, badIP.matches(ipMetadata))
	require.Equal(t, int32(1), ipLoads.Load(), "misspelled GEOIP name must not retry the load per match")

	// A correct name still resolves and matches.
	goodSite := vaneFamilyRule{kind: vaneRuleGeoSite, value: "vane-neg-good-site"}
	require.True(t, goodSite.matches(&C.Metadata{Host: "warmed.vane-neg-good-site.example"}))
	goodIP := vaneFamilyRule{kind: vaneRuleGeoIP, value: "vane-neg-good-ip"}
	require.True(t, goodIP.matches(ipMetadata))

	// A prewarm failure is remembered too: the first match does not retry.
	prewarmedBad := vaneFamilyRule{kind: vaneRuleGeoSite, value: "vane-neg-bad-prewarmed"}
	before := siteLoads.Load()
	prewarmVaneGeoRules([]vaneFamilyRule{prewarmedBad})
	require.Equal(t, before+1, siteLoads.Load(), "prewarm attempts the load once")
	require.False(t, prewarmedBad.matches(metadata))
	require.Equal(t, before+1, siteLoads.Load(), "match after a failed prewarm must not retry immediately")

	// Once the retry interval passes, the load is attempted again.
	vaneGeoRuleLoadFailedUntil.Store(vaneRuleNameKey{vaneRuleGeoSite, badSite.value}, time.Now().Add(-time.Second))
	before = siteLoads.Load()
	require.False(t, badSite.matches(metadata))
	require.Equal(t, before+1, siteLoads.Load(), "expired negative entry retries the load")
}
