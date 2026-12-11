package outboundgroup

import (
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// fakeGeoSiteLoader is a geodata LoaderImplementation that serves a tiny fixed
// GeoSite list and counts how often the database is read. It lets a test prove
// a category was pre-warmed into the loader's singleflight cache: a second load
// must not touch the loader again.
type fakeGeoSiteLoader struct {
	siteLoads *atomic.Int32
}

func (f fakeGeoSiteLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	f.siteLoads.Add(1)
	return []*router.Domain{{Type: router.Domain_Full, Value: "warmed." + list + ".example"}}, nil
}
func (f fakeGeoSiteLoader) LoadSiteByBytes([]byte, string) ([]*router.Domain, error) {
	return nil, nil
}
func (f fakeGeoSiteLoader) LoadIPByPath(string, string) ([]*router.CIDR, error) { return nil, nil }
func (f fakeGeoSiteLoader) LoadIPByBytes([]byte, string) ([]*router.CIDR, error) {
	return nil, nil
}

func installFakeGeoSiteLoader(t *testing.T, loads *atomic.Int32) {
	t.Helper()
	old := geodata.LoaderName()
	geodata.RegisterGeoDataLoaderImplementationCreator("vane-prewarm-test", func() geodata.LoaderImplementation {
		return fakeGeoSiteLoader{siteLoads: loads}
	})
	geodata.SetLoader("vane-prewarm-test")
	t.Cleanup(func() { geodata.SetLoader(old) })
}

// TestVanePrewarmGeoSitesCachesCategory pins the #254 review: prewarming a
// reconnect-domains GEOSITE category must resolve it once and leave the loader
// cache populated, so a later match (as targetScopeKey does inside the pick
// lock) is a cache hit, not another database read.
func TestVanePrewarmGeoSitesCachesCategory(t *testing.T) {
	var loads atomic.Int32
	installFakeGeoSiteLoader(t, &loads)
	cat := "vane-prewarm-cat-1"

	prewarmVaneGeoSites([]string{cat})
	require.Equal(t, int32(1), loads.Load(), "prewarm reads the database exactly once")

	matcher, err := geodata.LoadGeoSiteMatcher(cat)
	require.NoError(t, err)
	require.NotNil(t, matcher)
	require.Equal(t, int32(1), loads.Load(), "second load is a cache hit; the loader is not called again")
}

// TestVaneNewVanePrewarmsReconnectGeoSites pins the #254 review: NewVane must
// warm the reconnect-domains GEOSITE categories, not only the family/hash rules.
func TestVaneNewVanePrewarmsReconnectGeoSites(t *testing.T) {
	var loads atomic.Int32
	installFakeGeoSiteLoader(t, &loads)
	cat := "vane-prewarm-cat-2"

	group, err := NewVane(
		GroupCommonOption{Name: "vane-prewarm", URL: C.DefaultTestURL},
		VaneOption{Reconnect: true, ReconnectDomains: []string{"GEOSITE," + cat}},
		newVaneTestProxy("fallback", true, false), nil,
	)
	require.NoError(t, err)
	require.NotNil(t, group)
	defer group.Close()

	require.GreaterOrEqual(t, loads.Load(), int32(1),
		"NewVane prewarms the reconnect-domains GEOSITE category")
}
