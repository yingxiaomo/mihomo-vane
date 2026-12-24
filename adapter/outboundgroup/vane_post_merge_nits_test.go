package outboundgroup

import (
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// TestVaneDialSuccessRacingCloseBooksNothing pins the success-side #256 fence:
// a success that lands after Close/reload must not book the shared
// node-profile sample. The positive control proves the same call books when
// the group is alive, so the assertion cannot pass vacuously.
func TestVaneDialSuccessRacingCloseBooksNothing(t *testing.T) {
	metadata := &C.Metadata{NetWork: C.TCP, Host: "race.example", DstPort: 443}

	t.Run("closed group books nothing", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := newVaneTestProxy("alpha", true, true)
		group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)
		require.NoError(t, group.Close())

		group.recordDialSuccessEpoch(metadata, vaneTransportTCP, "alpha", "test:alpha", 0, clock.Now())

		group.mu.Lock()
		var successes uint64
		if state := group.nodes["alpha"]; state != nil {
			successes = state.successCount
		}
		group.mu.Unlock()
		require.Zero(t, successes, "a retired group must not book a success sample")
	})

	t.Run("live group books the success", func(t *testing.T) {
		clock := newVaneConnTestClock()
		a := newVaneTestProxy("alpha", true, true)
		group, _ := newVaneGroupForTest(clock, 100, time.Hour, a)
		defer func() { _ = group.Close() }()

		group.recordDialSuccessEpoch(metadata, vaneTransportTCP, "alpha", "test:alpha", 0, clock.Now())

		group.mu.Lock()
		var successes uint64
		if state := group.nodes["alpha"]; state != nil {
			successes = state.successCount
		}
		group.mu.Unlock()
		require.Equal(t, uint64(1), successes, "a live group books the success sample")
	})
}

// TestVaneGeoRuleNegativeCacheClearedOnSuccess pins the #291 review nit: a
// successful prewarm must drop the negative entry. A no-op clear would
// otherwise go unnoticed until the next reload.
func TestVaneGeoRuleNegativeCacheClearedOnSuccess(t *testing.T) {
	var siteLoads, ipLoads atomic.Int32
	installFailingGeoLoader(t, &siteLoads, &ipLoads)

	good := vaneFamilyRule{kind: vaneRuleGeoSite, value: "vane-nits-good-site"}
	key := vaneRuleNameKey{vaneRuleGeoSite, good.value}
	vaneGeoRuleLoadFailedUntil.Store(key, time.Now().Add(time.Hour))
	t.Cleanup(func() { vaneGeoRuleLoadFailedUntil.Delete(key) })

	prewarmVaneGeoRules([]vaneFamilyRule{good})
	_, still := vaneGeoRuleLoadFailedUntil.Load(key)
	require.False(t, still, "a successful prewarm clears the negative entry")
}

// TestVaneGeoRuleRetryIntervalPinned pins the negative-cache TTL literal so a
// silent change to the retry window fails a test instead of only the review.
func TestVaneGeoRuleRetryIntervalPinned(t *testing.T) {
	require.Equal(t, time.Minute, vaneGeoRuleRetryInterval)
}

// TestVaneGeoRuleNegativeCacheTargetScope pins the #291 review nit on the
// reconnect-domains path: targetScopeKey honours the negative cache, and a
// successful prewarmVaneGeoSites clears it so the next resolve matches again.
// The loader caches a successful matcher, so the observable proof of "cleared"
// is that the resolve stops being suppressed and returns the category scope.
func TestVaneGeoRuleNegativeCacheTargetScope(t *testing.T) {
	var siteLoads, ipLoads atomic.Int32
	installFailingGeoLoader(t, &siteLoads, &ipLoads)

	group, _ := newVaneGroupForTest(newVaneConnTestClock(), 100, time.Hour, newVaneTestProxy("alpha", true, true))
	defer func() { _ = group.Close() }()

	category := "vane-nits-good-cat"
	group.flow.geoSites = []string{category}
	key := vaneRuleNameKey{vaneRuleGeoSite, category}
	vaneGeoRuleLoadFailedUntil.Store(key, time.Now().Add(time.Hour))
	t.Cleanup(func() { vaneGeoRuleLoadFailedUntil.Delete(key) })

	group.targetScopeKey("suppressed.example", 443)
	require.Zero(t, siteLoads.Load(), "a suppressed category must not load")

	prewarmVaneGeoSites([]string{category})
	require.Equal(t, int32(1), siteLoads.Load(), "prewarm loads the category once")
	_, still := vaneGeoRuleLoadFailedUntil.Load(key)
	require.False(t, still, "a successful prewarm clears the entry")

	scope := group.targetScopeKey("warmed."+category+".example", 443)
	require.Equal(t, "geosite:"+category, scope.target, "a cleared entry resolves the GEOSITE scope")
}
