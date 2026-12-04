package tunnel

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type fixMiscStubProxy struct {
	C.Proxy
}

// FIX-MISC M5: ProxyByName reads one entry under the config lock and the
// Tunnel value exposes it, so by-name dialers skip the Proxies() clone.
func TestProxyByName(t *testing.T) {
	previous := Proxies()
	previousProviders := Providers()
	t.Cleanup(func() { UpdateProxies(previous, previousProviders) })

	relay := &fixMiscStubProxy{}
	UpdateProxies(map[string]C.Proxy{"relay": relay}, map[string]P.ProxyProvider{})

	got, ok := ProxyByName("relay")
	require.True(t, ok)
	require.Same(t, C.Proxy(relay), got)
	_, ok = ProxyByName("absent")
	require.False(t, ok)

	lookup, ok := any(Tunnel).(interface {
		ProxyByName(string) (C.Proxy, bool)
	})
	require.True(t, ok, "the Tunnel value must offer the single-entry lookup")
	got, ok = lookup.ProxyByName("relay")
	require.True(t, ok)
	require.Same(t, C.Proxy(relay), got)
}

// Rule matching asks for one provider by name on every connection; the
// single-entry lookup must see the same registry RuleProviders clones.
func TestRuleProviderByName(t *testing.T) {
	snapshotTunnelRules(t)
	setTunnelRulesForTest(nil, map[string]P.RuleProvider{"geo": nil})

	_, ok := RuleProviderByName("geo")
	require.True(t, ok)
	_, ok = RuleProviderByName("absent")
	require.False(t, ok)
}
