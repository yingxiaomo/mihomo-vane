package executor

import (
	"testing"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

// #313 PR-F item 74: re-applying the same config object must not close the
// vane groups it just published (they appear in both the old and new maps).
func TestVaneApplyConfigSameConfigTwiceKeepsGroupLive(t *testing.T) {
	cfg, err := ParseWithBytes(vaneRestartConfig("PR-F-TWICE"))
	require.NoError(t, err)
	ApplyConfig(cfg, true)
	ApplyConfig(cfg, true)

	proxy, ok := tunnel.Proxies()["PR-F-TWICE"]
	require.True(t, ok)
	group, ok := proxy.Adapter().(*outboundgroup.Vane)
	require.True(t, ok)
	require.False(t, group.VaneDiagnostics().Runtime.Closed,
		"the live group must not be closed by re-applying its own config")
}
