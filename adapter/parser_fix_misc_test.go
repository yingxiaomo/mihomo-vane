package adapter

import (
	"testing"

	"github.com/metacubex/mihomo/common/yaml"

	"github.com/stretchr/testify/require"
)

func fixMiscProxyIdentity(t *testing.T, mapping map[string]any) string {
	t.Helper()
	proxy, err := ParseProxy(mapping, WithProviderName("provider-a"))
	require.NoError(t, err, "identity derivation must never fail ParseProxy")
	identified, ok := proxy.(interface{ PersistentIdentity() string })
	require.True(t, ok)
	return identified.PersistentIdentity()
}

// FIX-MISC M3: an unknown field the decoder ignores (here a map with an
// integer key, which yaml.v3 decodes as map[any]any) must not fail ParseProxy,
// and the identity must stay deterministic so persisted learning survives.
func TestPersistentProxyIdentityToleratesNonStringMapKeys(t *testing.T) {
	const config = `
name: alpha
type: ss
server: 127.0.0.1
port: 8388
cipher: aes-128-gcm
password: secret
x-meta:
  1: foo
  true: bar
`
	parse := func(t *testing.T) map[string]any {
		t.Helper()
		mapping := map[string]any{}
		require.NoError(t, yaml.Unmarshal([]byte(config), &mapping))
		return mapping
	}
	first := fixMiscProxyIdentity(t, parse(t))
	require.Contains(t, first, "proxy-config-v1:")
	require.Equal(t, first, fixMiscProxyIdentity(t, parse(t)), "the same config must always yield the same identity")

	base := map[string]any{"name": "alpha", "type": "socks5", "server": "127.0.0.1", "port": 1080}
	withKey := func(meta map[any]any) map[string]any {
		mapping := map[string]any{"x-meta": meta}
		for key, value := range base {
			mapping[key] = value
		}
		return mapping
	}
	intKey := fixMiscProxyIdentity(t, withKey(map[any]any{1: "foo"}))
	stringKey := fixMiscProxyIdentity(t, withKey(map[any]any{"1": "foo"}))
	require.NotEqual(t, intKey, stringKey, "1 and \"1\" are different keys")
	require.Equal(t, intKey, fixMiscProxyIdentity(t, withKey(map[any]any{1: "foo"})))
	require.NotEqual(t, intKey, fixMiscProxyIdentity(t, withKey(map[any]any{1: "bar"})), "values under non-string keys still count")
	require.Equal(t,
		fixMiscProxyIdentity(t, withKey(map[any]any{1: "a", 2: "b", 3: "c", "x": 4})),
		fixMiscProxyIdentity(t, withKey(map[any]any{"x": 4, 3: "c", 2: "b", 1: "a"})),
		"entry order must not affect identity")
}

// FIX-MISC M3: values no decoder produces (func, chan) are hashed by type, not
// rejected and not replaced by a random instance identity.
func TestPersistentProxyIdentityToleratesUnhashableValues(t *testing.T) {
	mapping := func() map[string]any {
		return map[string]any{
			"name": "alpha", "type": "socks5", "server": "127.0.0.1", "port": 1080,
			"x-func": func() {}, "x-chan": make(chan int),
		}
	}
	first := fixMiscProxyIdentity(t, mapping())
	require.Contains(t, first, "proxy-config-v1:")
	require.Equal(t, first, fixMiscProxyIdentity(t, mapping()))
}

// FIX-MISC M3: string-keyed mappings keep the v1 encoding byte for byte, so
// every identity persisted before the fix still matches after it. The digest
// below was produced by the pre-fix encoder.
func TestPersistentProxyIdentityStringKeyEncodingIsStable(t *testing.T) {
	mapping := map[string]any{
		"name": "alpha", "type": "socks5", "server": "127.0.0.1", "port": 1080,
		"username": "user", "password": "secret-one",
		"smux":    map[string]any{"enabled": false},
		"alpn":    []any{"h2", "http/1.1"},
		"weight":  1.5,
		"udp":     true,
		"missing": nil,
	}
	require.Equal(t, "proxy-config-v1:oUPdt8uzrJQhGEMoNkas8V8gEnM4uhbl7NnTHZKmaMs", fixMiscProxyIdentity(t, mapping))
}
