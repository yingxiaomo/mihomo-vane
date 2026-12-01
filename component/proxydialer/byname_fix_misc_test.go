package proxydialer

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

var errFixMiscStubDial = errors.New("stub proxy reached")

type fixMiscStubProxy struct {
	C.Proxy
}

func (fixMiscStubProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, errFixMiscStubDial
}

func (fixMiscStubProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, errFixMiscStubDial
}

type fixMiscTableTunnel struct {
	C.Tunnel
	proxies     map[string]C.Proxy
	tableCopies atomic.Int32
}

func (t *fixMiscTableTunnel) Proxies() map[string]C.Proxy {
	t.tableCopies.Add(1)
	return t.proxies
}

type fixMiscLookupTunnel struct {
	fixMiscTableTunnel
}

func (t *fixMiscLookupTunnel) ProxyByName(name string) (C.Proxy, bool) {
	proxy, ok := t.proxies[name]
	return proxy, ok
}

// FIX-MISC M5: a dialer-proxy resolved by name must look up one entry, not
// copy the whole proxy table on every dial, whenever the tunnel offers a
// lookup; tunnels without one keep working through Proxies().
func TestByNameProxyDialerUsesSingleLookup(t *testing.T) {
	newLookup := func() *fixMiscLookupTunnel {
		return &fixMiscLookupTunnel{fixMiscTableTunnel{proxies: map[string]C.Proxy{"relay": fixMiscStubProxy{}}}}
	}

	t.Run("dial uses the lookup", func(t *testing.T) {
		tunnel := newLookup()
		_, err := NewByName("relay", tunnel).DialContext(context.Background(), "tcp", "example.com:443")
		require.ErrorIs(t, err, errFixMiscStubDial)
		require.Zero(t, tunnel.tableCopies.Load(), "a single lookup must not copy the proxy table")
	})

	t.Run("listen packet uses the lookup", func(t *testing.T) {
		tunnel := newLookup()
		_, err := NewByName("relay", tunnel).ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("1.1.1.1:53"))
		require.ErrorIs(t, err, errFixMiscStubDial)
		require.Zero(t, tunnel.tableCopies.Load())
	})

	t.Run("missing name is reported", func(t *testing.T) {
		_, err := NewByName("absent", newLookup()).DialContext(context.Background(), "tcp", "example.com:443")
		require.ErrorContains(t, err, "proxyName[absent] not found")
	})

	t.Run("tunnel without lookup falls back to the table", func(t *testing.T) {
		tunnel := &fixMiscTableTunnel{proxies: map[string]C.Proxy{"relay": fixMiscStubProxy{}}}
		_, err := NewByName("relay", tunnel).DialContext(context.Background(), "tcp", "example.com:443")
		require.ErrorIs(t, err, errFixMiscStubDial)
		require.Equal(t, int32(1), tunnel.tableCopies.Load())
	})
}
