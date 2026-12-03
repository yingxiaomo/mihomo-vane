package outboundgroup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// RACE-ORDER: after the ten-point flip the score is a 0-10 rate with higher
// wins. An ascending score sort here probed the worst candidates first, and
// the preflight cut (top 8) plus the selection cut (top 2) made the damage
// unrecoverable — the race only ever saw the worst nodes. The order must stay
// best-first.
func TestVaneRaceOrderPrefersHigherScore(t *testing.T) {
	high := vaneRaceCandidate{scoreMicros: 9_000_000, member: vaneMemberLease{name: "high"}}
	mid := vaneRaceCandidate{scoreMicros: 5_000_000, member: vaneMemberLease{name: "mid"}}
	low := vaneRaceCandidate{scoreMicros: 1_000_000, member: vaneMemberLease{name: "low"}}

	candidates := []vaneRaceCandidate{low, high, mid}
	sort.SliceStable(candidates, func(i, j int) bool {
		return orderRaceCandidatesLess(candidates[i], candidates[j])
	})
	require.Equal(t, []string{"high", "mid", "low"}, []string{
		candidates[0].member.name,
		candidates[1].member.name,
		candidates[2].member.name,
	})

	// Fresh evidence still outranks a bare score.
	evidence := vaneRaceCandidate{
		targetFresh: true, targetBPS: 2_000_000, scoreMicros: 1_000_000,
		member: vaneMemberLease{name: "evidence"},
	}
	candidates = []vaneRaceCandidate{high, evidence}
	sort.SliceStable(candidates, func(i, j int) bool {
		return orderRaceCandidatesLess(candidates[i], candidates[j])
	})
	require.Equal(t, "evidence", candidates[0].member.name)
}

type vanePreflightDialProxy struct {
	*vaneTestProxy
	addr string
}

func (p *vanePreflightDialProxy) Adapter() C.ProxyAdapter { return p }

func (p *vanePreflightDialProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(raw, p), nil
}

func newVanePreflightTLSEndpoint(t *testing.T, handler http.Handler) (*httptest.Server, *url.URL, *tls.Config) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	endpoint, err := url.Parse(server.URL)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	config := &tls.Config{ServerName: "127.0.0.1", RootCAs: pool, MinVersion: tls.VersionTLS12}
	return server, endpoint, config
}

func newVanePreflightProxyFor(t *testing.T, server *httptest.Server) *vanePreflightDialProxy {
	t.Helper()
	proxy := &vanePreflightDialProxy{vaneTestProxy: newVaneTestProxy("preflight-dial", true, true), addr: server.Listener.Addr().String()}
	return proxy
}

// The real preflight must accept a node that answers a bounded Range request
// quickly: dial, TLS handshake, and 256KB inside the budget.
func TestVanePreflightVaneCandidateRealEndpointPasses(t *testing.T) {
	payload := make([]byte, 512*1024)
	server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", "bytes 0-524287/524288")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload)
	}))
	proxy := newVanePreflightProxyFor(t, server)

	result := preflightVaneCandidateWithTLSConfig(t.Context(), proxy, endpoint, vaneRacingPreflightRangeBytes, tlsConfig)
	require.True(t, result.ok, "reason=%s", result.reason)
	require.EqualValues(t, vaneRacingPreflightRangeBytes, result.bytes)
}

// A node that never serves bytes for the Range request is rejected as non-2xx.
func TestVanePreflightVaneCandidateRealEndpointRejectsNon2xx(t *testing.T) {
	server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	proxy := newVanePreflightProxyFor(t, server)

	result := preflightVaneCandidateWithTLSConfig(t.Context(), proxy, endpoint, vaneRacingPreflightRangeBytes, tlsConfig)
	require.False(t, result.ok)
	require.Equal(t, "non-2xx", result.reason)
}

func TestVanePreflightVaneCandidateRealEndpointRejectsSlowStart(t *testing.T) {
	server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", "bytes 0-65535/65536")
		w.WriteHeader(http.StatusPartialContent)
		chunk := make([]byte, 8<<10)
		for i := 0; i < 8; i++ {
			// 64 KiB in 800ms is slow even with the relaxed high-RTT floor.
			time.Sleep(100 * time.Millisecond)
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	proxy := newVanePreflightProxyFor(t, server)

	result := preflightVaneCandidateWithTLSConfig(t.Context(), proxy, endpoint, vaneRacingPreflightRangeBytes, tlsConfig)
	require.False(t, result.ok)
	require.Equal(t, "slow-start", result.reason)
	require.EqualValues(t, 64<<10, result.bytes, "must judge a completed slow transfer, not a truncated one")
}

func TestVanePreflightRetries416AfterConnectionClose(t *testing.T) {
	server, endpoint, tlsConfig := newVanePreflightTLSEndpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Range") {
		case "bytes=0-524287":
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Range", "bytes */8192")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		case "bytes=0-8191":
			w.Header().Set("Content-Range", "bytes 0-8191/8192")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(make([]byte, 8<<10))
		default:
			t.Errorf("unexpected Range: %q", r.Header.Get("Range"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	proxy := newVanePreflightProxyFor(t, server)

	result := preflightVaneCandidateWithTLSConfig(t.Context(), proxy, endpoint, vaneRacingPreflightRangeBytes, tlsConfig)
	require.True(t, result.ok, "reason=%s", result.reason)
	require.EqualValues(t, 8<<10, result.bytes)
}

func bytesReader(b []byte) io.Reader { return &byteSliceReader{b: b} }

type byteSliceReader struct {
	b []byte
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// PROBE-CAP: guard the probe and preflight byte budgets against accidental
// regressions — the 8MB probe cap and the 512KB preflight window are the
// flow-budget guarantees the racing design stands on.
func TestVaneProbeCapConstants(t *testing.T) {
	require.EqualValues(t, 8*1024*1024, vaneRacingProbeByteCap)
	require.EqualValues(t, 512*1024, vaneRacingPreflightRangeBytes)
}

// A racing-url advertising fewer bytes than the preflight window must clamp
// the Range, or every preflight would fail with an empty body.
func TestVanePreflightRangeForClampsToEndpoint(t *testing.T) {
	small, _ := url.Parse("https://speed.cloudflare.com/__down?bytes=131072")
	require.EqualValues(t, 131072, vanePreflightRangeFor(small))
	big, _ := url.Parse("https://speed.cloudflare.com/__down?bytes=33554432")
	require.EqualValues(t, vaneRacingPreflightRangeBytes, vanePreflightRangeFor(big))
	noQuery, _ := url.Parse("https://speed.cloudflare.com/__down")
	require.EqualValues(t, vaneRacingPreflightRangeBytes, vanePreflightRangeFor(noQuery))
}
