package outboundgroup

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestVaneFlowRTTDegradedLocked covers rttDegradedLocked, which had no test:
// a latency is "degraded" only when there is a baseline and the reading sits at
// least vaneDefaultHighLatency above it.
func TestVaneFlowRTTDegradedLocked(t *testing.T) {
	var f vaneFlow
	require.False(t, f.rttDegradedLocked(100*time.Millisecond), "no baseline -> never degraded")

	f.rttBaseline = 100 * time.Millisecond
	require.False(t, f.rttDegradedLocked(50*time.Millisecond), "below baseline is not degraded")
	require.False(t, f.rttDegradedLocked(100*time.Millisecond), "equal to baseline is not degraded")
	require.False(t, f.rttDegradedLocked(100*time.Millisecond+vaneDefaultHighLatency), "exactly at the threshold is not degraded")
	require.True(t, f.rttDegradedLocked(100*time.Millisecond+vaneDefaultHighLatency+time.Millisecond), "above the threshold is degraded")
	require.False(t, f.rttDegradedLocked(0), "zero latency is not degraded")
}

// TestVanePreflightVaneCandidateInvalidRequest covers the preflightVaneCandidate
// wrapper directly (it was only exercised via its WithTLSConfig variant): every
// invalid request shape must short-circuit to reason "invalid-request".
func TestVanePreflightVaneCandidateInvalidRequest(t *testing.T) {
	ctx := t.Context()
	require.Equal(t, "invalid-request", preflightVaneCandidate(ctx, nil, nil, 0).reason,
		"nil proxy/endpoint is invalid")

	httpURL, err := url.Parse("http://example.com/file")
	require.NoError(t, err)
	require.Equal(t, "invalid-request",
		preflightVaneCandidate(ctx, newVaneTestProxy("a", true, true), httpURL, 1024).reason,
		"a non-HTTPS endpoint is invalid")

	httpsURL, err := url.Parse("https://example.com/file")
	require.NoError(t, err)
	require.Equal(t, "invalid-request",
		preflightVaneCandidate(ctx, newVaneTestProxy("a", true, true), httpsURL, 0).reason,
		"a zero byte limit is invalid")
}

// TestVaneLivenessVanePath covers livenessVanePath, which had no test: no node is
// dead, a non-443 port is "up" once the dial succeeds, and a 443 path must
// complete a TLS handshake.
func TestVaneLivenessVanePath(t *testing.T) {
	ctx := t.Context()
	require.False(t, livenessVanePath(ctx, nil, "example.com", 443), "no node -> dead")

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	proxy := &vanePreflightDialProxy{
		vaneTestProxy: newVaneTestProxy("live", true, true),
		addr:          server.Listener.Addr().String(),
	}

	require.True(t, livenessVanePath(ctx, proxy, "127.0.0.1", 8443), "non-443: a completed dial is enough")
	require.True(t, livenessVanePath(ctx, proxy, "127.0.0.1", 443), "443: TLS handshake against the endpoint succeeds")

	// Reverse control: a plain-HTTP endpoint on 443 cannot complete a TLS
	// handshake, so the path must be reported dead. This case fails if the
	// handshake step is ever dropped from livenessVanePath.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(plain.Close)
	plainProxy := &vanePreflightDialProxy{
		vaneTestProxy: newVaneTestProxy("plain", true, true),
		addr:          plain.Listener.Addr().String(),
	}
	require.False(t, livenessVanePath(ctx, plainProxy, "127.0.0.1", 443), "443 over plain HTTP fails the TLS handshake -> dead")
}
