package outboundgroup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	A "github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type vaneNetworkTestProxy struct {
	*vaneTestProxy
	dials atomic.Int32
}

func newVaneNetworkTestProxy(name string) *vaneNetworkTestProxy {
	return &vaneNetworkTestProxy{vaneTestProxy: newVaneTestProxy(name, true, true)}
}

func (p *vaneNetworkTestProxy) Adapter() C.ProxyAdapter { return p }
func (p *vaneNetworkTestProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	p.dials.Add(1)
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(raw, p), nil
}

func configureVaneSwitchForTest(t *testing.T, group *Vane, mode vaneSwitchMode) {
	t.Helper()
	enabled := mode == vaneSwitchLive
	config, err := newVaneRacingConfig(VaneOption{Vane: &enabled})
	require.NoError(t, err)
	group.racing = config
	// Like the preflight, the production liveness handshake and capacity
	// probe would dial out from a fake node; tests that exercise them inject
	// their own.
	group.racing.preflight = nil
	group.racing.liveness = nil
	group.racing.capacity = nil
	group.switchMode = mode
}

// RACE-CONFIG-001: omitted means enabled; false is diagnostic-only.
func TestVaneRacingConfig(t *testing.T) {
	fallback := newVaneTestProxy("fallback", true, false)
	group, err := NewVane(GroupCommonOption{Name: "vane"}, VaneOption{}, fallback, nil)
	require.NoError(t, err)
	require.Equal(t, vaneSwitchLive, group.switchMode)
	require.Equal(t, "unknown", vaneSwitchMode(255).String())
	require.Equal(t, "https://speed.cloudflare.com/__down?bytes=33554432", group.racing.url.String())
	require.Equal(t, vaneDefaultRacingBudgetMBHour*1024*1024, group.racing.budgetBytesHour)

	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			configured, err := NewVane(GroupCommonOption{Name: "vane"}, VaneOption{
				Vane: &enabled, RacingURL: "https://example.com/download",
			}, fallback, nil)
			require.NoError(t, err)
			require.Equal(t, vaneDefaultRacingBudgetMBHour*1024*1024, configured.racing.budgetBytesHour)
		})
	}
	for _, option := range []VaneOption{
		{RacingURL: "http://example.com/file"},
		{RacingURL: "https://user:pass@example.com/file"},
		{RacingURL: "https:///missing-host"},
	} {
		_, err := NewVane(GroupCommonOption{Name: "vane"}, option, fallback, nil)
		require.Error(t, err)
	}

	proxyMap := map[string]C.Proxy{
		"COMPATIBLE": A.NewProxy(outbound.NewBase(outbound.BaseOption{Name: "COMPATIBLE", Type: C.Compatible})),
		"fallback":   fallback,
		"alpha":      newVaneTestProxy("alpha", true, true),
	}
	parsed, err := ParseProxyGroup(map[string]any{
		"name": "vane-racing", "type": "vane", "proxies": []string{"alpha"}, "empty-fallback": "fallback",
		"vane": false, "racing-url": "https://example.com/probe",
	}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, vaneSwitchObserve, parsed.(*Vane).switchMode)
	require.Equal(t, vaneDefaultRacingBudgetMBHour*1024*1024, parsed.(*Vane).racing.budgetBytesHour)
}

// RACE-PROBE-001: probe byte/time boundaries are repeatable and charge real bytes.
func TestVaneRacingProbe(t *testing.T) {
	payload := make([]byte, 128*1024)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/cap":
			_, _ = writer.Write(payload)
		case "/early":
			_, _ = writer.Write(payload[:16*1024])
		case "/zero":
			return
		case "/status":
			writer.WriteHeader(http.StatusServiceUnavailable)
		case "/slow":
			writer.WriteHeader(http.StatusOK)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		}
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool}
	proxy := newVaneNetworkTestProxy("probe")
	parse := func(path string) *url.URL {
		endpoint, err := url.Parse(server.URL + path)
		require.NoError(t, err)
		return endpoint
	}

	result := probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse("/cap"), 64*1024, tlsConfig)
	// P2-8: a 64KiB window is below vaneRacingProbeMinEvidenceBytes and is read
	// in milliseconds, so it is a floor artifact, not a distinguishable window.
	require.False(t, result.valid)
	require.Equal(t, "insufficient-window", result.reason)
	require.False(t, result.capHit)
	require.Equal(t, int64(64*1024), result.bytes)
	require.Zero(t, result.lowerBoundBPS)

	result = probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse("/early"), 64*1024, tlsConfig)
	require.False(t, result.valid)
	require.Equal(t, "early-eof", result.reason)
	require.Equal(t, int64(16*1024), result.bytes)

	result = probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse("/zero"), 64*1024, tlsConfig)
	require.Equal(t, "zero-bytes", result.reason)
	result = probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse("/status"), 64*1024, tlsConfig)
	require.Equal(t, "non-2xx", result.reason)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	result = probeVaneCapabilityWithTLSConfig(ctx, proxy, parse("/slow"), 64*1024, tlsConfig)
	require.False(t, result.valid)
	// Which phase the 50ms budget interrupts depends on the runner: a fast
	// host finishes the handshake and stalls on the body (read-timeout), a
	// slow one never finishes the handshake (tls-timeout). The contract is
	// "a stalled endpoint yields no measurement", not a specific phase.
	require.Contains(t, []string{"read-timeout", "canceled", "tls-timeout", "header-timeout", "dial-timeout", "write-timeout"}, result.reason)
	require.Equal(t, int32(5), proxy.dials.Load(), "each probe must dial the selected challenger directly")
}

// PROBE-LIMIT-01: a racing endpoint whose body is shorter than the probe
// window caps the probe and its reservation at that size. The fixed window
// read every such body to an early-eof and still reserved the full 8MB for it.
func TestVaneRacingProbeLimitFollowsEndpointSize(t *testing.T) {
	parse := func(raw string) *url.URL {
		endpoint, err := url.Parse(raw)
		require.NoError(t, err)
		return endpoint
	}
	for _, test := range []struct {
		raw   string
		limit int64
	}{
		{raw: "https://speed.example/__down?bytes=1048576", limit: 1 << 20},
		{raw: "https://speed.example/__down?bytes=33554432", limit: vaneRacingProbeByteCap},
		{raw: "https://speed.example/__down", limit: vaneRacingProbeByteCap},
		{raw: "https://speed.example/__down?bytes=abc", limit: vaneRacingProbeByteCap},
	} {
		require.Equal(t, test.limit, vaneProbeLimitFor(parse(test.raw)), test.raw)
	}
	require.Equal(t, int64(256*1024), vanePreflightRangeFor(parse("https://speed.example/__down?bytes=262144")))
	require.Equal(t, vaneRacingPreflightRangeBytes, vanePreflightRangeFor(parse("https://speed.example/__down?bytes=1048576")))

	// The reservation follows: two probes on a 1MB endpoint hold 2MB, not 16MB.
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true))
	t.Cleanup(func() { _ = group.Close() })
	group.racing.budgetBytesHour = vaneDefaultRacingBudgetMBHour << 20
	group.racing.url = parse("https://speed.example/__down?bytes=1048576")
	require.Equal(t, []int64{1 << 20, 1 << 20}, vaneTicketBytes(group.reserveRaceBudget(2, clock.Now())))

	// And a real probe of a short body now ends in a valid cap-hit.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(make([]byte, 32*1024))
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	endpoint := parse(server.URL + "/__down?bytes=32768")
	result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, vaneProbeLimitFor(endpoint), &tls.Config{RootCAs: pool})
	// P2-8: a 32KiB window cannot be told apart from the 100ms floor, so it must
	// not produce a capability even though the reservation was honoured.
	require.False(t, result.valid, result.reason)
	require.Equal(t, "insufficient-window", result.reason)
	require.False(t, result.capHit)
	require.Equal(t, int64(32*1024), result.bytes)
}

// PROBE-BOUND-001: the measurement floor keeps a tiny body-read window from
// inflating a proven lower bound; clamping errs low by design.
func TestVaneProbeBoundDuration(t *testing.T) {
	require.Equal(t, vaneRacingProbeMinDuration, vaneProbeBoundDuration(0))
	require.Equal(t, vaneRacingProbeMinDuration, vaneProbeBoundDuration(time.Nanosecond))
	require.Equal(t, vaneRacingProbeMinDuration, vaneProbeBoundDuration(vaneRacingProbeMinDuration-time.Nanosecond))
	require.Equal(t, vaneRacingProbeMinDuration, vaneProbeBoundDuration(vaneRacingProbeMinDuration))
	require.Equal(t, 150*time.Millisecond, vaneProbeBoundDuration(150*time.Millisecond))
}

// PROBE-BOUND-001: when the header consumes most of the probe budget the
// body-read window shrinks to milliseconds, and without the 100ms measurement
// floor a 4KB body would report an inflated ~32Mbps bound. That bound feeds
// race verdicts, the capability cache and requiredBPS comparisons, so it must
// stay conservative in both lower-bound branches. On the cap-hit branch the
// gate is now byte-only (P2-8): a sub-window body is insufficient even when the
// read took longer than the floor. The read-timeout branch keeps a lower bound
// only for a body that is at least one identifiable window.
func TestVaneRacingProbeHeaderSlowBodyFastLowerBound(t *testing.T) {
	payload := make([]byte, vaneRacingProbeMinEvidenceBytes)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/slow-header-cap":
			// Header eats most of the 4s budget, then the body lands instantly:
			// the measured body window is milliseconds, and the exact byteLimit
			// makes the probe end in the cap-hit branch.
			time.Sleep(3500 * time.Millisecond)
			writer.Header().Set("Content-Length", fmt.Sprint(4096))
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(payload[:4096])
		case "/slow-header-stall":
			// Same shape, but the probe ends in the read-timeout branch. A
			// full identifiable window arrives, then the body stalls, so the
			// measured bytes are a genuine (conservative) lower bound.
			time.Sleep(3900 * time.Millisecond)
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(payload)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		}
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool}
	proxy := newVaneNetworkTestProxy("probe-bound")
	parse := func(path string) *url.URL {
		endpoint, err := url.Parse(server.URL + path)
		require.NoError(t, err)
		return endpoint
	}

	type probeOutcome struct {
		path   string
		result vaneProbeResult
	}
	outcomes := make(chan probeOutcome, 2)
	run := func(path string, byteLimit int64) {
		outcomes <- probeOutcome{path, probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse(path), byteLimit, tlsConfig)}
	}
	go run("/slow-header-cap", 4096)
	go run("/slow-header-stall", 4<<20)
	results := make(map[string]vaneProbeResult, 2)
	for i := 0; i < 2; i++ {
		outcome := <-outcomes
		results[outcome.path] = outcome.result
	}
	require.Equal(t, int32(2), proxy.dials.Load(), "each probe must dial the selected challenger directly")

	capResult := results["/slow-header-cap"]
	// P2-8: a slow header followed by an instant 4KB body burst only spans a
	// floor window, so it must not resolve to a capability (or decide a race).
	require.False(t, capResult.valid)
	require.Equal(t, "insufficient-window", capResult.reason)
	require.False(t, capResult.capHit)
	require.Equal(t, int64(4096), capResult.bytes)
	require.Zero(t, capResult.lowerBoundBPS)

	timeoutResult := results["/slow-header-stall"]
	require.True(t, timeoutResult.valid, "a full window read before the deadline still measures the node")
	require.Equal(t, "read-timeout", timeoutResult.reason)
	require.Equal(t, vaneRacingProbeMinEvidenceBytes, timeoutResult.bytes)
	require.GreaterOrEqual(t, timeoutResult.duration, vaneRacingProbeMinDuration, "the measurement floor must hold the duration")
	require.LessOrEqual(t, timeoutResult.lowerBoundBPS, 8_000_000.0,
		"a window over a near-expired budget must stay conservative")
	require.Positive(t, timeoutResult.lowerBoundBPS)
}

// PROBE-PARTIAL-001: a full identifiable window already read when the probe
// deadline fires is a proven lower bound, while a sub-window partial read,
// zero bytes, early-eof and read-error stay invalid.
func TestVaneRacingProbePartialReadIsLowerBound(t *testing.T) {
	payload := make([]byte, vaneRacingProbeMinEvidenceBytes)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/stall-after-bytes":
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(payload)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		case "/stall-after-small-bytes":
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(payload[:64*1024])
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		case "/stall-before-bytes":
			writer.WriteHeader(http.StatusOK)
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			<-request.Context().Done()
		case "/short-flush":
			// Content-Length promises more than is written, then the handler
			// returns: the client sees a read error, not a clean EOF.
			writer.Header().Set("Content-Length", fmt.Sprint(1<<20))
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(payload[:32*1024])
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
		}
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	proxy := newVaneNetworkTestProxy("probe-partial")
	parse := func(path string) *url.URL {
		endpoint, err := url.Parse(server.URL + path)
		require.NoError(t, err)
		return endpoint
	}

	// The budget must outlast the handshake and the response header on every
	// runner: those phases consume the same context, and a slow Windows runner
	// can burn a few hundred milliseconds before the body read even starts.
	// Only the body stall is what this case is about.
	partialCtx, partialCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer partialCancel()
	result := probeVaneCapabilityWithTLSConfig(partialCtx, proxy, parse("/stall-after-bytes"), 4<<20, &tls.Config{RootCAs: pool})
	require.True(t, result.valid, "a deadline after a full window arrived must still measure the node")
	require.Equal(t, "read-timeout", result.reason)
	require.False(t, result.capHit)
	require.Equal(t, vaneRacingProbeMinEvidenceBytes, result.bytes)
	require.Positive(t, result.lowerBoundBPS)
	require.LessOrEqual(t, result.lowerBoundBPS, 8_000_000.0,
		"a full window over a stalled deadline must stay conservative")

	// P2-8: a sub-window body read before the deadline is not evidence.
	smallCtx, smallCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer smallCancel()
	result = probeVaneCapabilityWithTLSConfig(smallCtx, proxy, parse("/stall-after-small-bytes"), 4<<20, &tls.Config{RootCAs: pool})
	require.False(t, result.valid, "a sub-window partial read must not measure the node")
	require.Equal(t, "insufficient-window", result.reason)
	require.Equal(t, int64(64*1024), result.bytes)
	require.Zero(t, result.lowerBoundBPS)

	zeroCtx, zeroCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer zeroCancel()
	result = probeVaneCapabilityWithTLSConfig(zeroCtx, proxy, parse("/stall-before-bytes"), 4<<20, &tls.Config{RootCAs: pool})
	require.False(t, result.valid, "no bytes means nothing was measured")
	// Which phase gives up depends on the runner: a slow host can still be
	// handshaking, and a heavily loaded one can fail the loopback dial outright
	// before the TLS layer even starts. The contract is "zero bytes is not a
	// measurement", not a specific phase, so every zero-byte failure mode is
	// accepted and the byte count below is what actually pins the contract.
	require.Contains(t,
		[]string{"read-timeout", "header-timeout", "tls-timeout", "write-timeout", "dial-timeout", "canceled", "dial-error"},
		result.reason)
	require.Zero(t, result.bytes)

	result = probeVaneCapabilityWithTLSConfig(t.Context(), proxy, parse("/short-flush"), 4<<20, &tls.Config{RootCAs: pool})
	require.False(t, result.valid, "a broken connection stays invalid even with bytes")
	require.Equal(t, "read-error", result.reason)
	require.Equal(t, int64(32*1024), result.bytes)
}

// PROBE-PARTIAL-001 + RACE-ENGINE-001: a partial (read-timeout) measurement is
// a real lower bound, so it can win when it clears the demand, and it still
// loses when it does not.
func TestVaneRacingPartialLowerBoundGatesOnDemand(t *testing.T) {
	t.Run("partial bound above demand wins", func(t *testing.T) {
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		beta := newVaneTestProxy("beta", true, true)
		gamma := newVaneTestProxy("gamma", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.racing.probe = func(_ context.Context, proxy C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
			if proxy.Name() == "beta" {
				return vaneProbeResult{valid: true, reason: "read-timeout", bytes: 256 * 1024, duration: 500 * time.Millisecond, lowerBoundBPS: 4_000_000}
			}
			return vaneProbeResult{reason: "read-timeout", bytes: 0, duration: time.Second}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-partial.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		resultCh := make(chan vaneRaceResult, 1)
		scheduled, reason := group.scheduleReconnectRace(request, func(result vaneRaceResult) { resultCh <- result })
		require.True(t, scheduled, reason)
		result := <-resultCh
		require.Equal(t, "beta", result.winner.name, "a partial bound above requiredBPS must win")
	})

	t.Run("partial bound below demand loses", func(t *testing.T) {
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		beta := newVaneTestProxy("beta", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
			return vaneProbeResult{valid: true, reason: "read-timeout", bytes: 64 * 1024, duration: 400 * time.Millisecond, lowerBoundBPS: 1_500_000}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr-partial-low.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {
			t.Error("a bound below requiredBPS must not produce a winner")
		})
		require.True(t, scheduled, reason)
		waitVaneRaceIdle(t, group)
		require.Positive(t, group.VaneDiagnostics().Counters.RaceNoWinner)
	})
}

func newVaneRaceRequestForTest(t *testing.T, group *Vane, metadata *C.Metadata) vaneRaceRequest {
	t.Helper()
	decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
	require.Equal(t, "alpha", decision.proxy.Name())
	key, ok := group.targetScopeForKey(metadata.Host, metadata.DstPort)
	require.True(t, ok)
	return vaneRaceRequest{
		targetKey: key,
		target:    metadata.Host,
		port:      metadata.DstPort,
		current: vaneMemberLease{
			name: decision.proxy.Name(), identity: decision.identity, epoch: decision.nodeEpoch,
		},
		currentBPS:  1_000_000,
		requiredBPS: 2_000_000,
		totalBytes:  4 * 1024 * 1024,
		age:         20 * time.Second,
		lowWindows:  3,
		generation:  group.learningGeneration,
		requestedAt: group.clock.Now(),
	}
}

// RACE-ENGINE-001: the first qualified challenger wins and its peers are canceled.
func TestVaneRacingEngineFirstQualifiedWinsAndCancelsPeer(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	gamma := newVaneTestProxy("gamma", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)

	betaCanceled := make(chan struct{})
	group.racing.probe = func(ctx context.Context, proxy C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
		if proxy.Name() == "beta" {
			<-ctx.Done()
			close(betaCanceled)
			return vaneProbeResult{reason: "canceled", bytes: 1024}
		}
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: limit, duration: time.Second, lowerBoundBPS: 8 * float64(limit), capHit: true}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	resultCh := make(chan vaneRaceResult, 1)
	scheduled, reason := group.scheduleReconnectRace(request, func(result vaneRaceResult) { resultCh <- result })
	require.True(t, scheduled, reason)
	result := <-resultCh
	require.Equal(t, "gamma", result.winner.name)
	select {
	case <-betaCanceled:
	case <-time.After(time.Second):
		t.Fatal("losing probe was not canceled")
	}
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return len(group.racingRuntime.inFlightTargets) == 0 && len(group.racingRuntime.activeTasks) == 0
	}, time.Second, time.Millisecond)
}

// RACE-COMPARE-01: two time-bounded probes finish at the same two seconds, so
// completion order is handshake order, not speed. The faster lower bound wins;
// a cap-hit still decides at once, and a stuck peer only costs one window.
func TestVaneRacingTimeHitsCompareThroughput(t *testing.T) {
	type probePlan struct {
		delay  time.Duration
		result vaneProbeResult
	}
	run := func(t *testing.T, plans map[string]probePlan) vaneRaceResult {
		t.Helper()
		clock := newVaneConnTestClock()
		alpha, beta, gamma := newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true), newVaneTestProxy("gamma", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.racing.probe = func(ctx context.Context, proxy C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
			plan := plans[proxy.Name()]
			select {
			case <-time.After(plan.delay):
				return plan.result
			case <-ctx.Done():
				return vaneProbeResult{reason: "canceled", bytes: 1024}
			}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		resultCh := make(chan vaneRaceResult, 1)
		scheduled, reason := group.scheduleReconnectRace(request, func(result vaneRaceResult) { resultCh <- result })
		require.True(t, scheduled, reason)
		select {
		case result := <-resultCh:
			return result
		case <-time.After(2*vaneRacingProbeDuration + time.Second):
			t.Fatal("race did not decide within one compare window")
			return vaneRaceResult{}
		}
	}
	timeHit := func(mbps float64) vaneProbeResult {
		return vaneProbeResult{valid: true, reason: "time-hit", bytes: int64(mbps * 1e6 / 8 * vaneRacingProbeDuration.Seconds()), duration: vaneRacingProbeDuration, lowerBoundBPS: mbps * 1e6}
	}
	capHit := func(mbps float64) vaneProbeResult {
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap, duration: time.Second, lowerBoundBPS: mbps * 1e6, capHit: true}
	}

	t.Run("faster window result wins", func(t *testing.T) {
		result := run(t, map[string]probePlan{"beta": {result: timeHit(12)}, "gamma": {delay: 150 * time.Millisecond, result: timeHit(25)}})
		require.Equal(t, "gamma", result.winner.name)
		require.Equal(t, 25_000_000.0, result.lowerBoundBPS)
	})
	t.Run("invalid peer landing last keeps the winner", func(t *testing.T) {
		// The winner qualifies first and waits for its peer; the peer then
		// fails. That last outcome must not turn the round into "no winner".
		tooSlow := vaneProbeResult{reason: "read-timeout", bytes: 512 * 1024, duration: vaneRacingProbeTimeout}
		result := run(t, map[string]probePlan{"beta": {result: timeHit(20)}, "gamma": {delay: 150 * time.Millisecond, result: tooSlow}})
		require.Equal(t, "beta", result.winner.name)
		require.Equal(t, 20_000_000.0, result.lowerBoundBPS)
	})
	t.Run("cap-hit decides at once", func(t *testing.T) {
		result := run(t, map[string]probePlan{"beta": {result: capHit(40)}, "gamma": {delay: 150 * time.Millisecond, result: capHit(90)}})
		require.Equal(t, "beta", result.winner.name)
	})
	t.Run("stuck peer costs one window", func(t *testing.T) {
		result := run(t, map[string]probePlan{"beta": {result: timeHit(12)}, "gamma": {delay: time.Minute, result: timeHit(25)}})
		require.Equal(t, "beta", result.winner.name)
		require.Equal(t, 12_000_000.0, result.lowerBoundBPS)
	})
}

// RACE-IDENTITY-001: a same-name replacement must not inherit probe results.
func TestVaneRacingIdentityRejectsSameNameReplacement(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	beta.identity = "beta-old"
	group, provider := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	started := make(chan struct{})
	release := make(chan struct{})
	group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		close(started)
		<-release
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap, duration: time.Second, lowerBoundBPS: 100_000_000, capHit: true}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	called := atomic.Bool{}
	scheduled, _ := group.scheduleReconnectRace(request, func(vaneRaceResult) { called.Store(true) })
	require.True(t, scheduled)
	<-started
	newBeta := newVaneTestProxy("beta", true, true)
	newBeta.identity = "beta-new"
	provider.setProxies(alpha, newBeta)
	group.refreshNodeIdentities(provider.Proxies())
	close(release)
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return len(group.racingRuntime.inFlightTargets) == 0
	}, time.Second, time.Millisecond)
	require.False(t, called.Load())
	group.racingRuntime.mu.Lock()
	_, oldCached := group.racingRuntime.capabilities[vaneMemberLease{name: "beta", identity: "beta-old"}]
	_, newCached := group.racingRuntime.capabilities[vaneMemberLease{name: "beta", identity: "beta-new"}]
	group.racingRuntime.mu.Unlock()
	require.False(t, oldCached)
	require.False(t, newCached)
}

// RACE-BUDGET-001 + RACE-LIFECYCLE-001: hard byte reservation and close-time cancellation.
func TestVaneRacingBudgetAndLifecycle(t *testing.T) {
	t.Run("hard byte reservation", func(t *testing.T) {
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		beta := newVaneTestProxy("beta", true, true)
		gamma := newVaneTestProxy("gamma", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta, gamma)
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		group.racing.budgetBytesHour = vaneRacingProbeByteCap
		var calls atomic.Int32
		group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
			calls.Add(1)
			return vaneProbeResult{valid: false, reason: "early-eof", bytes: vaneRacingProbeByteCap / 2, duration: time.Second}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		scheduled, _ := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.True(t, scheduled)
		require.Eventually(t, func() bool {
			group.racingRuntime.mu.Lock()
			defer group.racingRuntime.mu.Unlock()
			return len(group.racingRuntime.inFlightTargets) == 0
		}, time.Second, time.Millisecond)
		require.Equal(t, int32(1), calls.Load())
		group.racingRuntime.mu.Lock()
		require.LessOrEqual(t, group.racingRuntime.budget.used+group.racingRuntime.budget.reserved, group.racing.budgetBytesHour)
		group.racingRuntime.mu.Unlock()
	})

	t.Run("close cancels in flight", func(t *testing.T) {
		clock := newVaneConnTestClock()
		alpha := newVaneTestProxy("alpha", true, true)
		beta := newVaneTestProxy("beta", true, true)
		group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
		configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
		configureVaneSwitchForTest(t, group, vaneSwitchLive)
		started := make(chan struct{})
		var once sync.Once
		group.racing.probe = func(ctx context.Context, _ C.Proxy, _ *url.URL, _ int64) vaneProbeResult {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return vaneProbeResult{reason: "canceled"}
		}
		request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
		called := atomic.Bool{}
		scheduled, _ := group.scheduleReconnectRace(request, func(vaneRaceResult) { called.Store(true) })
		require.True(t, scheduled)
		<-started
		require.NoError(t, group.Close())
		require.Eventually(t, func() bool {
			group.racingRuntime.mu.Lock()
			defer group.racingRuntime.mu.Unlock()
			return len(group.racingRuntime.inFlightTargets) == 0 && len(group.racingRuntime.activeTasks) == 0
		}, time.Second, time.Millisecond)
		require.False(t, called.Load())
	})
}

// RACE-MODE-001: shadow never changes baseline selection or policy state.
func TestVaneSwitchModeTruthTable(t *testing.T) {
	for _, mode := range []vaneSwitchMode{vaneSwitchObserve, vaneSwitchLive} {
		t.Run(mode.String(), func(t *testing.T) {
			clock := newVaneConnTestClock()
			alpha := newVaneTestProxy("alpha", true, true)
			beta := newVaneTestProxy("beta", true, true)
			beta.delay = 10
			group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
			configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
			configureVaneSwitchForTest(t, group, mode)
			// CHAIN-01: the shadow baseline close needs challenger evidence. The
			// helper's demand=1/low=3M with a 1 Mbps sample makes any evidence
			// >= 3M knownGood, and a knownGood plan never races, so the
			// would-handoff counter (fed by the race callback) needs the
			// no-challenger path instead: leave beta without evidence, let the
			// shadow dispatch schedule the race, and let the probe fill the
			// capability cache. The baseline close itself is vetoed by the
			// evidence gate (no-evidence-candidate), which is the CHAIN-01
			// contract; wouldHandoff comes from the race callback with the
			// probe's 100M bound.
			group.ensureNodeLocked(beta.Name(), clock.Now())
			group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
				return vaneProbeResult{valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap, duration: time.Second, lowerBoundBPS: 100_000_000, capHit: true}
			}
			metadata := &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP}
			decision := group.pickDecision(t.Context(), metadata, vaneTransportTCP, false, true)
			flow := newVaneFlow(group, decision.proxy.Name(), metadata)
			flow.identity, flow.nodeEpoch = decision.identity, decision.nodeEpoch
			actions := make(chan vanePolicyAction, 1)
			flow.setPolicySubmitter(func(action vanePolicyAction, _ bool) { actions <- action })
			sample := vaneThroughputObservation{BitsPerSecond: 1_000_000, TotalBytes: 4 * 1024 * 1024, Age: 20 * time.Second, Delivered: true}
			require.Nil(t, flow.observe(sample))
			require.Nil(t, flow.observe(sample))
			baselineAction := flow.observe(sample)

			if mode == vaneSwitchObserve {
				// CHAIN-01: without challenger evidence the baseline close is
				// vetoed (no-evidence-candidate) and the flow is not closed;
				// the race still runs and records would-handoff.
				require.Nil(t, baselineAction)
				require.Eventually(t, func() bool { return group.VaneDiagnostics().Counters.WouldHandoff > 0 }, time.Second, time.Millisecond)
				suppressions := group.VaneDiagnostics().Suppressions
				require.Greater(t, suppressions["no-evidence-candidate"], uint64(0))
				group.mu.Lock()
				require.Empty(t, group.hints)
				require.Empty(t, group.targetHandoffs)
				require.Empty(t, group.targetPreferences)
				group.mu.Unlock()
				// SHADOW-02: the race callback only records would-handoff; it
				// must never reach submitPolicyAction.
				select {
				case <-actions:
					t.Fatal("shadow race must not submit a policy action")
				default:
				}
			} else {
				require.Nil(t, baselineAction)
				var action vanePolicyAction
				select {
				case action = <-actions:
				case <-time.After(time.Second):
					t.Fatal("racing on did not submit a handoff action")
				}
				require.True(t, action())
				group.mu.Lock()
				require.Empty(t, group.hints)
				require.Len(t, group.targetHandoffs, 1)
				group.mu.Unlock()
			}
		})
	}
}

// RACE-PROBE-001 + RACE-BUDGET-001: canceled probes still charge the bytes they read.
func TestVaneRacingProbeCancellationChargesReadBytes(t *testing.T) {
	// Budget settlement is intentionally based on returned actual bytes even
	// when the probe is canceled or invalid.
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true))
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		return vaneProbeResult{reason: "canceled", bytes: 12345, duration: time.Millisecond}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	scheduled, _ := group.scheduleReconnectRace(request, func(vaneRaceResult) { t.Fatal("unexpected winner") })
	require.True(t, scheduled)
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return len(group.racingRuntime.inFlightTargets) == 0
	}, time.Second, time.Millisecond)
	group.racingRuntime.mu.Lock()
	used := group.racingRuntime.budget.used
	group.racingRuntime.mu.Unlock()
	require.Equal(t, int64(12345), used)
}

// RACE-ENGINE-001: a race without a qualified winner must not mutate selection state.
func TestVaneRacingNoWinnerDoesNotCommitPolicyState(t *testing.T) {
	clock := newVaneConnTestClock()
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, newVaneTestProxy("alpha", true, true), newVaneTestProxy("beta", true, true))
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.probe = func(context.Context, C.Proxy, *url.URL, int64) vaneProbeResult {
		return vaneProbeResult{valid: true, reason: "cap-hit", bytes: vaneRacingProbeByteCap, duration: time.Second, lowerBoundBPS: 1, capHit: true}
	}
	request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
	scheduled, _ := group.scheduleReconnectRace(request, func(vaneRaceResult) { t.Fatal("unexpected winner") })
	require.True(t, scheduled)
	require.Eventually(t, func() bool {
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		return len(group.racingRuntime.inFlightTargets) == 0
	}, time.Second, time.Millisecond)
	group.mu.Lock()
	require.Empty(t, group.targetHandoffs)
	require.Empty(t, group.targetPreferences)
	require.Empty(t, vaneCooledNodesLocked(group))
	require.Empty(t, group.ledger)
	group.mu.Unlock()
	require.Positive(t, group.VaneDiagnostics().Counters.RaceNoWinner)
}

var _ C.Proxy = (*vaneNetworkTestProxy)(nil)
var _ = errors.Is

func TestVaneRacingReducedBudgetPreservesCapHit(t *testing.T) {
	for _, test := range []struct {
		name        string
		budget      int64
		wantRecords int
	}{
		{"single-remainder", 64 << 10, 1},
		{"winner-and-surplus", vaneRacingProbeByteCap + (64 << 10), 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			group, clock, _, _, _ := newVaneRacingEvidenceGroup(t)
			t.Cleanup(func() { _ = group.Close(); dropVaneRecordedEvents(group) })
			group.racing.budgetBytesHour = test.budget
			group.racing.probe = func(_ context.Context, _ C.Proxy, _ *url.URL, limit int64) vaneProbeResult {
				return vaneProbeResult{valid: true, capHit: true, reason: "cap-hit", bytes: limit, duration: 100 * time.Millisecond, lowerBoundBPS: float64(limit) * 80}
			}
			request := newVaneRaceRequestForTest(t, group, &C.Metadata{Host: "rr.googlevideo.com", DstPort: 443, NetWork: C.TCP})
			done := make(chan struct{})
			scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {}, func() { close(done) })
			require.True(t, scheduled, reason)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("race did not finish")
			}
			fresh := group.snapshotFreshCapabilities(clock.Now())
			require.Len(t, fresh, test.wantRecords)
			group.racingRuntime.mu.Lock()
			records := make([]vaneCapabilityRecord, 0, len(group.racingRuntime.capabilities))
			for _, record := range group.racingRuntime.capabilities {
				records = append(records, record)
			}
			used := group.racingRuntime.budget.used
			group.racingRuntime.mu.Unlock()
			require.Equal(t, test.budget, used)
			hasRemainder := false
			for _, record := range records {
				require.True(t, record.capHit)
				hasRemainder = hasRemainder || record.bytes == 64<<10
			}
			require.True(t, hasRemainder, "the actual budget-sized probe must enter the cache")
			for _, capability := range fresh {
				require.True(t, capability.capHit, "a capped probe only proves a lower bound, including the surplus path")
			}
		})
	}
}

// TARGET-BOUND-001: the capability cache is bounded and stale entries are pruned.
func TestVaneRacingCapabilityPrune(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)

	t.Run("fade window retained past fresh TTL", func(t *testing.T) {
		// CAPABILITY-FADE-WINDOW: a record one minute past the fresh TTL is
		// inside the scoring fade window and must survive pruning — only the
		// scorer consumes it (PROBE-EVIDENCE-PICK decays by age), never the
		// admission path.
		lease := vaneMemberLease{name: "fading", identity: "fading-id", epoch: 1}
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
			lowerBoundBPS: 1000, bytes: 1000,
			observedAt: clock.Now().Add(-vaneRacingCapabilityTTL - time.Minute),
		}
		group.pruneCapabilitiesLocked(clock.Now())
		_, ok := group.racingRuntime.capabilities[lease]
		group.racingRuntime.mu.Unlock()
		require.True(t, ok, "fade-window capability must survive pruning")
	})

	t.Run("ttl expiry removes stale capability", func(t *testing.T) {
		lease := vaneMemberLease{name: "stale", identity: "stale-id", epoch: 1}
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
			lowerBoundBPS: 1000, bytes: 1000,
			observedAt: clock.Now().Add(-2*vaneRacingCapabilityTTL - time.Second),
		}
		group.pruneCapabilitiesLocked(clock.Now())
		_, ok := group.racingRuntime.capabilities[lease]
		group.racingRuntime.mu.Unlock()
		require.False(t, ok, "capability past the fade window must be pruned")
	})

	t.Run("fresh capability retained", func(t *testing.T) {
		lease := vaneMemberLease{name: "fresh", identity: "fresh-id", epoch: 1}
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
			lowerBoundBPS: 1000, bytes: 1000, observedAt: clock.Now(),
		}
		group.pruneCapabilitiesLocked(clock.Now())
		_, ok := group.racingRuntime.capabilities[lease]
		group.racingRuntime.mu.Unlock()
		require.True(t, ok, "fresh capability must survive pruning")
	})

	t.Run("zero observedAt removed", func(t *testing.T) {
		lease := vaneMemberLease{name: "zero", identity: "zero-id", epoch: 1}
		group.racingRuntime.mu.Lock()
		group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{}
		group.pruneCapabilitiesLocked(clock.Now())
		_, ok := group.racingRuntime.capabilities[lease]
		group.racingRuntime.mu.Unlock()
		require.False(t, ok, "zero-time record must be pruned")
	})

	t.Run("lru eviction over state limit", func(t *testing.T) {
		group.racingRuntime.mu.Lock()
		base := clock.Now()
		for i := 0; i < vaneTargetStateLimit+8; i++ {
			lease := vaneMemberLease{name: fmt.Sprintf("n%d", i), identity: fmt.Sprintf("i%d", i), epoch: uint64(i)}
			// 全部新鲜（TTL 内），仅 observedAt 错开——触发 LRU 而非 TTL 分支
			group.racingRuntime.capabilities[lease] = vaneCapabilityRecord{
				lowerBoundBPS: float64(i), bytes: 1, observedAt: base.Add(-time.Duration(i) * time.Millisecond),
			}
		}
		before := len(group.racingRuntime.capabilities)
		group.pruneCapabilitiesLocked(clock.Now())
		after := len(group.racingRuntime.capabilities)
		// observedAt 随 i 递减：最旧 = i 最大（n1031..n1024），最新 = i=0
		oldest := vaneMemberLease{name: fmt.Sprintf("n%d", vaneTargetStateLimit+7), identity: fmt.Sprintf("i%d", vaneTargetStateLimit+7), epoch: uint64(vaneTargetStateLimit + 7)}
		_, oldestKept := group.racingRuntime.capabilities[oldest]
		newest := vaneMemberLease{name: "n0", identity: "i0", epoch: 0}
		_, newestKept := group.racingRuntime.capabilities[newest]
		group.racingRuntime.mu.Unlock()
		require.Less(t, after, before, "over-limit state must shrink")
		require.Equal(t, vaneTargetStateLimit, after, "state must be trimmed to the limit")
		require.False(t, oldestKept, "oldest capability must be evicted")
		require.True(t, newestKept, "newest capability must be retained")
	})
}

// RACE-BUDGET-001: settle refunds the reserved-but-unused difference.
func TestVaneRacingBudgetSettle(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	configureVaneSwitchForTest(t, group, vaneSwitchLive)
	group.racing.budgetBytesHour = vaneRacingProbeByteCap * 4

	t.Run("normal settle", func(t *testing.T) {
		group.racingRuntime.mu.Lock()
		group.racingRuntime.budget.reserved = 1000
		group.racingRuntime.budget.used = 0
		group.racingRuntime.mu.Unlock()
		group.settleRaceBudget(vaneBudgetTicket{bytes: 1000}, 600)
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		require.Equal(t, int64(0), group.racingRuntime.budget.reserved)
		require.Equal(t, int64(600), group.racingRuntime.budget.used)
	})

	t.Run("negative actual clamps to zero", func(t *testing.T) {
		group.racingRuntime.mu.Lock()
		group.racingRuntime.budget.reserved = 500
		group.racingRuntime.budget.used = 100
		group.racingRuntime.mu.Unlock()
		group.settleRaceBudget(vaneBudgetTicket{bytes: 500}, -50)
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		require.Equal(t, int64(0), group.racingRuntime.budget.reserved)
		require.Equal(t, int64(100), group.racingRuntime.budget.used, "negative actual must not reduce used")
	})

	t.Run("actual above reserved clamps to reserved", func(t *testing.T) {
		group.racingRuntime.mu.Lock()
		group.racingRuntime.budget.reserved = 400
		group.racingRuntime.budget.used = 0
		group.racingRuntime.mu.Unlock()
		group.settleRaceBudget(vaneBudgetTicket{bytes: 400}, 900)
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		require.Equal(t, int64(0), group.racingRuntime.budget.reserved)
		require.Equal(t, int64(400), group.racingRuntime.budget.used, "actual must clamp to reserved cap")
	})

	t.Run("reserved underflow floors at zero", func(t *testing.T) {
		group.racingRuntime.mu.Lock()
		group.racingRuntime.budget.reserved = 100
		group.racingRuntime.budget.used = 0
		group.racingRuntime.mu.Unlock()
		group.settleRaceBudget(vaneBudgetTicket{bytes: 500}, 500)
		group.racingRuntime.mu.Lock()
		defer group.racingRuntime.mu.Unlock()
		require.Equal(t, int64(0), group.racingRuntime.budget.reserved)
		// 实现语义：used += min(actual, 本次预留请求)——保持 used+outstanding ≤ 预算不变量
		require.Equal(t, int64(500), group.racingRuntime.budget.used)
	})
}

// RACE-LIFECYCLE-001: schedule guards keep at most one race in flight per
// target, and cap total concurrent races across targets.
func TestVaneRacingScheduleGuards(t *testing.T) {
	clock := newVaneConnTestClock()
	alpha := newVaneTestProxy("alpha", true, true)
	beta := newVaneTestProxy("beta", true, true)
	group, _ := newVaneGroupForTest(clock, 10, time.Hour, alpha, beta)
	configureVaneFlowForTest(t, group, "DOMAIN-SUFFIX,googlevideo.com")
	metadata := &C.Metadata{Host: "rr.guard.googlevideo.com", DstPort: 443, NetWork: C.TCP}

	for _, invalid := range []string{"nil-callback", "empty-scope"} {
		t.Run(invalid, func(t *testing.T) {
			request := newVaneRaceRequestForTest(t, group, metadata)
			callback := func(vaneRaceResult) {}
			if invalid == "nil-callback" {
				callback = nil
			} else {
				request.targetKey.targetScope = ""
			}
			scheduled, reason := group.scheduleReconnectRace(request, callback)
			require.False(t, scheduled)
			require.Equal(t, "invalid-race-request", reason)
		})
	}

	t.Run("closed group rejects", func(t *testing.T) {
		configureVaneSwitchForTest(t, group, vaneSwitchObserve)
		group.racingRuntime.mu.Lock()
		group.racingRuntime.closed = true
		group.racingRuntime.mu.Unlock()
		request := newVaneRaceRequestForTest(t, group, metadata)
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.False(t, scheduled)
		require.Equal(t, "group-closed", reason)
		group.racingRuntime.mu.Lock()
		group.racingRuntime.closed = false
		group.racingRuntime.mu.Unlock()
	})

	t.Run("in-flight rejects second race for same target", func(t *testing.T) {
		configureVaneSwitchForTest(t, group, vaneSwitchObserve)
		request := newVaneRaceRequestForTest(t, group, metadata)
		group.racingRuntime.mu.Lock()
		group.racingRuntime.inFlightTargets[request.targetKey] = 999
		group.racingRuntime.mu.Unlock()
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.False(t, scheduled)
		require.Equal(t, "race-in-flight", reason)
		group.racingRuntime.mu.Lock()
		delete(group.racingRuntime.inFlightTargets, request.targetKey)
		group.racingRuntime.mu.Unlock()
	})

	t.Run("different targets race concurrently", func(t *testing.T) {
		configureVaneSwitchForTest(t, group, vaneSwitchObserve)
		first := newVaneRaceRequestForTest(t, group, metadata)
		second := first
		second.targetKey.port = 8443
		second.port = 8443
		require.NotEqual(t, first.targetKey, second.targetKey)
		results := make(chan vaneRaceResult, 2)
		callback := func(result vaneRaceResult) { results <- result }
		scheduled, reason := group.scheduleReconnectRace(first, callback)
		require.True(t, scheduled, reason)
		scheduled, reason = group.scheduleReconnectRace(second, callback)
		require.True(t, scheduled, reason)
		// Both races run at once: the second target is not serialized behind
		// the first. Wait for both to release their slots.
		require.Eventually(t, func() bool {
			group.racingRuntime.mu.Lock()
			defer group.racingRuntime.mu.Unlock()
			return len(group.racingRuntime.inFlightTargets) == 0 && len(group.racingRuntime.activeTasks) == 0
		}, 2*time.Second, time.Millisecond)
	})

	t.Run("concurrency cap rejects race past the cap", func(t *testing.T) {
		configureVaneSwitchForTest(t, group, vaneSwitchObserve)
		held := make([]vaneTargetKey, 0, vaneRacingMaxConcurrentRaces)
		group.racingRuntime.mu.Lock()
		for index := 0; index < vaneRacingMaxConcurrentRaces; index++ {
			key := vaneTargetKey{transport: vaneTransportTCP, targetScope: "cap-test", port: uint16(8000 + index)}
			group.racingRuntime.inFlightTargets[key] = uint64(1000 + index)
			held = append(held, key)
		}
		group.racingRuntime.mu.Unlock()
		request := newVaneRaceRequestForTest(t, group, metadata)
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.False(t, scheduled)
		require.Equal(t, "race-concurrency-cap", reason)
		group.racingRuntime.mu.Lock()
		for _, key := range held {
			delete(group.racingRuntime.inFlightTargets, key)
		}
		group.racingRuntime.mu.Unlock()
	})

	t.Run("no-winner suppression window rejects", func(t *testing.T) {
		configureVaneSwitchForTest(t, group, vaneSwitchObserve)
		key := vaneTargetKey{transport: vaneTransportTCP, targetScope: "googlevideo.com", port: 443}
		group.racingRuntime.mu.Lock()
		group.racingRuntime.noWinnerUntil[key] = clock.Now().Add(time.Minute)
		group.racingRuntime.mu.Unlock()
		request := newVaneRaceRequestForTest(t, group, metadata)
		scheduled, reason := group.scheduleReconnectRace(request, func(vaneRaceResult) {})
		require.False(t, scheduled)
		require.Contains(t, reason, "no-winner")
		group.racingRuntime.mu.Lock()
		delete(group.racingRuntime.noWinnerUntil, key)
		group.racingRuntime.mu.Unlock()
	})
}

// PROBE-WARMUP: the rate must skip the slow-start prefix, otherwise a node
// that delivers fast after the ramp reports a bound deflated by a fixed
// second: 4MiB in 2.4s reads as 14Mbps even though the last 3MiB took 1.2s.
func TestVaneProbeSteadyRateSkipsSlowStart(t *testing.T) {
	const mib = int64(1024 * 1024)
	total := 4 * mib
	elapsed := 2400 * time.Millisecond
	warmupElapsed := 1200 * time.Millisecond

	rate, duration := vaneProbeSteadyRate(total, vaneRacingProbeWarmup, elapsed, warmupElapsed)
	require.InDelta(t, 8*float64(3*mib)/1.2, rate, 1, "the rate must come from the post-warmup window")
	require.Equal(t, 1200*time.Millisecond, duration, "the reported window excludes the warmup")

	whole, _ := vaneProbeSteadyRate(total, 0, elapsed, 0)
	require.InDelta(t, 8*float64(total)/2.4, whole, 1)
	require.Less(t, whole, rate, "counting the warmup must read lower")
}

func TestVaneProbeSteadyRateKeepsShortSamplesWhole(t *testing.T) {
	const mib = int64(1024 * 1024)
	// A post-warmup tail under 512KiB is too few bytes to time, so the
	// whole read is the honest bound.
	total := mib + mib/4
	rate, duration := vaneProbeSteadyRate(total, vaneRacingProbeWarmup, 900*time.Millisecond, 600*time.Millisecond)
	require.InDelta(t, 8*float64(total)/0.9, rate, 1)
	require.Equal(t, 900*time.Millisecond, duration)
}

// The capacity check caps at 2MiB, so its tail is at most ~1MiB: requiring
// total >= 2*warmup meant the steady branch could never engage there and
// the ramp-inclusive average undermeasured a 35Mbps high-RTT node at
// 7Mbps (smoke test 2026-12-05). A 512KiB tail is enough to time.
func TestVaneProbeSteadyRateUsesHalfMiBTail(t *testing.T) {
	const mib = int64(1024 * 1024)
	total := mib + mib/2
	rate, duration := vaneProbeSteadyRate(total, vaneRacingProbeWarmup, 900*time.Millisecond, 600*time.Millisecond)
	require.InDelta(t, 8*float64(mib/2)/0.3, rate, 1, "the rate must come from the post-warmup tail")
	require.Equal(t, 300*time.Millisecond, duration)
}

// The same rule through the real probe: a ramp-paced first mebibyte and a
// half must not decide the capacity check's bound. The 4KB head puts the
// warmup strictly past 1MiB whatever the record size, which is the case the
// old twice-the-warmup test could never pass. The tail trickles too, for
// vaneRacingProbeMinDuration, but five times faster than the ramp.
func TestVaneProbeReadsCapacityBoundFromTailAfterRamp(t *testing.T) {
	const chunk = 16 * 1024
	head := make([]byte, 4*1024)
	ramp := make([]byte, 65*chunk)
	tail := make([]byte, int(vaneVerifyProbeBytes)-len(head)-len(ramp))
	require.GreaterOrEqual(t, len(tail), 60*chunk, "the tail must clear 512KiB and trickle for vaneRacingProbeMinDuration")
	writeChunks := func(writer http.ResponseWriter, data []byte, pace time.Duration) {
		for len(data) > chunk {
			_, _ = writer.Write(data[:chunk])
			data = data[chunk:]
			time.Sleep(pace)
		}
		if len(data) > 0 {
			_, _ = writer.Write(data)
		}
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Length", fmt.Sprint(vaneVerifyProbeBytes))
		_, _ = writer.Write(head)
		writeChunks(writer, ramp, 10*time.Millisecond)
		writeChunks(writer, tail, 2*time.Millisecond)
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	endpoint, err := url.Parse(server.URL + "/ramp")
	require.NoError(t, err)

	started := time.Now()
	result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, vaneVerifyProbeBytes, &tls.Config{RootCAs: pool})
	elapsed := time.Since(started)
	require.True(t, result.valid, result.reason)
	// The probe is bounded by vaneRacingProbeDuration (2s), not by bytes: under
	// -race the server trickles slower than the cap, so the probe returns a
	// valid time-hit partial read instead of the full 2MiB. A partial read is
	// a valid result, so assert the tail-rate property on whatever it read,
	// not exact byte equality. The tail-duration check only applies to a
	// full cap-hit: a time-hit stops mid-tail, so its window is most of the
	// elapsed time by construction.
	require.True(t, result.reason == "cap-hit" || result.reason == "time-hit",
		"a valid probe ends on the byte cap or the time cap, got %q", result.reason)
	require.Positive(t, result.bytes)
	require.LessOrEqual(t, result.bytes, vaneVerifyProbeBytes)
	if result.reason == "cap-hit" {
		require.Equal(t, vaneVerifyProbeBytes, result.bytes)
		require.Less(t, result.duration, elapsed/2, "the bound must be timed over the tail, not the ramp-inclusive whole read")
	}
	whole := 8 * float64(result.bytes) / elapsed.Seconds()
	require.Greater(t, result.lowerBoundBPS, whole)
}

func TestVaneProbeSteadyRateKeepsTinyWindowsWhole(t *testing.T) {
	const mib = int64(1024 * 1024)
	total := 4 * mib
	rate, _ := vaneProbeSteadyRate(total, 2*vaneRacingProbeWarmup, 1100*time.Millisecond, 1050*time.Millisecond)
	require.InDelta(t, 8*float64(total)/1.1, rate, 1, "a 50ms window is too short to trust")
}
