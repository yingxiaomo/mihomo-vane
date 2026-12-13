package outboundgroup

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROBE-READ-IDLE (Vane #255): a body that sends its header and then goes
// silent must end the probe at one read-idle window, not at the 8s connection
// deadline. Before the fix a single blocking Read could hold the whole window.
func TestVaneProbeStalledBodyEndsAtReadIdle(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		<-request.Context().Done() // hold the connection open, send no body
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool}
	endpoint, err := url.Parse(server.URL + "/stall")
	require.NoError(t, err)

	started := time.Now()
	result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, 64*1024, tlsConfig)
	elapsed := time.Since(started)

	require.False(t, result.valid, "a silent body yields no measurement")
	require.Contains(t, []string{"zero-bytes", "read-timeout", "canceled"}, result.reason)
	require.Less(t, elapsed, 4*time.Second,
		"the read-idle window must end the probe near 2s, not at the 8s connection deadline")
}

// PROBE-HEADER-CAP (Vane #255): a hostile endpoint must not be able to make the
// probe buffer an unbounded response header. textproto's own ~10MB cap is far
// more than a throughput probe needs; vaneRacingMaxHeaderBytes tightens it.
func TestVaneProbeRejectsOversizedHeader(t *testing.T) {
	pad := strings.Repeat("a", 8*1024)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hijacker, ok := writer.(http.Hijacker)
		require.True(t, ok)
		conn, buffer, err := hijacker.Hijack()
		require.NoError(t, err)
		defer conn.Close()
		_, _ = buffer.WriteString("HTTP/1.1 200 OK\r\n")
		for i := 0; i < 64; i++ { // ~512KB of header, above the 256KB cap
			_, _ = buffer.WriteString("X-Pad: " + pad + "\r\n")
		}
		_, _ = buffer.WriteString("Content-Length: 4\r\n\r\nbody")
		_ = buffer.Flush()
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool}
	endpoint, err := url.Parse(server.URL + "/huge-header")
	require.NoError(t, err)

	started := time.Now()
	result := probeVaneCapabilityWithTLSConfig(t.Context(), newVaneNetworkTestProxy("probe"), endpoint, 64*1024, tlsConfig)
	elapsed := time.Since(started)

	require.False(t, result.valid, "an oversized header must not yield a measurement")
	require.Equal(t, "response-error", result.reason)
	require.Less(t, elapsed, 6*time.Second)
}

// CAPACITY-SUB-BUDGET (Vane #255): the auxiliary capacity check may spend only
// its slice of the hourly probe budget. Once that slice is gone the checks stop
// while the reconnect race still has budget left — the whole point of the fix.
func TestVaneCapacityBudgetCannotStarveRacing(t *testing.T) {
	group, clock, _ := newVaneObservationRig(t, vaneSwitchLive)
	per := int64(vaneVerifyProbeBytes)
	// budget/divisor decides the capacity slice; 8*per leaves capacity 2*per.
	group.racing.budgetBytesHour = 8 * per
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now()}

	first := group.reserveCapacityBudgetBytes(1, per, clock.Now())
	require.Len(t, first, 1)
	group.settleCapacityBudget(first[0], per)

	second := group.reserveCapacityBudgetBytes(1, per, clock.Now())
	require.Len(t, second, 1)
	group.settleCapacityBudget(second[0], per)

	third := group.reserveCapacityBudgetBytes(1, per, clock.Now())
	require.Empty(t, third, "capacity may only spend its slice of the hourly pool")

	race := group.reserveRaceBudgetBytes(1, per, clock.Now())
	require.Len(t, race, 1, "the reconnect race must not be starved by capacity checks")
}

// CAPACITY-ROLLOVER (Vane #255): the capacity slice resets with the hour, like
// the racing budget, so a quiet hour does not permanently disable checks.
// Reservations settle before the advance, as production always settles in
// the probe goroutine; an unsettled reservation carries over instead
// (TestVaneCapacityBudgetCarriesReservationAcrossHour, #270 item 9).
func TestVaneCapacityBudgetResetsWithHour(t *testing.T) {
	group, clock, _ := newVaneObservationRig(t, vaneSwitchLive)
	per := int64(vaneVerifyProbeBytes)
	group.racing.budgetBytesHour = 8 * per
	group.racingRuntime.budget = vaneRacingBudget{startedAt: clock.Now()}

	first := group.reserveCapacityBudgetBytes(1, per, clock.Now())
	require.Len(t, first, 1)
	second := group.reserveCapacityBudgetBytes(1, per, clock.Now())
	require.Len(t, second, 1)
	require.Empty(t, group.reserveCapacityBudgetBytes(1, per, clock.Now()))
	group.settleCapacityBudget(first[0], per)
	group.settleCapacityBudget(second[0], per)

	clock.Advance(2 * time.Hour)
	require.Len(t, group.reserveCapacityBudgetBytes(1, per, clock.Now()), 1,
		"a new hour restores the capacity slice")
}

// ROUND-DEADLINE (Vane #255): one race round is bounded. The cap must sit above
// the worst normal round (~20s preflight + 8s probe + 2s compare) yet well below
// what a 416 retry storm could otherwise reach (~100s).
func TestVaneRaceRoundTimeoutBoundsStorm(t *testing.T) {
	require.GreaterOrEqual(t, vaneRacingRoundTimeout, 25*time.Second, "must cover a slow-but-valid round")
	require.LessOrEqual(t, vaneRacingRoundTimeout, 40*time.Second, "must bound a 416 retry storm")
}
