package outboundgroup

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

// collectVaneLogLines drains sub for wait and returns the payloads containing
// substr. The log is process-global, so callers filter on a unique substring.
func collectVaneLogLines(t *testing.T, sub <-chan log.Event, substr string, wait time.Duration) []string {
	t.Helper()
	var lines []string
	deadline := time.After(wait)
	for {
		select {
		case event := <-sub:
			if strings.Contains(event.Payload, substr) {
				lines = append(lines, event.Payload)
			}
		case <-deadline:
			return lines
		}
	}
}

// #244: a hung disk in the collector's first open+flush+sync used to hold
// `<-collector.started` — and the config apply behind it — forever, while
// the release path already gave up after vaneNativeReleaseDeadline. The
// wait is bounded by the same deadline now.
func TestVaneP3C_CollectorStartupIsBounded(t *testing.T) {
	newCollector := func() *vaneNativeCollector {
		return &vaneNativeCollector{
			stop: make(chan struct{}), done: make(chan struct{}),
			started: make(chan error, 1),
		}
	}

	t.Run("startup error is returned", func(t *testing.T) {
		collector := newCollector()
		collector.started <- fmt.Errorf("open collector output: boom")
		require.ErrorContains(t, waitVaneCollectorStarted(collector, time.Second), "boom")
		select {
		case <-collector.stop:
			t.Fatal("a failed startup must not stop anything: nothing is running")
		default:
		}
	})

	t.Run("started collector is returned at once", func(t *testing.T) {
		collector := newCollector()
		collector.started <- nil
		require.NoError(t, waitVaneCollectorStarted(collector, time.Second))
		select {
		case <-collector.stop:
			t.Fatal("a successful startup must not stop the collector")
		default:
		}
	})

	t.Run("timeout stops the collector", func(t *testing.T) {
		collector := newCollector()
		start := time.Now()
		err := waitVaneCollectorStarted(collector, 30*time.Millisecond)
		require.ErrorContains(t, err, "timed out")
		require.Less(t, time.Since(start), time.Second, "the wait must be bounded")
		require.True(t, collector.stopped, "the stop signal was delivered")
		select {
		case <-collector.stop:
		default:
			t.Fatal("the stop channel must be closed on timeout")
		}
	})

	t.Run("late run goroutine exits instead of running orphaned", func(t *testing.T) {
		// A hung disk unblocks late: the run goroutine starts after the
		// acquire already timed out. It must see the closed stop channel
		// and exit instead of writing events nobody reads.
		oldHome := C.Path.HomeDir()
		C.SetHomeDir(t.TempDir())
		t.Cleanup(func() { C.SetHomeDir(oldHome) })
		privacyKey, privacyKeyID, err := vaneNativePrivacyKey()
		require.NoError(t, err)
		dir := t.TempDir()
		collector := &vaneNativeCollector{
			spec: vaneNativeCollectorSpec{
				directory: dir, queueSize: 8, maxFileSize: 1 << 20,
				maxFileAge: time.Minute, flushInterval: 5 * time.Second,
			},
			runID: vaneNativeRandomID(16), privacyKey: privacyKey, privacyKeyID: privacyKeyID,
			control: make(chan vaneNativeEvent, 8), segment: make(chan vaneNativeEvent, 8),
			stop: make(chan struct{}), done: make(chan struct{}), started: make(chan error, 1),
		}
		require.ErrorContains(t, waitVaneCollectorStarted(collector, 30*time.Millisecond), "timed out")
		go collector.run()
		select {
		case <-collector.done:
		case <-time.After(5 * time.Second):
			t.Fatal("the late run goroutine must exit on the stop signal")
		}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			require.NotContains(t, entry.Name(), ".open", "the orphaned run must close its file")
		}
	})
}

// #245: a short write used to leave a partial vane-native.key behind, and
// every later acquire failed the 32-byte size check forever. Creation now
// goes through a temp file + link, and a pre-existing invalid-size file is
// removed once (with a warning) so a fresh key is created.
func TestVaneP3C_PrivacyKeyHealsPartialFile(t *testing.T) {
	oldHome := C.Path.HomeDir()
	home := t.TempDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	keyPath := filepath.Join(home, "vane-native.key")
	require.NoError(t, os.WriteFile(keyPath, []byte("short"), 0o600))

	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	key, keyID, err := vaneNativePrivacyKey()
	require.NoError(t, err, "a partial key file must heal instead of failing forever")
	require.Len(t, key, 32)
	require.Len(t, keyID, 16)
	lines := collectVaneLogLines(t, sub, "invalid size", 300*time.Millisecond)
	require.Len(t, lines, 1, "healing a partial key warns once")
	require.Contains(t, lines[0], "has invalid size 5")

	// The healed file is a complete key now, owned by this call.
	payload, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	require.Equal(t, key, payload)
	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		// 0o600 is a Unix-mode guarantee; Windows does not map os.Chmod
		// permission bits (the file would still read as 0666).
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// No temp litter, and a second call returns the same key (no re-heal).
	temps, err := filepath.Glob(filepath.Join(home, "vane-native.key.tmp.*"))
	require.NoError(t, err)
	require.Empty(t, temps)
	key2, keyID2, err := vaneNativePrivacyKey()
	require.NoError(t, err)
	require.Equal(t, key, key2)
	require.Equal(t, keyID, keyID2)
}

func TestVaneP3C_PrivacyKeyConcurrentCreatorsAgree(t *testing.T) {
	oldHome := C.Path.HomeDir()
	home := t.TempDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	const creators = 8
	keys := make([][]byte, creators)
	ids := make([]string, creators)
	errs := make([]error, creators)
	var wg sync.WaitGroup
	for i := 0; i < creators; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], ids[i], errs[i] = vaneNativePrivacyKey()
		}(i)
	}
	wg.Wait()
	for i := 0; i < creators; i++ {
		require.NoError(t, errs[i])
		require.Len(t, keys[i], 32)
		require.Equal(t, keys[0], keys[i], "exactly one creator wins; the rest read its key")
		require.Equal(t, ids[0], ids[i])
	}
	temps, err := filepath.Glob(filepath.Join(home, "vane-native.key.tmp.*"))
	require.NoError(t, err)
	require.Empty(t, temps, "losers remove their temp files")
}

// #246: a typo'd RULE-SET/GEOSITE/GEOIP name used to never match and never
// say so. The match stays fail-open, but the first unresolvable attempt now
// warns once per (kind, value).
func TestVaneP3C_UnresolvableRuleWarnsOnce(t *testing.T) {
	unique := func(prefix string) string {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}

	t.Run("RULE-SET typo warns once", func(t *testing.T) {
		name := unique("telegarm")
		rule := vaneFamilyRule{kind: vaneRuleRuleSet, value: name}
		metadata := &C.Metadata{Host: "example.test"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		// Filter on the warn itself, not the bare name: the geodata loader
		// also logs the name on its own line.
		warn := `Vane family rule RULE-SET "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
	})

	t.Run("GEOSITE typo warns once", func(t *testing.T) {
		name := unique("category-typo")
		rule := vaneFamilyRule{kind: vaneRuleGeoSite, value: name}
		metadata := &C.Metadata{Host: "api.openai.com"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		warn := `Vane family rule GEOSITE "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
	})

	t.Run("GEOIP typo warns once, missing IP does not warn", func(t *testing.T) {
		oldHome := C.Path.HomeDir()
		C.SetHomeDir(t.TempDir())
		t.Cleanup(func() { C.SetHomeDir(oldHome) })
		name := unique("category-typo")
		rule := vaneFamilyRule{kind: vaneRuleGeoIP, value: name}
		metadata := &C.Metadata{DstIP: netip.MustParseAddr("8.8.8.8")}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		warn := `Vane family rule GEOIP "` + name
		lines := collectVaneLogLines(t, sub, warn, 300*time.Millisecond)
		require.Len(t, lines, 1, "the first unresolvable match warns")
		require.False(t, vaneFamilyMatches(metadata, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond),
			"the second attempt stays silent")
		// No DstIP is a different "no match" — the category is never even
		// loaded, so it must not warn.
		require.False(t, vaneFamilyMatches(&C.Metadata{}, []vaneFamilyRule{rule}))
		require.Empty(t, collectVaneLogLines(t, sub, warn, 300*time.Millisecond))
	})

	t.Run("registered provider matches with no warning", func(t *testing.T) {
		name := unique("streaming")
		oldProviders := tunnel.RuleProviders()
		oldRules := tunnel.Rules()
		provider := RP.NewRuleSetProvider(name, P.Domain, P.YamlRule, 0, nil,
			[]string{"+.streaming-provider.test"}, nil, nil)
		tunnel.UpdateRules(nil, nil, map[string]P.RuleProvider{name: provider})
		defer tunnel.UpdateRules(oldRules, nil, oldProviders)

		metadata := &C.Metadata{Host: "media.streaming-provider.test"}
		sub := log.Subscribe()
		defer log.UnSubscribe(sub)
		require.True(t, vaneFamilyMatches(metadata, []vaneFamilyRule{
			{kind: vaneRuleRuleSet, value: name},
		}))
		require.Empty(t, collectVaneLogLines(t, sub, name, 300*time.Millisecond),
			"a resolvable name never warns")
	})
}
