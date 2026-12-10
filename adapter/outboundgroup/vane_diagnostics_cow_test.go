package outboundgroup

import (
	"fmt"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/log"
	"github.com/stretchr/testify/require"
)

// P2-2 root-cause regression: the diagnostics snapshot is an immutable,
// atomically-published version, so snapshot() takes no lock and performs no
// deep clone, and concurrent readers can never block (or race with) event
// recording. Under -race, any shared-map mutation between record() and
// snapshot() fails this test.
func TestVaneDiagnosticsSnapshotConcurrentReadersAndWriters(t *testing.T) {
	level := log.Level()
	log.SetLevel(log.SILENT)
	t.Cleanup(func() { log.SetLevel(level) })

	clock := newVaneConnTestClock()
	diagnostics := newVaneDiagnostics("cow-test", clock)

	const writers = 4
	const recordsPerWriter = 250
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < recordsPerWriter; i++ {
				diagnostics.record(vaneDiagnosticRecord{kind: "flow-started"})
				diagnostics.record(vaneDiagnosticRecord{kind: "reconnect-suppressed", reason: fmt.Sprintf("reason-%d", w)})
			}
		}(w)
	}
	stop := make(chan struct{})
	var readWg sync.WaitGroup
	for r := 0; r < 4; r++ {
		readWg.Add(1)
		go func() {
			defer readWg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snapshot := diagnostics.snapshot()
					_ = snapshot.Counters.Flows
					_ = snapshot.Counters.ReconnectSuppressed
					_ = len(snapshot.Suppressions)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	readWg.Wait()

	final := diagnostics.snapshot()
	require.Equal(t, uint64(writers*recordsPerWriter), final.Counters.Flows)
	require.Equal(t, uint64(writers*recordsPerWriter), final.Counters.ReconnectSuppressed)
	for w := 0; w < writers; w++ {
		require.Equal(t, uint64(recordsPerWriter), final.Suppressions[fmt.Sprintf("reason-%d", w)])
	}
}
