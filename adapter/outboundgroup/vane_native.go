package outboundgroup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const (
	vaneNativeSourceSchema  = "vane-native-events-v1"
	vaneNativeFeatureSchema = "vane-native-features-v1"

	vaneNativeDefaultQueueSize   = 4096
	vaneNativeDefaultMaxFileSize = int64(64 << 20)
	vaneNativeDefaultMaxFileAge  = time.Hour
	vaneNativeDefaultFlush       = time.Second
	vaneNativeMaximumQueueSize   = 1 << 20
	vaneNativeMaximumFileSize    = int64(4 << 30)
)

type vaneNativeCollectorSpec struct {
	directory     string
	queueSize     int
	maxFileSize   int64
	maxFileAge    time.Duration
	flushInterval time.Duration
}

type vaneNativeEvent struct {
	SourceSchema       string     `json:"source_schema"`
	FeatureSchema      string     `json:"feature_schema,omitempty"`
	RunID              string     `json:"run_id"`
	EventSeq           uint64     `json:"event_seq"`
	EventID            string     `json:"event_id"`
	EventType          string     `json:"event_type"`
	ObservedUnixNano   int64      `json:"observed_unix_nano"`
	AttemptID          string     `json:"attempt_id,omitempty"`
	DecisionUnixNano   int64      `json:"decision_unix_nano,omitempty"`
	GroupID            string     `json:"group_id,omitempty"`
	NodeID             string     `json:"node_id,omitempty"`
	NodeIDStable       bool       `json:"node_id_stable,omitempty"`
	Transport          string     `json:"transport,omitempty"`
	Features           [8]float64 `json:"features,omitempty"`
	Exploration        bool       `json:"exploration,omitempty"`
	Handoff            bool       `json:"handoff,omitempty"`
	SetupStatus        string     `json:"setup_status,omitempty"`
	Deferred           bool       `json:"deferred_availability,omitempty"`
	Outcome            string     `json:"outcome,omitempty"`
	Boundary           string     `json:"boundary,omitempty"`
	ErrorClass         string     `json:"error_class,omitempty"`
	Metric             string     `json:"metric,omitempty"`
	Value              float64    `json:"value,omitempty"`
	ElapsedNano        int64      `json:"elapsed_nano,omitempty"`
	Bytes              int64      `json:"bytes,omitempty"`
	TotalBytes         int64      `json:"total_bytes,omitempty"`
	SegmentIndex       uint64     `json:"segment_index,omitempty"`
	EndReason          string     `json:"end_reason,omitempty"`
	WrotePayload       bool       `json:"wrote_payload,omitempty"`
	DroppedControl     uint64     `json:"dropped_control,omitempty"`
	DroppedSegment     uint64     `json:"dropped_segment,omitempty"`
	IncompleteAttempts int64      `json:"incomplete_attempts,omitempty"`
	WrittenEvents      uint64     `json:"written_events,omitempty"`
	FirstEventSeq      uint64     `json:"first_event_seq,omitempty"`
	LastEventSeq       uint64     `json:"last_event_seq,omitempty"`
	PrivacyKeyID       string     `json:"privacy_key_id,omitempty"`
}

type vaneNativeCollector struct {
	spec vaneNativeCollectorSpec

	runID        string
	privacyKey   []byte
	privacyKeyID string
	registryKey  string
	references   int

	sequence           atomic.Uint64
	attempts           atomic.Uint64
	activeAttempts     atomic.Int64
	incompleteAttempts atomic.Int64
	droppedControl     atomic.Uint64
	droppedSegment     atomic.Uint64

	control   chan vaneNativeEvent
	segment   chan vaneNativeEvent
	stop      chan struct{}
	done      chan struct{}
	started   chan error
	stopOnce  sync.Once
	ingressMu sync.RWMutex
	stopped   bool
}

var vaneNativeCollectorRegistry = struct {
	sync.Mutex
	entries map[string]*vaneNativeCollector
}{entries: make(map[string]*vaneNativeCollector)}

var vaneNativeCollectorAcquireMu sync.Mutex

func newVaneNativeCollectorSpec(enabled bool, directory string, queueSize *int, maxFileSize *int64, maxFileAgeSeconds, flushSeconds *int) (*vaneNativeCollectorSpec, error) {
	if !enabled {
		if directory != "" || queueSize != nil || maxFileSize != nil || maxFileAgeSeconds != nil || flushSeconds != nil {
			return nil, errors.New("vane collector options require collect-events: true")
		}
		return nil, nil
	}
	if directory == "" {
		directory = filepath.Join(C.Path.HomeDir(), "vane-events")
	} else {
		directory = C.Path.Resolve(directory)
	}
	if !C.Path.IsSafePath(directory) {
		return nil, C.Path.ErrNotSafePath(directory)
	}
	// Collector numerics have no meaningful zero (a queue of 0 could never
	// enqueue, a file of 0 bytes could never hold an event), so unlike the
	// switch knobs an explicit 0 is a range error, not a setting. Only an
	// absent key takes the default.
	queue := vaneNativeDefaultQueueSize
	if queueSize != nil {
		queue = *queueSize
	}
	if queue < 1 || queue > vaneNativeMaximumQueueSize {
		return nil, fmt.Errorf("collector-queue-size must be between 1 and %d", vaneNativeMaximumQueueSize)
	}
	size := vaneNativeDefaultMaxFileSize
	if maxFileSize != nil {
		size = *maxFileSize
	}
	if size < 1<<20 || size > vaneNativeMaximumFileSize {
		return nil, fmt.Errorf("collector-max-file-size must be between %d and %d", 1<<20, vaneNativeMaximumFileSize)
	}
	maxFileAge := vaneNativeDefaultMaxFileAge
	if maxFileAgeSeconds != nil {
		if *maxFileAgeSeconds < 1 || *maxFileAgeSeconds > vaneMaximumConfigSeconds {
			return nil, fmt.Errorf("collector-max-file-age must be between 1 and %d", vaneMaximumConfigSeconds)
		}
		maxFileAge = time.Duration(*maxFileAgeSeconds) * time.Second
	}
	flushInterval := vaneNativeDefaultFlush
	if flushSeconds != nil {
		if *flushSeconds < 1 || *flushSeconds > 300 {
			return nil, errors.New("collector-flush-interval must be between 1 and 300")
		}
		flushInterval = time.Duration(*flushSeconds) * time.Second
	}
	return &vaneNativeCollectorSpec{
		directory: filepath.Clean(directory), queueSize: queue,
		maxFileSize: size, maxFileAge: maxFileAge, flushInterval: flushInterval,
	}, nil
}

func (s *vaneNativeCollectorSpec) key() string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d", s.directory, s.queueSize, s.maxFileSize, s.maxFileAge, s.flushInterval)
}

func acquireVaneNativeCollector(spec *vaneNativeCollectorSpec) (*vaneNativeCollector, error) {
	if spec == nil {
		return nil, nil
	}
	vaneNativeCollectorAcquireMu.Lock()
	defer vaneNativeCollectorAcquireMu.Unlock()
	key := spec.key()
	vaneNativeCollectorRegistry.Lock()
	if existing := vaneNativeCollectorRegistry.entries[key]; existing != nil {
		existing.references++
		vaneNativeCollectorRegistry.Unlock()
		return existing, nil
	}
	vaneNativeCollectorRegistry.Unlock()
	digest := sha256.Sum256([]byte(key))
	ownedSpec := *spec
	ownedSpec.directory = filepath.Join(spec.directory, "g-"+hex.EncodeToString(digest[:6]))
	if err := os.MkdirAll(ownedSpec.directory, 0o700); err != nil {
		return nil, fmt.Errorf("create collector directory: %w", err)
	}
	privacyKey, privacyKeyID, err := vaneNativePrivacyKey()
	if err != nil {
		return nil, fmt.Errorf("load privacy key: %w", err)
	}
	if err := recoverVaneNativeOpenFiles(ownedSpec.directory); err != nil {
		return nil, fmt.Errorf("recover collector files: %w", err)
	}
	collector := &vaneNativeCollector{
		spec:         ownedSpec,
		runID:        vaneNativeRandomID(16),
		privacyKey:   privacyKey,
		privacyKeyID: privacyKeyID,
		registryKey:  key,
		references:   1,
		control:      make(chan vaneNativeEvent, spec.queueSize),
		segment:      make(chan vaneNativeEvent, spec.queueSize),
		stop:         make(chan struct{}), done: make(chan struct{}), started: make(chan error, 1),
	}
	go collector.run()
	if err := waitVaneCollectorStarted(collector, vaneNativeReleaseDeadline); err != nil {
		return nil, err
	}
	vaneNativeCollectorRegistry.Lock()
	vaneNativeCollectorRegistry.entries[key] = collector
	vaneNativeCollectorRegistry.Unlock()
	return collector, nil
}

// waitVaneCollectorStarted bounds how long an acquire waits for the run
// goroutine's first open+flush+sync (#244). The wait used to be unbounded:
// a hung disk in openFile or Sync held PrepareVaneLearningStates — and the
// config apply behind it — forever, with no log line, while the release
// path already gave up after vaneNativeReleaseDeadline. On timeout the
// collector is stopped, so when the run goroutine eventually unblocks it
// sees the closed stop channel and exits instead of running orphaned; the
// buffered started channel means its signal never blocks. The caller treats
// the error like any other acquire failure: the group runs with native
// events disabled and a later reload retries.
func waitVaneCollectorStarted(collector *vaneNativeCollector, deadline time.Duration) error {
	select {
	case err := <-collector.started:
		return err
	case <-time.After(deadline):
		collector.stopCollector()
		return fmt.Errorf("collector startup timed out after %s", deadline)
	}
}

// stopCollector delivers the stop signal once, from either the release path or a
// startup timeout.
func (c *vaneNativeCollector) stopCollector() {
	c.stopOnce.Do(func() {
		c.ingressMu.Lock()
		c.stopped = true
		c.incompleteAttempts.Store(c.activeAttempts.Load())
		close(c.stop)
		c.ingressMu.Unlock()
	})
}

func releaseVaneNativeCollector(collector *vaneNativeCollector) {
	if collector == nil {
		return
	}
	vaneNativeCollectorRegistry.Lock()
	current := vaneNativeCollectorRegistry.entries[collector.registryKey]
	if current != collector || collector.references < 1 {
		vaneNativeCollectorRegistry.Unlock()
		return
	}
	collector.references--
	if collector.references != 0 {
		vaneNativeCollectorRegistry.Unlock()
		return
	}
	delete(vaneNativeCollectorRegistry.entries, collector.registryKey)
	vaneNativeCollectorRegistry.Unlock()
	collector.stopCollector()
	select {
	case <-collector.done:
	case <-time.After(vaneNativeReleaseDeadline):
		// AUDIT-2026-11-28: a hung disk must not hold the config mux forever —
		// the writer goroutine finishes on its own or the process is wedged
		// anyway.
		log.Warnln("Vane native collector for %s did not drain within %s; reload continues", collector.registryKey, vaneNativeReleaseDeadline)
	}
}

func vaneNativeRandomID(size int) string {
	payload := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		digest := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		payload = digest[:size]
	}
	return hex.EncodeToString(payload)
}

func (c *vaneNativeCollector) nextEvent(event vaneNativeEvent, segment bool) {
	if c == nil {
		return
	}
	c.ingressMu.RLock()
	defer c.ingressMu.RUnlock()
	c.nextEventLocked(event, segment)
}

func (c *vaneNativeCollector) nextEventLocked(event vaneNativeEvent, segment bool) {
	if c.stopped {
		// The completeness snapshot is immutable after stop. Attempts alive at
		// the shutdown fence are represented by incomplete_attempts; callbacks
		// after a terminal attempt are outside this collection interval.
		return
	}
	event.SourceSchema = vaneNativeSourceSchema
	event.RunID = c.runID
	event.EventSeq = c.sequence.Add(1)
	event.EventID = fmt.Sprintf("%s:%d", c.runID, event.EventSeq)
	queue := c.control
	if segment {
		queue = c.segment
	}
	select {
	case queue <- event:
	default:
		if segment {
			c.droppedSegment.Add(1)
		} else {
			c.droppedControl.Add(1)
		}
	}
}

func (c *vaneNativeCollector) beginAttempt() bool {
	if c == nil {
		return false
	}
	c.ingressMu.RLock()
	defer c.ingressMu.RUnlock()
	if c.stopped {
		return false
	}
	c.activeAttempts.Add(1)
	return true
}

func (c *vaneNativeCollector) finishAttempt(event vaneNativeEvent) {
	if c == nil {
		return
	}
	c.ingressMu.RLock()
	defer c.ingressMu.RUnlock()
	c.nextEventLocked(event, false)
	c.activeAttempts.Add(-1)
}

func (c *vaneNativeCollector) token(domain, value string) string {
	if c == nil || len(c.privacyKey) == 0 || value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, c.privacyKey)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (c *vaneNativeCollector) run() {
	defer close(c.done)
	signalStarted := func(err error) {
		if c.started != nil {
			c.started <- err
			close(c.started)
		}
	}
	var file *os.File
	var writer *bufio.Writer
	var path string
	var openedAt time.Time
	var bytesWritten int64
	var firstSeq, lastSeq uint64
	var fileEvents uint64
	var fileFailed bool
	index := uint64(0)
	dropEvent := func(event vaneNativeEvent) {
		if event.EventType == "throughput" {
			c.droppedSegment.Add(1)
		} else {
			c.droppedControl.Add(1)
		}
	}

	closeFile := func() {
		if file == nil {
			return
		}
		footer := vaneNativeEvent{
			SourceSchema: vaneNativeSourceSchema, RunID: c.runID,
			EventType: "file_footer", ObservedUnixNano: time.Now().UnixNano(),
			WrittenEvents: fileEvents, DroppedControl: c.droppedControl.Load(),
			DroppedSegment: c.droppedSegment.Load(), FirstEventSeq: firstSeq,
			LastEventSeq: lastSeq, PrivacyKeyID: c.privacyKeyID,
			IncompleteAttempts: c.incompleteAttempts.Load(),
		}
		payload, marshalErr := json.Marshal(footer)
		if marshalErr != nil {
			fileFailed = true
		} else if _, writeErr := writer.Write(append(payload, '\n')); writeErr != nil {
			fileFailed = true
		}
		if flushErr := writer.Flush(); flushErr != nil {
			fileFailed = true
		}
		if syncErr := file.Sync(); syncErr != nil {
			fileFailed = true
		}
		if closeErr := file.Close(); closeErr != nil {
			fileFailed = true
		}
		targetSuffix := ".ready"
		if fileFailed {
			targetSuffix = ".failed"
		}
		target := strings.TrimSuffix(path, ".open") + targetSuffix
		if renameErr := os.Rename(path, target); renameErr != nil {
			fileFailed = true
		}
		pruneVaneNativeFiles(c.spec.directory)
		file, writer, path = nil, nil, ""
		bytesWritten, firstSeq, lastSeq, fileEvents, fileFailed = 0, 0, 0, 0, false
	}
	openFile := func(now time.Time) error {
		index++
		name := fmt.Sprintf("vane-native-v1.%s.%d.%d.jsonl.open", c.runID, now.Unix(), index)
		path = filepath.Join(c.spec.directory, name)
		opened, openErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr != nil {
			return openErr
		}
		file = opened
		writer = bufio.NewWriterSize(file, 256<<10)
		openedAt = now
		header := vaneNativeEvent{
			SourceSchema: vaneNativeSourceSchema, FeatureSchema: vaneNativeFeatureSchema,
			RunID: c.runID, EventType: "file_header", ObservedUnixNano: now.UnixNano(),
			PrivacyKeyID: c.privacyKeyID,
		}
		payload, _ := json.Marshal(header)
		written, writeErr := writer.Write(append(payload, '\n'))
		bytesWritten = int64(written)
		if writeErr != nil {
			// Close the just-opened handle on a failed header write: the caller
			// only logs and returns (no closeFile), so without this the fd leaks
			// and a partial .open is left behind. Resetting file/writer makes the
			// next write rediscover file==nil and open a fresh index.
			fileFailed = true
			_ = file.Close()
			file, writer, path = nil, nil, ""
		}
		return writeErr
	}
	writeEvent := func(event vaneNativeEvent) {
		now := time.Now()
		if file == nil {
			if err := openFile(now); err != nil {
				log.Errorln("Vane native collector cannot open output: %s", err.Error())
				dropEvent(event)
				return
			}
		}
		payload, err := json.Marshal(event)
		if err != nil {
			dropEvent(event)
			return
		}
		if bytesWritten+int64(len(payload)+1) > c.spec.maxFileSize || now.Sub(openedAt) >= c.spec.maxFileAge {
			closeFile()
			if err := openFile(now); err != nil {
				log.Errorln("Vane native collector cannot rotate output: %s", err.Error())
				dropEvent(event)
				return
			}
		}
		written, err := writer.Write(append(payload, '\n'))
		if err != nil {
			if !fileFailed {
				log.Errorln("Vane native collector write failed: %s", err.Error())
			}
			fileFailed = true
			dropEvent(event)
			return
		}
		bytesWritten += int64(written)
		if firstSeq == 0 || event.EventSeq < firstSeq {
			firstSeq = event.EventSeq
		}
		if event.EventSeq > lastSeq {
			lastSeq = event.EventSeq
		}
		fileEvents++
	}
	if err := openFile(time.Now()); err != nil {
		signalStarted(fmt.Errorf("open collector output: %w", err))
		return
	}
	if err := writer.Flush(); err != nil {
		fileFailed = true
		closeFile()
		signalStarted(fmt.Errorf("flush collector header: %w", err))
		return
	}
	if err := file.Sync(); err != nil {
		fileFailed = true
		closeFile()
		signalStarted(fmt.Errorf("sync collector header: %w", err))
		return
	}
	signalStarted(nil)

	ticker := time.NewTicker(c.spec.flushInterval)
	defer ticker.Stop()
	for {
		// Prefer lifecycle/control events without starving segment events.
		select {
		case event := <-c.control:
			writeEvent(event)
			continue
		default:
		}
		select {
		case event := <-c.control:
			writeEvent(event)
		case event := <-c.segment:
			writeEvent(event)
		case <-ticker.C:
			if writer != nil {
				if err := writer.Flush(); err != nil {
					if !fileFailed {
						log.Errorln("Vane native collector flush failed: %s", err.Error())
					}
					fileFailed = true
				}
			}
		case <-c.stop:
			for {
				select {
				case event := <-c.control:
					writeEvent(event)
					continue
				default:
				}
				select {
				case event := <-c.segment:
					writeEvent(event)
				default:
					closeFile()
					return
				}
			}
		}
	}
}

func vaneNativePrivacyKey() ([]byte, string, error) {
	path := filepath.Join(C.Path.HomeDir(), "vane-native.key")
	payload, err := os.ReadFile(path)
	if err == nil && len(payload) != 32 {
		// #245: a short write used to leave a partial key behind, and every
		// later acquire failed the size check below forever — the collector
		// stayed disabled until someone deleted the file by hand. A stale
		// invalid-size file is removed once, with a warning, so a fresh key
		// is created below instead of failing forever. Rotating the key only
		// changes the HMAC tokens in new event files; the old file was
		// unusable anyway.
		log.Warnln("Vane native privacy key %s has invalid size %d; removing it to create a fresh key", path, len(payload))
		if removeErr := os.Remove(path); removeErr != nil {
			return nil, "", fmt.Errorf("vane native privacy key has invalid size %d", len(payload))
		}
		payload, err = os.ReadFile(path)
	}
	if errors.Is(err, os.ErrNotExist) {
		payload = make([]byte, 32)
		if _, err = io.ReadFull(rand.Reader, payload); err != nil {
			return nil, "", err
		}
		// Publish via a temp file + link, never by writing the live path
		// directly: a short write, a failed sync/close, or a crash
		// mid-write leaves only the temp file behind (removed below), and
		// the next acquire retries creation instead of tripping the size
		// check forever. os.Link is the atomic publish and keeps the
		// exactly-one-wins property the old O_EXCL create had: the loser
		// re-reads the winner's key.
		tmpPath := filepath.Join(filepath.Dir(path), "vane-native.key.tmp."+vaneNativeRandomID(8))
		tmp, createErr := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if createErr != nil {
			return nil, "", createErr
		}
		written, writeErr := tmp.Write(payload)
		if writeErr == nil && written != len(payload) {
			writeErr = io.ErrShortWrite
		}
		if syncErr := tmp.Sync(); writeErr == nil {
			writeErr = syncErr
		}
		if closeErr := tmp.Close(); writeErr == nil {
			writeErr = closeErr
		}
		if writeErr != nil {
			_ = os.Remove(tmpPath)
			return nil, "", writeErr
		}
		if linkErr := os.Link(tmpPath, path); linkErr != nil {
			_ = os.Remove(tmpPath)
			if errors.Is(linkErr, os.ErrExist) {
				payload, err = os.ReadFile(path)
			} else {
				return nil, "", linkErr
			}
		} else {
			// The temp name is a second link to the published inode.
			_ = os.Remove(tmpPath)
		}
	}
	if err != nil {
		return nil, "", err
	}
	if len(payload) != 32 {
		return nil, "", fmt.Errorf("vane native privacy key has invalid size %d", len(payload))
	}
	digest := sha256.Sum256(payload)
	return payload, hex.EncodeToString(digest[:8]), nil
}

func recoverVaneNativeOpenFiles(directory string) error {
	matches, err := filepath.Glob(filepath.Join(directory, "vane-native-v1.*.jsonl.open"))
	if err != nil {
		return err
	}
	sort.Strings(matches)
	for _, path := range matches {
		completeSize, found, scanErr := vaneNativeLastCompleteLine(path)
		if scanErr != nil {
			return scanErr
		}
		if !found {
			if removeErr := os.Remove(path); removeErr != nil {
				return removeErr
			}
			continue
		}
		if truncateErr := os.Truncate(path, completeSize); truncateErr != nil {
			return truncateErr
		}
		// A crash-recovered file has no trustworthy footer/drop counters. Keep
		// its complete lines for diagnostics, but never advertise it as a
		// lossless training input.
		if renameErr := os.Rename(path, strings.TrimSuffix(path, ".open")+".recovered"); renameErr != nil {
			return renameErr
		}
	}
	return nil
}

func vaneNativeLastCompleteLine(path string) (int64, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, false, err
	}
	const blockSize = int64(64 << 10)
	buffer := make([]byte, blockSize)
	for end := info.Size(); end > 0; {
		start := end - blockSize
		if start < 0 {
			start = 0
		}
		length := end - start
		read, readErr := file.ReadAt(buffer[:length], start)
		if readErr != nil && readErr != io.EOF {
			return 0, false, readErr
		}
		if index := bytes.LastIndexByte(buffer[:read], '\n'); index >= 0 {
			return start + int64(index) + 1, true, nil
		}
		end = start
	}
	return 0, false, nil
}

func FlushVaneNativeCollectorsContext(ctx context.Context) error {
	vaneNativeCollectorRegistry.Lock()
	collectors := make([]*vaneNativeCollector, 0, len(vaneNativeCollectorRegistry.entries))
	for _, collector := range vaneNativeCollectorRegistry.entries {
		collectors = append(collectors, collector)
	}
	vaneNativeCollectorRegistry.Unlock()
	for _, collector := range collectors {
		collector.stopOnce.Do(func() {
			collector.ingressMu.Lock()
			collector.stopped = true
			collector.incompleteAttempts.Store(collector.activeAttempts.Load())
			close(collector.stop)
			collector.ingressMu.Unlock()
		})
	}
	for _, collector := range collectors {
		select {
		case <-collector.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type vaneNativeAttempt struct {
	collector        *vaneNativeCollector
	id               string
	decisionUnixNano int64
	groupID          string
	nodeID           string
	nodeIDStable     bool
	transport        string
	features         [8]float64
	exploration      bool
	handoff          bool

	outcomeOnce  sync.Once
	responseOnce sync.Once
	endOnce      sync.Once
	segmentIndex atomic.Uint64
}

func (a *Vane) newNativeAttempt(decision vanePickDecision, metadata *C.Metadata, transport vaneTransport, now time.Time) *vaneNativeAttempt {
	collector := a.collector
	if collector == nil || decision.proxy == nil || metadata == nil {
		return nil
	}
	features := prepareVaneNativeFeatures(metadata, decision.proxy, a.Name())
	if !collector.beginAttempt() {
		return nil
	}
	attempt := &vaneNativeAttempt{
		collector:        collector,
		id:               fmt.Sprintf("%s:a%d", collector.runID, collector.attempts.Add(1)),
		decisionUnixNano: now.UnixNano(), groupID: collector.token("group", a.Name()),
		nodeID:       collector.token("node", decision.identity),
		nodeIDStable: decision.identity != "" && !strings.HasPrefix(decision.identity, "instance:"),
		transport:    vaneNativeTransportName(transport),
		features:     features, exploration: decision.exploration != nil, handoff: decision.handoff != nil,
	}
	attempt.emit(vaneNativeEvent{EventType: "decision"}, false, now)
	return attempt
}

func prepareVaneNativeFeatures(metadata *C.Metadata, proxy C.Proxy, group string) [8]float64 {
	isUDP := 0.0
	if metadata.NetWork == C.UDP {
		isUDP = 1
	}

	host := strings.TrimSpace(metadata.Host)
	asn := strings.TrimSpace(metadata.DstIPASN)
	ip := ""
	if metadata.DstIP.IsValid() {
		ip = metadata.DstIP.String()
	}
	return [8]float64{
		isUDP,
		1 - isUDP,
		math.Log1p(float64(metadata.DstPort)),
		vaneNativeFeatureHash(asn, 500),
		vaneNativeFeatureHash(host, 1000),
		vaneNativeFeatureHash(ip, 10000),
		vaneNativeFeatureHash(group, 200),
		float64(proxy.Type()),
	}
}

// vaneNativeFeatureHash maps a categorical feature (ASN, host, IP, group) into a
// fixed bucket count for the model. FNV-1a without a key is deliberate: this is
// the hashing trick for feature encoding, not a MAC -- determinism across
// restarts matters and there is no secret to protect (#258).
func vaneNativeFeatureHash(text string, buckets uint32) float64 {
	if text == "" || buckets == 0 {
		return 0
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(text))
	return float64(hash.Sum32()%buckets + 1)
}

func (a *vaneNativeAttempt) decorate(event vaneNativeEvent, now time.Time) vaneNativeEvent {
	if a == nil || a.collector == nil {
		return event
	}
	event.FeatureSchema = vaneNativeFeatureSchema
	event.ObservedUnixNano = now.UnixNano()
	event.AttemptID = a.id
	event.DecisionUnixNano = a.decisionUnixNano
	event.GroupID, event.NodeID, event.NodeIDStable = a.groupID, a.nodeID, a.nodeIDStable
	event.Transport, event.Features = a.transport, a.features
	event.Exploration, event.Handoff = a.exploration, a.handoff
	return event
}

func (a *vaneNativeAttempt) emit(event vaneNativeEvent, segment bool, now time.Time) {
	if a == nil || a.collector == nil {
		return
	}
	a.collector.nextEvent(a.decorate(event, now), segment)
}

func (a *vaneNativeAttempt) setup(now time.Time, elapsed time.Duration, status string, deferred bool) {
	if a == nil {
		return
	}
	a.emit(vaneNativeEvent{EventType: "setup", SetupStatus: status, Deferred: deferred, Metric: "connect", ElapsedNano: elapsed.Nanoseconds(), Value: float64(elapsed) / float64(time.Millisecond)}, false, now)
}

func (a *vaneNativeAttempt) outcome(now time.Time, outcome, boundary, errorClass string) {
	if a == nil {
		return
	}
	a.outcomeOnce.Do(func() {
		value := 0.0
		if outcome == "failure" {
			value = 1
		}
		a.emit(vaneNativeEvent{EventType: "outcome", Outcome: outcome, Boundary: boundary, ErrorClass: errorClass, Metric: "failure", Value: value}, false, now)
	})
}

func (a *vaneNativeAttempt) response(now time.Time, elapsed time.Duration) {
	if a == nil {
		return
	}
	a.responseOnce.Do(func() {
		a.emit(vaneNativeEvent{EventType: "response", Metric: "response", ElapsedNano: elapsed.Nanoseconds(), Value: float64(elapsed) / float64(time.Millisecond)}, false, now)
	})
}

func (a *vaneNativeAttempt) throughput(now time.Time, observation vaneThroughputObservation, reason string) {
	if a == nil {
		return
	}
	a.emit(vaneNativeEvent{EventType: "throughput", Metric: "throughput", Value: observation.BitsPerSecond, ElapsedNano: observation.Duration.Nanoseconds(), Bytes: observation.Bytes, TotalBytes: observation.TotalBytes, SegmentIndex: a.segmentIndex.Add(1), EndReason: reason}, true, now)
}

func (a *vaneNativeAttempt) end(now time.Time, reason string, observation vaneConnectionCloseObservation) {
	if a == nil {
		return
	}
	a.endOnce.Do(func() {
		event := a.decorate(vaneNativeEvent{EventType: "attempt_end", EndReason: reason, ElapsedNano: observation.Age.Nanoseconds(), WrotePayload: observation.WrotePayload, TotalBytes: observation.TotalReadBytes}, now)
		a.collector.finishAttempt(event)
	})
}

func vaneNativeTransportName(transport vaneTransport) string {
	if transport == vaneTransportUDP {
		return "udp"
	}
	return "tcp"
}

func vaneNativeErrorClass(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, C.ErrNotSupport) {
		return "unsupported"
	}
	if errors.Is(err, io.ErrClosedPipe) {
		return "closed"
	}
	return "other"
}

// AUDIT-2026-11-28 retention: rotated event files used to be kept forever
// (~1.5GB/day at default rates). The writer prunes only its own directory
// after each rotate, keeping vaneNativeRetainedFiles rotated files. Nothing
// sweeps sibling directories: after a spec change the old g-<hash>
// directory is not reclaimed automatically and must be removed by hand.
const vaneNativeRetainedFiles = 48

// vaneNativeReleaseDeadline bounds how long a reload waits for a collector
// to start (first open+flush+sync, #244) and to drain and sync before giving
// up on it. A hung disk must not hold the config mux forever.
var vaneNativeReleaseDeadline = 2 * time.Second

func vaneNativeRotatedName(name string) bool {
	return strings.HasSuffix(name, ".ready") || strings.HasSuffix(name, ".failed") || strings.HasSuffix(name, ".recovered")
}

func pruneVaneNativeFiles(directory string) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	type rotatedFile struct {
		name    string
		modTime time.Time
	}
	var rotated []rotatedFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "vane-native-v1.") || !vaneNativeRotatedName(entry.Name()) {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		rotated = append(rotated, rotatedFile{entry.Name(), info.ModTime()})
	}
	if len(rotated) <= vaneNativeRetainedFiles {
		return
	}
	sort.Slice(rotated, func(i, j int) bool { return rotated[i].modTime.Before(rotated[j].modTime) })
	for _, item := range rotated[:len(rotated)-vaneNativeRetainedFiles] {
		if removeErr := os.Remove(filepath.Join(directory, item.name)); removeErr != nil {
			log.Warnln("Vane native collector cannot prune %s: %s", item.name, removeErr.Error())
		}
	}
}
