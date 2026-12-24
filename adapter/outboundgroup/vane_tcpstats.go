package outboundgroup

import (
	"net"
	"reflect"
	"time"
	"unsafe"
)

// vaneTCPStats snapshots the kernel's cumulative TCP counters for one socket.
// Both sides are monotonic over the socket lifetime, so a single read at
// settle time yields the connection's cumulative retransmission ratio.
type vaneTCPStats struct {
	segsOut      uint64
	retransSegs  uint64
	bytesSent    uint64
	bytesRetrans uint64
	// rttMicros is TCP_INFO's smoothed RTT. Zero means the kernel has no timed
	// sample yet, not "instant".
	rttMicros uint32
}

// rtt returns the socket's smoothed RTT. ok is false when the kernel reported
// no timed sample (or the read was unsupported) — never "zero latency".
func (s *vaneTCPStats) rtt() (time.Duration, bool) {
	if s == nil || s.rttMicros == 0 {
		return 0, false
	}
	return time.Duration(s.rttMicros) * time.Microsecond, true
}

// lossCounters returns the raw denominator and numerator behind lossRate,
// in bytes (#313 PR-E 37). TCP_INFO's segment counters are uint32 and wrap
// on a long-lived socket (~4B segments), while bytes_sent/bytes_retrans
// are uint64; and booking segments from one socket and bytes from another
// into the same cumulative pool mixed units in one ratio. Bytes are the
// canonical unit; segments remain only for a kernel that reports no byte
// counters, scaled by a typical MSS so the pool stays one unit.
func (s *vaneTCPStats) lossCounters() (uint64, uint64) {
	if s == nil {
		return 0, 0
	}
	if s.bytesSent > 0 {
		return s.bytesSent, s.bytesRetrans
	}
	return s.segsOut * vaneTCPSegmentBytes, s.retransSegs * vaneTCPSegmentBytes
}

// vaneTCPSegmentBytes is the nominal MSS used to express segment-only
// counters in the byte unit.
const vaneTCPSegmentBytes = 1460

// lossRate returns the socket's cumulative retransmission ratio, byte-based
// for the same wrap/unit reasons as lossCounters. ok is false when nothing
// was ever sent: a socket without evidence cannot claim a loss rate. A nil
// stats pointer means the read was unsupported, never "no loss".
func (s *vaneTCPStats) lossRate() (float64, bool) {
	sent, retrans := s.lossCounters()
	if sent == 0 {
		return 0, false
	}
	rate := float64(retrans) / float64(sent)
	if rate > 1 {
		rate = 1
	}
	return rate, true
}

// vaneLossMinWindowSegments is how many NEW segments must arrive inside one
// live window before its own retransmission ratio may be read. A 5s window
// on a real transfer carries hundreds, so 20 keeps slow flows readable
// without letting a handshake retransmission pose as heavy loss.
const vaneLossMinWindowSegments = 20

// vaneLossMinWindowBytes is the byte fallback for the windowed ratio when
// the kernel reports no segment counts.
const vaneLossMinWindowBytes = uint64(32 * 1024)

// windowLossRateSince is the retransmission ratio of the window since prev:
// (retrans - prevRetrans) / (segs - prevSegs), so a stale burst from an
// earlier window cannot keep convicting the flow forever. Segments are the
// primary denominator; the byte ratio is the fallback when the kernel did
// not report segment counts. ok is false when prev is nil (the first window
// has no delta to measure), when the counters reset, or when too few new
// segments back the ratio. The close-time read keeps lossRate: settlement
// books the raw counters, where every socket counts.
func (s *vaneTCPStats) windowLossRateSince(prev *vaneTCPStats) (float64, bool) {
	if s == nil || prev == nil {
		return 0, false
	}
	// Byte deltas first (#313 PR-E 37): the uint32 segment counters wrap
	// mid-window on a long-lived socket and the delta read as a reset.
	if s.bytesSent > 0 && prev.bytesSent > 0 {
		if s.bytesSent < prev.bytesSent || s.bytesRetrans < prev.bytesRetrans {
			return 0, false
		}
		if delta := s.bytesSent - prev.bytesSent; delta < vaneLossMinWindowBytes {
			return 0, false
		} else {
			return clampVaneLossRate(float64(s.bytesRetrans-prev.bytesRetrans) / float64(delta)), true
		}
	}
	if s.segsOut > 0 && prev.segsOut > 0 {
		if s.segsOut < prev.segsOut || s.retransSegs < prev.retransSegs {
			return 0, false
		}
		if delta := s.segsOut - prev.segsOut; delta < vaneLossMinWindowSegments {
			return 0, false
		} else {
			return clampVaneLossRate(float64(s.retransSegs-prev.retransSegs) / float64(delta)), true
		}
	}
	return 0, false
}

func clampVaneLossRate(rate float64) float64 {
	if rate > 1 {
		return 1
	}
	if rate < 0 {
		return 0
	}
	return rate
}

// vaneTCPUnwrapDepth bounds the wrapper walk so a malicious or buggy wrapper
// chain cannot spin the reader.
const vaneTCPUnwrapDepth = 256

// vaneUnwrapTCPConn peels transport wrappers (TLS, stat and metric conns,
// multiplexers) off until the raw *net.TCPConn appears. Wrappers are followed
// through their Upstream()/NetConn() exits first, then by reflection over
// struct fields. Cycles and dead ends return nil: "unsupported", which callers
// must distinguish from a genuine zero loss rate.
func vaneUnwrapTCPConn(conn net.Conn) *net.TCPConn {
	visited := make(map[uintptr]bool)
	current := conn
	for step := 0; current != nil && step < vaneTCPUnwrapDepth; step++ {
		if tcpConn, ok := current.(*net.TCPConn); ok {
			return tcpConn
		}
		value := reflect.ValueOf(current)
		if value.Kind() != reflect.Ptr || value.IsNil() {
			return nil
		}
		key := value.Pointer()
		if visited[key] {
			return nil
		}
		visited[key] = true
		switch unwrapped := current.(type) {
		case interface{ Upstream() net.Conn }:
			current = unwrapped.Upstream()
		case interface{ Upstream() any }:
			next, ok := unwrapped.Upstream().(net.Conn)
			if !ok {
				return nil
			}
			current = next
		case interface{ NetConn() net.Conn }:
			current = unwrapped.NetConn()
		default:
			current = vaneReflectTCPUnwrap(current)
		}
	}
	return nil
}

// vaneReflectTCPUnwrap descends into a wrapper struct that hides its wrapped
// connection in a (possibly unexported) field. Ambiguity or absence stops the
// walk: guessing between two connection-shaped fields could inspect the wrong
// socket, and an unsupported read is safer than a wrong one.
func vaneReflectTCPUnwrap(current net.Conn) net.Conn {
	value := reflect.ValueOf(current)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return nil
	}
	structValue := value.Elem()
	if structValue.Kind() != reflect.Struct {
		return nil
	}
	connType := reflect.TypeOf((*net.Conn)(nil)).Elem()
	var found reflect.Value
	for index := 0; index < structValue.NumField(); index++ {
		field := structValue.Field(index)
		if !field.Type().Implements(connType) {
			continue
		}
		if found.IsValid() {
			return nil
		}
		found = field
	}
	if !found.IsValid() {
		return nil
	}
	if found.CanInterface() {
		next, _ := found.Interface().(net.Conn)
		return next
	}
	// Unexported field: the Implements check above already proved the type,
	// so read it through an unsafe alias of the same address.
	inner := reflect.NewAt(found.Type(), unsafe.Pointer(found.UnsafeAddr())).Elem()
	next, _ := inner.Interface().(net.Conn)
	return next
}
