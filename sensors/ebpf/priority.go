package ebpf

// Priority lanes: "flood, then exec" resistance.
//
// A bounded queue that drops by arrival order lets an attacker flood cheap
// bulk events (file writes, forks, byte counters) and then run the real payload
// into a full queue. Two defences, one per bounded buffer:
//
//   - kernel ring buffer: LOW kinds are admitted only while the ring is under
//     half full (xh_reserve_lo in all.bpf.c); HIGH kinds use the whole ring.
//   - this file: the same split for the consumer channel. LOW events may only
//     occupy the first lowFrac of the channel and are shed (counted per class)
//     when it is fuller than that. HIGH events always try the channel first and
//     overflow into a separate bounded lane drained by a forwarder goroutine
//     that blocks (never drops) on the channel.
//
// Honest limit: HIGH events can still be lost when the HIGH lane itself is
// exhausted (an exec/connect flood faster than the pipeline drains) or when
// the whole ring is full. Those losses are counted separately and surfaced as
// high_priority_drops_total; nothing here claims 100%.

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// IsLowPriorityKind reports whether kind is ALWAYS a bulk class that is shed
// first: net byte counters, SSL plaintext snippets and flow-close records.
// Each is reconstructible or advisory (flow rows age out, bytes are periodic,
// SSL snippets are samples) and none feeds lineage, taint or incident chains.
// A plain file write (KindFileWrite, op=write) is LOW only via isLowPriorityRecord.
//
// Deliberately HIGH although they look bulk: fork (carries the forker identity
// that taint/causal propagation needs; already bounded by the kernel fork-rate
// guard), proc exit, file taint-hit (deduped once per reader/inode and the
// detection primitive of the dropper chain), file chmod and write_flood (the
// flood visibility record itself), connect/accept/bind, DNS, FastCGI.
func IsLowPriorityKind(k EventKind) bool {
	switch k {
	case KindNetBytes, KindSSLRead, KindNetClose, KindNetUDPClose:
		return true
	}
	return false
}

// fcOpWrite mirrors XH_FC_OP_WRITE; chmod (2) and write_flood (3) are HIGH.
const fcOpWrite = 1

// isLowPriorityRecord classifies an undecoded record. A file_write record is
// LOW only when its op is a plain write; an unreadable op is treated as HIGH.
func isLowPriorityRecord(raw []byte) bool {
	k, ok := rawKind(raw)
	if !ok {
		return false
	}
	if IsLowPriorityKind(k) {
		return true
	}
	if k != KindFileWrite {
		return false
	}
	// payload offset = base header + v2 identity (16) + v3 lineage (16);
	// struct xh_fc_write_evt: ino u64, dev u32, gen u32, first u64, last u64,
	// flags u32, op u32 -> op at payload+36.
	rawK := uint32(raw[8]) | uint32(raw[9])<<8 | uint32(raw[10])<<16 | uint32(raw[11])<<24
	off := hdrSize
	if rawK&hdrV2Flag != 0 {
		off += 16
	}
	if rawK&hdrV3Flag != 0 {
		off += 16
	}
	off += 36
	if len(raw) < off+4 {
		return false
	}
	return binary.LittleEndian.Uint32(raw[off:off+4]) == fcOpWrite
}

// rawKind extracts the event kind from an undecoded record without decoding it
// (header: ts_ns u64, kind u32). The v2/v3 flag bits are masked off.
func rawKind(raw []byte) (EventKind, bool) {
	if len(raw) < 12 {
		return 0, false
	}
	k := uint32(raw[8]) | uint32(raw[9])<<8 | uint32(raw[10])<<16 | uint32(raw[11])<<24
	k &^= hdrV2Flag | hdrV3Flag
	return EventKind(k), true
}

// defaultHighLaneCap bounds the HIGH-priority overflow lane. HIGH events are
// never shed, only lost when this lane is exhausted, so it has to absorb the
// longest burst the consumer cannot drain in real time. 8192 covered ~5-8 s of
// a 500-forks-a-second burst on vps1 and was exhausted in eight episodes in
// 72 minutes (0.15% of process events lost). 65536 covers about a minute of
// such a burst; worst case it holds roughly 65 MB of decoded events.
const defaultHighLaneCap = 65536

// lanes is the consumer-side two-level queue.
type lanes struct {
	out      chan<- model.Event
	lowLimit int // LOW events are admitted only while len(out) < lowLimit
	highQ    chan model.Event
	pending  atomic.Int64 // HIGH events in highQ or in flight in the forwarder

	dropLow  atomic.Uint64 // LOW shed (consumer side)
	dropHigh atomic.Uint64 // HIGH lost (lane exhausted)

	// block switches the lanes to back-pressure (scoped collection): every
	// event is delivered in arrival order with a blocking send and nothing is
	// ever shed or dropped here. When the consumer falls behind, the reader
	// stops draining the kernel ring, the ring fills, and the kernel counts
	// the loss per workload (xh_scope_acct): one exact place where events can
	// be lost, instead of several approximate ones. stop ends a blocked send.
	block bool
	stop  <-chan struct{}
}

func newLanes(out chan<- model.Event, highCap int) *lanes {
	if highCap <= 0 {
		highCap = defaultHighLaneCap
	}
	limit := cap(out) * 3 / 4
	if cap(out) < 4 {
		limit = cap(out)
	}
	return &lanes{out: out, lowLimit: limit, highQ: make(chan model.Event, highCap)}
}

// run is the forwarder: it drains the HIGH overflow lane into the consumer
// channel, blocking (never dropping) until ctx is done.
func (l *lanes) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-l.highQ:
			select {
			case l.out <- ev:
			case <-ctx.Done():
				return
			}
			l.pending.Add(-1)
		}
	}
}

// lowAdmissible is the cheap pre-decode check: false means a LOW record would
// be shed, so the caller can skip decoding it.
func (l *lanes) lowAdmissible() bool {
	if l.block {
		return true
	}
	return l.pending.Load() == 0 && (l.lowLimit == 0 || len(l.out) < l.lowLimit)
}

// deliver is the back-pressure path: a blocking, order-preserving send. It
// reports false only when the sensor is stopping.
func (l *lanes) deliver(ev model.Event) bool {
	select {
	case l.out <- ev:
		return true
	case <-l.stop:
		return false
	}
}

// offerLow sends a LOW event or sheds it. Never blocks. It reports whether the
// event was shed.
func (l *lanes) offerLow(ev model.Event) (shed bool) {
	if l.block {
		l.deliver(ev)
		return false
	}
	if !l.lowAdmissible() {
		l.dropLow.Add(1)
		return true
	}
	select {
	case l.out <- ev:
		return false
	default:
		l.dropLow.Add(1)
		return true
	}
}

// offerHigh sends a HIGH event. Direct when nothing is queued ahead of it
// (preserves order), otherwise through the overflow lane. Never blocks. It
// reports whether the event was lost.
func (l *lanes) offerHigh(ev model.Event) (dropped bool) {
	if l.block {
		l.deliver(ev)
		return false
	}
	if l.pending.Load() == 0 {
		select {
		case l.out <- ev:
			return false
		default:
		}
	}
	l.pending.Add(1)
	select {
	case l.highQ <- ev:
		return false
	default:
		l.pending.Add(-1)
		l.dropHigh.Add(1)
		return true
	}
}

// kindStats is cheap permanent per-kind accounting at the reader (three relaxed
// atomics per record, no allocation). Kinds >= maxKinds are folded into the last
// slot so a malformed kind can never index out of range.
const maxKinds = 64

type kindStats struct {
	recv    [maxKinds]atomic.Uint64
	shed    [maxKinds]atomic.Uint64
	dropped [maxKinds]atomic.Uint64
}

func kindSlot(k EventKind) int {
	if k >= maxKinds {
		return maxKinds - 1
	}
	return int(k)
}

func (s *kindStats) snapshot() []sensors.KindCount {
	var out []sensors.KindCount
	for i := 0; i < maxKinds; i++ {
		r, sh, d := s.recv[i].Load(), s.shed[i].Load(), s.dropped[i].Load()
		if r == 0 && sh == 0 && d == 0 {
			continue
		}
		out = append(out, sensors.KindCount{Kind: EventKind(i).String(), Received: r, Shed: sh, Dropped: d})
	}
	return out
}

// floodTracker turns per-class shed counters into a bounded alarm: at most one
// alarm per cooldown, so the alarm itself cannot be flooded. Suppressed alarms
// are counted, never silently lost.
type floodTracker struct {
	window    time.Duration
	threshold uint64 // LOW events shed within one window
	cooldown  time.Duration

	winStart time.Time
	baseKern uint64
	baseCons uint64
	lastAlrm time.Time
	alarms   uint64
	suppress uint64
	last     sensors.FloodAlarm
}

func newFloodTracker(window time.Duration, threshold uint64, cooldown time.Duration) *floodTracker {
	return &floodTracker{window: window, threshold: threshold, cooldown: cooldown}
}

// observe is called on a ticker with the monotonic cumulative counters. It
// returns true when it raised an alarm.
func (f *floodTracker) observe(now time.Time, kernelLow, consumerLow, high uint64) bool {
	if f.winStart.IsZero() {
		f.winStart, f.baseKern, f.baseCons = now, kernelLow, consumerLow
		return false
	}
	dk, dc := kernelLow-f.baseKern, consumerLow-f.baseCons
	shed := dk + dc
	elapsed := now.Sub(f.winStart)
	if elapsed < f.window && shed < f.threshold {
		return false
	}
	// the window is over, or the threshold was reached early: roll it
	f.winStart, f.baseKern, f.baseCons = now, kernelLow, consumerLow
	if shed < f.threshold {
		return false
	}
	if !f.lastAlrm.IsZero() && now.Sub(f.lastAlrm) < f.cooldown {
		f.suppress++
		return false
	}
	f.lastAlrm = now
	f.alarms++
	f.last = sensors.FloodAlarm{
		At: now.UTC(), WindowSeconds: elapsed.Seconds(), ShedLow: shed,
		ShedKernelLow: dk, ShedConsumerLow: dc, HighDropsTotal: high,
	}
	return true
}

func (f *floodTracker) snapshot() *sensors.FloodHealth {
	return &sensors.FloodHealth{
		Alarms: f.alarms, Suppressed: f.suppress, Last: f.last,
		WindowSeconds: f.window.Seconds(), Threshold: f.threshold,
	}
}
