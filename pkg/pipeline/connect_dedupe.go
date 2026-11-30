package pipeline

import (
	"container/list"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

// Connect dedupe (runs at the top of Handle, before ANY consumer).
//
// One TCP connect() yields two raw ebpf.net net_connect records from the same
// thread, in causal order: the sys_enter_connect TRACEPOINT (no src_port, no
// local_ip) and then the kprobe/tcp_connect record (src_port and local_ip).
// Rules, the correlator, stores and scorers must see ONE connect, so the second
// record of a pair is recognised here and withheld.
//
// PRIMARY = whichever record arrives first (normally the tracepoint). The
// tracepoint is the only record of a connect that fails before tcp_connect
// (ENETUNREACH, EACCES, ...) and of a UDP connect, so primary-first never loses
// a connect that the kprobe cannot see; the kprobe-only connect (tracepoint lost,
// TCP fast open, in-kernel connect) is promoted to primary when no tracepoint
// partner is pending. The kprobe-only fields (src_port, local_ip) are not lost:
// the withheld kprobe record is folded into the connstate row (the P2b-B rebind
// of the unbound connect row) and kept in the signed forensic chain.
//
// Matching key (nothing attacker-controlled as a string; every part is parsed
// to a fixed-size value): process generation (pid, process start time, pid
// namespace) + THREAD (tid: both records come from the same thread inside one
// connect() call) + destination address (v4-mapped unmapped) + port. A tracepoint
// is pending until a kprobe of the same key consumes the NEWEST pending one
// (the connect() it belongs to) or until connectDedupeTTL passes. Two
// tracepoints of one key are two connect() calls; a kprobe pairs with exactly
// one tracepoint: every tracepoint and every unmatched kprobe is evaluated,
// every matched kprobe is withheld.
//
// Reverse order (kprobe first, then its tracepoint) cannot be produced by the
// kernel for one thread but is tolerated for a short window
// (connectDedupeReverseWindow): the late tracepoint is the duplicate. This is
// the one place a distinct connect could be merged (a connect() syscall record
// from the same thread to the same dst within the window after a kprobe-only
// connect); it is counted separately (reverse_merged).
const (
	connectDedupeTTL           = 2 * time.Second
	connectDedupeReverseWindow = 100 * time.Millisecond
	connectDedupeDefaultCap    = 65536
	connectDedupeMaxPending    = 4 // pending tracepoints per key; overflow = oldest counted unpaired
)

type connectKey struct {
	pid, tid uint32
	start    uint64
	pidns    uint64
	addr     netip.Addr
	port     uint16
}

type connectEntry struct {
	key  connectKey
	tps  []time.Time // unmatched tracepoint primaries, oldest first
	kpAt time.Time   // unmatched kprobe primary (reverse-merge credit); zero when none
	last time.Time
	el   *list.Element
}

type connectDedupe struct {
	mu      sync.Mutex
	cap     int
	entries map[connectKey]*connectEntry
	lru     *list.List // front = most recent

	events, evaluated, dups, unmatched, reverse atomic.Uint64
	unpaired, enriched, chained, evictions      atomic.Uint64
	expired                                     atomic.Uint64
}

func newConnectDedupe(capacity int) *connectDedupe {
	if capacity <= 0 {
		capacity = connectDedupeDefaultCap
	}
	return &connectDedupe{cap: capacity, entries: make(map[connectKey]*connectEntry), lru: list.New()}
}

// connectKeyOf validates and builds the dedupe key; ok=false means the record
// is not eligible (not a well-formed outbound connect) and passes through.
func connectKeyOf(ev model.Event) (k connectKey, isKprobe, ok bool) {
	if ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_connect" || ev.PID == 0 {
		return k, false, false
	}
	a, err := netip.ParseAddr(ev.Tags["dst_ip"])
	if err != nil {
		return k, false, false
	}
	port, err := strconv.ParseUint(ev.Tags["dst_port"], 10, 16)
	if err != nil {
		return k, false, false
	}
	k = connectKey{pid: ev.PID, tid: ev.TID, addr: a.Unmap(), port: uint16(port)}
	if ki := ev.KernelIdentity; ki != nil {
		k.start, k.pidns = ki.StartBootNS, ki.PIDNamespaceID
	}
	if s := ev.Tags["src_port"]; s != "" {
		if n, err := strconv.ParseUint(s, 10, 16); err == nil && n != 0 {
			isKprobe = true
		}
	}
	return k, isKprobe, true
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// observe classifies one record. dup=true: withhold it (second record of an
// already-evaluated connect); reverse tells a tracepoint that merged into an
// earlier kprobe primary. eligible=false: not a connect record at all.
func (d *connectDedupe) observe(ev model.Event, now time.Time) (dup, kprobe, eligible bool) {
	k, isKP, ok := connectKeyOf(ev)
	if !ok {
		return false, false, false
	}
	d.events.Add(1)
	t := ev.Time
	if t.IsZero() {
		t = now
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweepLocked(t)
	e := d.entries[k]
	if e != nil {
		d.pruneLocked(e, t)
	}
	if isKP {
		if e != nil && len(e.tps) > 0 {
			// pairs with the NEWEST pending tracepoint (the connect() in flight on
			// this thread); older ones had no tcp_connect (failed / UDP).
			n := len(e.tps)
			d.unpaired.Add(uint64(n - 1))
			e.tps = e.tps[:0]
			d.touchLocked(e, t)
			d.dups.Add(1)
			return true, true, true
		}
		// no tracepoint partner: promoted to primary, leaves a reverse credit.
		if e == nil {
			e = d.newLocked(k, t)
		}
		e.kpAt = t
		d.touchLocked(e, t)
		d.unmatched.Add(1)
		d.evaluated.Add(1)
		return false, true, true
	}
	// tracepoint
	if e != nil && !e.kpAt.IsZero() && absDur(t.Sub(e.kpAt)) <= connectDedupeReverseWindow {
		e.kpAt = time.Time{}
		d.touchLocked(e, t)
		d.reverse.Add(1)
		d.dups.Add(1)
		return true, false, true
	}
	if e == nil {
		e = d.newLocked(k, t)
	}
	if len(e.tps) >= connectDedupeMaxPending {
		e.tps = e.tps[1:]
		d.unpaired.Add(1)
	}
	e.tps = append(e.tps, t)
	d.touchLocked(e, t)
	d.evaluated.Add(1)
	return false, false, true
}

func (d *connectDedupe) newLocked(k connectKey, t time.Time) *connectEntry {
	for len(d.entries) >= d.cap {
		if !d.evictOldestLocked() {
			break
		}
		d.evictions.Add(1)
	}
	e := &connectEntry{key: k, last: t}
	e.el = d.lru.PushFront(e)
	d.entries[k] = e
	return e
}

func (d *connectDedupe) touchLocked(e *connectEntry, t time.Time) {
	e.last = t
	d.lru.MoveToFront(e.el)
}

func (d *connectDedupe) removeLocked(e *connectEntry) {
	d.unpaired.Add(uint64(len(e.tps)))
	d.lru.Remove(e.el)
	delete(d.entries, e.key)
}

func (d *connectDedupe) evictOldestLocked() bool {
	el := d.lru.Back()
	if el == nil {
		return false
	}
	d.removeLocked(el.Value.(*connectEntry))
	return true
}

// pruneLocked drops pending tracepoints / the reverse credit older than the TTL.
func (d *connectDedupe) pruneLocked(e *connectEntry, t time.Time) {
	i := 0
	for i < len(e.tps) && t.Sub(e.tps[i]) > connectDedupeTTL {
		i++
	}
	if i > 0 {
		d.unpaired.Add(uint64(i))
		e.tps = e.tps[i:]
	}
	if !e.kpAt.IsZero() && t.Sub(e.kpAt) > connectDedupeReverseWindow {
		e.kpAt = time.Time{}
	}
}

// sweepLocked ages out idle entries from the LRU tail (amortised O(1)).
func (d *connectDedupe) sweepLocked(t time.Time) {
	for i := 0; i < 8; i++ {
		el := d.lru.Back()
		if el == nil {
			return
		}
		e := el.Value.(*connectEntry)
		if t.Sub(e.last) <= connectDedupeTTL {
			return
		}
		d.removeLocked(e)
		d.expired.Add(1)
	}
}

func (d *connectDedupe) stats() connstate.ConnectDedupeStats {
	d.mu.Lock()
	n := len(d.entries)
	d.mu.Unlock()
	dups := d.dups.Load()
	return connstate.ConnectDedupeStats{
		Enabled: true, EventsTotal: d.events.Load(), Evaluated: d.evaluated.Load(),
		DuplicatesSuppressed: dups, DuplicateUnmatched: d.unmatched.Load(), ReverseMerged: d.reverse.Load(),
		UnpairedTracepoint: d.unpaired.Load(), RowEnriched: d.enriched.Load(), ChainRetained: d.chained.Load(),
		RuleEvalsAvoided: dups, StateEvictions: d.evictions.Load(), StateExpired: d.expired.Load(), StateSize: n,
	}
}

func (p *Pipeline) connectDedupe() *connectDedupe {
	p.dedupeOnce.Do(func() { p.dedupe = newConnectDedupe(p.dedupeCap) })
	return p.dedupe
}

// ConnectDedupeStats returns the connect-dedupe counters (Enabled=false and
// all zero when the kill switch is set).
func (p *Pipeline) ConnectDedupeStats() connstate.ConnectDedupeStats {
	if p.DedupeConnectOff {
		return connstate.ConnectDedupeStats{}
	}
	return p.connectDedupe().stats()
}

// handleConnectDuplicate is the whole life of a withheld record: it carries no
// information the primary lacks except the kprobe-only fields, which go to the
// connstate row (rebind of the unbound connect row, local address, src_port)
// and the forensic chain. It is NOT evaluated by rules, correlator, scorers,
// takeover, incident graph, ledger, beacon, flow stats, unit learning, nor
// persisted in the hot/cold store.
func (p *Pipeline) handleConnectDuplicate(d *connectDedupe, ev model.Event, kprobe bool) {
	ev.Tags["connect_duplicate"] = "true"
	if kprobe && p.ConnTable != nil {
		feedConnstate(p.ConnTable, p.CGroupClassifier, ev)
		d.enriched.Add(1)
	}
	if p.ForensicsChain != nil {
		if err := p.ForensicsChain.Add(ev); err == nil {
			d.chained.Add(1)
		}
	}
}
