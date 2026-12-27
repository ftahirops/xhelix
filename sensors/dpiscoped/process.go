package dpiscoped

import (
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// Userspace bounds. The kernel keeps no per-flow state; the only per-flow
// state here is the retry queue below.
const (
	// DefaultMaxPending caps ClientHellos waiting for their connect row, over
	// all workloads. A waiting hello is ~0.2 KB typical (about 0.5 KB with a
	// maximal name; estimated from the struct size, not measured), so the bound
	// is roughly 26-66 MB. No workload may hold more than three quarters of it,
	// so a flooding workload cannot take the place of a quiet one. Measured on
	// the test VM (2 vCPU): under a registered connect flood the daemon delivers
	// the connect row 30-120 s after the hello; with a 30 s hold and 32768
	// entries only 28-48 % of the names survived 500 conn/s, with 120 s and
	// 131072 all of them did. Beyond the bound the loss is counted (gaveup /
	// pend_dropped) and raises the telemetry health WARN, never silent.
	DefaultMaxPending = 131072
	// DefaultPendingAge is how long a ClientHello waits for its connect row.
	DefaultPendingAge = 120 * time.Second
	// maxWorkloads bounds the per-workload counter map (xh_scope holds 1024).
	maxWorkloads = 1024
)

// UserCounts are the userspace side of one workload's accounting. Every
// ClientHello the kernel handed over ends in exactly one of: NoHello,
// Attached (row existed at once), Late (row appeared within the age limit),
// GaveUp (row never appeared), PendingDropped (queue full).
type UserCounts struct {
	Read           uint64 // ring records for this workload
	NoHello        uint64 // no SNI and no ALPN could be parsed (truncated, ECH outer, ...)
	Attached       uint64
	Late           uint64
	GaveUp         uint64
	PendingDropped uint64
	Pending        uint64 // gauge: waiting now
}

type pendingHello struct {
	ev    Event
	hello Hello
	at    time.Time
}

// processor feeds ClientHellos to the connection table. The connect event of
// a flow travels through the eBPF ring and the pipeline, the ClientHello
// through its own ring, so the ClientHello can arrive before its row exists:
// it waits (bounded) for the row instead of being lost silently.
type processor struct {
	tab        *connstate.Table
	now        func() time.Time
	maxPending int
	maxAge     time.Duration
	maxParse   int

	mu      sync.Mutex
	pending []pendingHello
	wl      map[uint64]*UserCounts
}

func newProcessor(tab *connstate.Table, maxParse int) *processor {
	if maxParse <= 0 || maxParse > MaxData {
		maxParse = MaxData
	}
	return &processor{tab: tab, now: time.Now, maxPending: DefaultMaxPending,
		maxAge: DefaultPendingAge, maxParse: maxParse, wl: map[uint64]*UserCounts{}}
}

// counts returns the workload's counters. Called with p.mu held.
func (p *processor) counts(slice uint64) *UserCounts {
	c := p.wl[slice]
	if c == nil {
		if len(p.wl) >= maxWorkloads-1 { // one slot is the overflow bucket
			slice = 0 // overflow bucket: still counted, not attributed
			if c = p.wl[0]; c != nil {
				return c
			}
		}
		c = &UserCounts{}
		p.wl[slice] = c
	}
	return c
}

// attach stamps the hello on its own connection's row (exact tuple, or the
// process's still-unbound connect row to that peer) and reports whether the
// row exists. O(1), and it never writes onto another connection's row.
func (p *processor) attach(ev Event, h Hello) bool {
	return p.tab.AttachClientHello(ev.PID, ev.Tuple(), h.SNI, h.ALPN)
}

// handle processes one ring record.
func (p *processor) handle(ev Event) {
	data := ev.Data
	if len(data) > p.maxParse {
		data = data[:p.maxParse]
	}
	h := ParseHello(data)
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.counts(ev.Slice)
	c.Read++
	if h.SNI == "" && h.ALPN == "" {
		c.NoHello++
		return
	}
	if p.attach(ev, h) {
		c.Attached++
		return
	}
	if len(p.pending) >= p.maxPending || c.Pending >= uint64(p.maxPending-p.maxPending/4) {
		c.PendingDropped++
		return
	}
	// The event aliases the ring record buffer: keep nothing of it but the
	// tuple fields (Data is no longer needed once parsed).
	ev.Data = nil
	p.pending = append(p.pending, pendingHello{ev: ev, hello: h, at: p.now()})
	c.Pending++
}

// retry re-examines the waiting ClientHellos.
func (p *processor) retry() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) == 0 {
		return
	}
	now := p.now()
	keep := p.pending[:0]
	for _, w := range p.pending {
		c := p.counts(w.ev.Slice)
		switch {
		case p.attach(w.ev, w.hello):
			c.Late++
			c.Pending--
		case now.Sub(w.at) >= p.maxAge:
			c.GaveUp++
			c.Pending--
		default:
			keep = append(keep, w)
		}
	}
	clear(p.pending[len(keep):]) // do not retain dropped entries
	p.pending = keep
}

// snapshot copies the per-workload counters.
func (p *processor) snapshot() map[uint64]UserCounts {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[uint64]UserCounts, len(p.wl))
	for k, v := range p.wl {
		out[k] = *v
	}
	return out
}
