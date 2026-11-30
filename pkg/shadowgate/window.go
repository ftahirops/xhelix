package shadowgate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// State of one hourly window.
type State string

const (
	// StateComplete: observed for the whole hour with zero loss. Only these
	// windows count toward the soak.
	StateComplete State = "complete"
	// StateDegraded: observed for the whole hour but low-priority events
	// were shed (or a flood alarm fired, or too many events were
	// unattributed): the would-block picture may be missing events.
	StateDegraded State = "degraded"
	// StateIncomplete: the observation itself has a hole (daemon restart,
	// partial hour, clock jump, tick gap, HIGH-priority / decode / fork
	// loss, unhealthy sensor, loss counters unavailable).
	StateIncomplete State = "incomplete"
)

// Bounds. All are per window or per record so hostile traffic costs counters,
// never memory.
const (
	MaxUnexpectedRows = 64 // distinct unexpected behaviours kept per window
	MaxExpectedRows   = 32 // distinct expected (owner-rejected) behaviours per window
	MaxReportRows     = 50 // rows in a report
	MaxReasons        = 12 // reasons per window
	StartTolerance    = 90 * time.Second
	MaxTickGap        = 5 * time.Minute
	ClockTolerance    = 5 * time.Second
	// A window with at least MinUnattributed unattributed events and a ratio
	// above MaxUnattributedRatio is degraded.
	MinUnattributed      = 10
	MaxUnattributedRatio = 0.05
	// MaxRecordDays: a shadow record stops observing after this long (a
	// bounded store; restart it for a fresh soak).
	MaxRecordDays = 45
)

// Loss is a snapshot of the cumulative sensor loss counters (summed over
// every sensor) at one instant. Counters only grow; a decrease means a
// sensor restarted and the window is incomplete.
type Loss struct {
	KernelHigh      uint64 `json:"kernel_high"`
	KernelLow       uint64 `json:"kernel_low"`
	ConsumerHigh    uint64 `json:"consumer_high"`
	ConsumerLow     uint64 `json:"consumer_low"`
	ForkRateLimited uint64 `json:"fork_rate_limited"`
	Decode          uint64 `json:"decode"`
	Ringbuf         uint64 `json:"ringbuf"`
	HighTotal       uint64 `json:"high_priority_total"`
	ArgvUnavailable uint64 `json:"spawn_argv_unavailable"`
	FloodAlarms     uint64 `json:"flood_alarms"`
	// AttrLoss is pipeline attribution loss (evicted fork images ...).
	AttrLoss uint64 `json:"attribution_loss"`
	// Unhealthy is NOT cumulative: the number of sensors unhealthy right now.
	Unhealthy uint64 `json:"unhealthy"`
}

// Sub returns cur-base per counter; reset reports a counter that went down.
func (cur Loss) Sub(base Loss) (d Loss, reset bool) {
	sub := func(a, b uint64) uint64 {
		if a < b {
			reset = true
			return 0
		}
		return a - b
	}
	d = Loss{
		KernelHigh: sub(cur.KernelHigh, base.KernelHigh), KernelLow: sub(cur.KernelLow, base.KernelLow),
		ConsumerHigh: sub(cur.ConsumerHigh, base.ConsumerHigh), ConsumerLow: sub(cur.ConsumerLow, base.ConsumerLow),
		ForkRateLimited: sub(cur.ForkRateLimited, base.ForkRateLimited), Decode: sub(cur.Decode, base.Decode),
		Ringbuf: sub(cur.Ringbuf, base.Ringbuf), HighTotal: sub(cur.HighTotal, base.HighTotal),
		ArgvUnavailable: sub(cur.ArgvUnavailable, base.ArgvUnavailable), FloodAlarms: sub(cur.FloodAlarms, base.FloodAlarms),
		AttrLoss: sub(cur.AttrLoss, base.AttrLoss),
	}
	return d, reset
}

// WindowFormat identifies a stored window.
const WindowFormat = "xhelix.shadow.window"

// Window is one persisted hourly shadow window. Hash covers every field
// except Hash and chains to PrevHash (the previous window's hash, or the
// record genesis for the first).
type Window struct {
	Format string    `json:"format"`
	Hour   time.Time `json:"hour"`  // UTC hour start: the identity of the window
	Start  time.Time `json:"start"` // first instant actually observed
	End    time.Time `json:"end"`   // instant the window was closed
	State  State     `json:"state"`
	// Reasons explain a non-complete state (bounded, sanitised constants).
	Reasons []string `json:"reasons,omitempty"`

	Evaluated      map[string]uint64 `json:"evaluated"`
	Allowed        uint64            `json:"allowed"`
	AmbiguousProto uint64            `json:"ambiguous_proto_allowed"`
	Expected       uint64            `json:"expected_blocks"`
	Unexpected     uint64            `json:"unexpected_blocks"`
	Unattributed   uint64            `json:"unattributed"`
	ChildExecs     uint64            `json:"child_exec_not_evaluated"`

	ExpectedRows       []cagepolicy.ShadowBlock `json:"expected_rows,omitempty"`
	UnexpectedRows     []cagepolicy.ShadowBlock `json:"unexpected_rows,omitempty"`
	UnexpectedOverflow uint64                   `json:"unexpected_row_overflow,omitempty"` // events whose row did not fit

	Loss     Loss   `json:"loss"` // deltas over the window
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Events is the number of attributed events evaluated in the window.
func (w Window) Events() uint64 {
	var n uint64
	for _, v := range w.Evaluated {
		n += v
	}
	return n
}

func (w Window) canonical() []byte {
	w.Hash = ""
	raw, _ := json.Marshal(w)
	return raw
}

// ComputeHash is the window hash.
func (w Window) ComputeHash() string {
	h := sha256.Sum256(append([]byte("xhelix.shadow.window.v1\x00"), w.canonical()...))
	return hex.EncodeToString(h[:])
}

// ---- live accumulator ----

type blockKey struct {
	kind   Kind
	key    string
	proto  string
	marker string
}

// acc is the live accumulator of the open window. Counters are atomics; the
// row maps are mutex-guarded and touched only by blocked events.
type acc struct {
	hour  time.Time
	start time.Time

	evaluated      [4]atomic.Uint64 // by Kinds order
	allowed        atomic.Uint64
	ambiguousProto atomic.Uint64
	expected       atomic.Uint64
	unexpected     atomic.Uint64
	unattributed   atomic.Uint64
	childExecs     atomic.Uint64

	mu       sync.Mutex
	expRows  map[blockKey]*cagepolicy.ShadowBlock
	unexRows map[blockKey]*cagepolicy.ShadowBlock
	overflow uint64
	reasons  []string // incomplete reasons raised while open
}

func newAcc(hour, start time.Time) *acc {
	return &acc{hour: hour, start: start, expRows: map[blockKey]*cagepolicy.ShadowBlock{}, unexRows: map[blockKey]*cagepolicy.ShadowBlock{}}
}

func kindIndex(k Kind) int {
	switch k {
	case KindEgress:
		return 0
	case KindExec:
		return 1
	case KindListen:
		return 2
	}
	return 3
}

func (a *acc) addReason(r string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.reasons {
		if x == r {
			return
		}
	}
	if len(a.reasons) < MaxReasons {
		a.reasons = append(a.reasons, r)
	}
}

func (a *acc) block(v Verdict, k Kind, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rows, max := a.unexRows, MaxUnexpectedRows
	if v.Result == ExpectedBlock {
		rows, max = a.expRows, MaxExpectedRows
	}
	bk := blockKey{kind: k, key: v.Key, proto: v.Proto, marker: v.Marker}
	if r := rows[bk]; r != nil {
		r.Count++
		if at.After(r.Last) {
			r.Last = at
		}
		if at.Before(r.First) {
			r.First = at
		}
		return
	}
	if len(rows) >= max {
		if v.Result != ExpectedBlock {
			a.overflow++
		}
		return
	}
	rows[bk] = &cagepolicy.ShadowBlock{Kind: string(k), Key: v.Key, Proto: v.Proto, Marker: v.Marker, Count: 1, First: at, Last: at}
}

func sortedRows(m map[blockKey]*cagepolicy.ShadowBlock) []cagepolicy.ShadowBlock {
	out := make([]cagepolicy.ShadowBlock, 0, len(m))
	for _, r := range m {
		out = append(out, *r)
	}
	sortBlocks(out)
	return out
}

func sortBlocks(b []cagepolicy.ShadowBlock) {
	sort.Slice(b, func(i, j int) bool {
		if b[i].Count != b[j].Count {
			return b[i].Count > b[j].Count
		}
		if b[i].Kind != b[j].Kind {
			return b[i].Kind < b[j].Kind
		}
		if b[i].Key != b[j].Key {
			return b[i].Key < b[j].Key
		}
		return b[i].Proto < b[j].Proto
	})
}

// snapshot freezes the accumulator into a Window (without state/loss/chain).
// The caller guarantees no writer is active (instance write lock).
func (a *acc) snapshot() Window {
	w := Window{Format: WindowFormat, Hour: a.hour, Start: a.start, Evaluated: map[string]uint64{}}
	for i, k := range Kinds {
		w.Evaluated[string(k)] = a.evaluated[i].Load()
	}
	w.Allowed, w.AmbiguousProto = a.allowed.Load(), a.ambiguousProto.Load()
	w.Expected, w.Unexpected = a.expected.Load(), a.unexpected.Load()
	w.Unattributed, w.ChildExecs = a.unattributed.Load(), a.childExecs.Load()
	a.mu.Lock()
	defer a.mu.Unlock()
	w.ExpectedRows, w.UnexpectedRows = sortedRows(a.expRows), sortedRows(a.unexRows)
	w.UnexpectedOverflow = a.overflow
	w.Reasons = append([]string(nil), a.reasons...)
	return w
}

// ClassifyWindow decides the state of a closed window from its loss deltas
// and observation facts. It is pure (table-tested). Incomplete wins over
// degraded.
//
//	incomplete: HIGH-priority loss (kernel/consumer/total), decode loss, fork
//	  rate limiting (children lose attribution), ring-buffer drops that low
//	  shedding does not explain, attribution loss, a counter reset, an
//	  unhealthy sensor, or a recorded observation hole (restart, partial
//	  hour, clock jump, tick gap, loss counters unavailable).
//	degraded: any LOW-priority shed (file writes and flow records are LOW and
//	  this evaluation judges file writes), a flood alarm, or a high
//	  unattributed ratio.
func ClassifyWindow(w Window, holes []string, reset bool, sawUnhealthy bool) (State, []string) {
	var inc, deg []string
	inc = append(inc, holes...)
	d := w.Loss
	if d.KernelHigh > 0 || d.ConsumerHigh > 0 || d.HighTotal > 0 {
		inc = append(inc, "high_priority_loss")
	}
	if d.Decode > 0 {
		inc = append(inc, "decode_loss")
	}
	if d.ForkRateLimited > 0 {
		inc = append(inc, "fork_rate_limited")
	}
	if d.Ringbuf > d.KernelLow {
		inc = append(inc, "ringbuf_loss_not_low_priority")
	}
	if d.AttrLoss > 0 {
		inc = append(inc, "attribution_loss")
	}
	if reset {
		inc = append(inc, "loss_counter_reset")
	}
	if sawUnhealthy {
		inc = append(inc, "sensor_unhealthy")
	}
	if d.KernelLow > 0 || d.ConsumerLow > 0 {
		deg = append(deg, "low_priority_shed")
	}
	if d.FloodAlarms > 0 {
		deg = append(deg, "flood_alarm")
	}
	total := w.Events() + w.Unattributed
	if w.Unattributed >= MinUnattributed && float64(w.Unattributed) > MaxUnattributedRatio*float64(total) {
		deg = append(deg, "high_unattributed_ratio")
	}
	inc = uniq(inc)
	deg = uniq(deg)
	switch {
	case len(inc) > 0:
		return StateIncomplete, capReasons(append(inc, deg...))
	case len(deg) > 0:
		return StateDegraded, capReasons(deg)
	}
	return StateComplete, nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func capReasons(r []string) []string {
	if len(r) > MaxReasons {
		return r[:MaxReasons]
	}
	return r
}

func (w Window) String() string {
	return fmt.Sprintf("%s %s", w.Hour.Format("2006-01-02T15"), w.State)
}
