package shadowgate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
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
	// MaxUnattributedJudgeable is the absolute per-window tolerance for
	// events of a judgeable kind (connect/exec/listen/file write) inside the
	// unit's cgroup that could not be judged (e.g. an exec of a short-lived
	// process with no image digest). Above it the window is degraded.
	MaxUnattributedJudgeable = 3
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
	// Skipped is NOT cumulative: the number of kernel programs that were
	// skipped at attach time right now (partial coverage). Any skipped
	// program makes the window incomplete (F4).
	Skipped uint64 `json:"skipped_programs"`
	// DropAggregate is the cumulative combined drop total (sensors.Health
	// DropCount of the kernel-telemetry sensors); growth with no itemised
	// per-priority counter growing is unexplained loss (F4).
	DropAggregate uint64 `json:"drop_aggregate"`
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
		AttrLoss: sub(cur.AttrLoss, base.AttrLoss), DropAggregate: sub(cur.DropAggregate, base.DropAggregate),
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
	// ChildExecs counts execs of a binary other than the unit's own inside
	// the unit's cgroup. They are JUDGED against exec_allow like every other
	// event of the cgroup (F3); this is the count, not an exemption.
	ChildExecs uint64 `json:"child_exec_judged"`
	// UnattributedJudgeable counts events of a judgeable kind (connect, exec,
	// listen, file write) inside the unit's cgroup that could not be judged
	// (missing digest, address, port or path). UnattributedKeys lists up to
	// maxUnattributedKeys distinct descriptors of them (F5).
	UnattributedJudgeable uint64   `json:"unattributed_judgeable,omitempty"`
	UnattributedKeys      []string `json:"unattributed_keys,omitempty"`

	// EgressCovered counts, per exact policy egress tuple ("ip|port|proto"),
	// the allowed KNOWN-protocol connects of the window (F1). Ambiguous
	// connects never appear here. Omitted when empty so a legacy window
	// keeps its hash.
	EgressCovered map[string]uint64 `json:"egress_covered,omitempty"`
	// UDPBytes counts outbound UDP byte events by destination "ip|port"
	// (F4): evidence that UDP traffic existed, which the connect-based
	// shadow decision may not have judged (datagrams to unconnected
	// sockets). Bounded: UDPBytesOverflow counts events of destinations
	// beyond maxUDPBytesKeys.
	UDPBytes         map[string]uint64 `json:"udp_bytes,omitempty"`
	UDPBytesOverflow uint64            `json:"udp_bytes_overflow,omitempty"`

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
	unattrJudge    atomic.Uint64

	// per-egress-entry coverage counters, indexed like Evaluator.EgressEntries
	entryKeys []string
	covered   []atomic.Uint64

	udpMu       sync.Mutex
	udpBytes    map[string]uint64
	udpOverflow uint64
	// udpJudged is the set of datagram destinations already decided in this
	// window (bounded by maxUDPJudgeKeys).
	udpJudged map[udpJudgeKey]struct{}

	mu       sync.Mutex
	expRows  map[blockKey]*cagepolicy.ShadowBlock
	unexRows map[blockKey]*cagepolicy.ShadowBlock
	overflow uint64
	unKeys   map[string]uint64
	reasons  []string // incomplete reasons raised while open
}

// maxUDPBytesKeys bounds the distinct UDP destinations remembered per window.
const maxUDPBytesKeys = 64

// maxUDPJudgeKeys bounds the distinct (destination, udp) datagram decisions of
// one window.
const maxUDPJudgeKeys = 256

func newAcc(hour, start time.Time, ev *Evaluator) *acc {
	var keys []string
	if ev != nil {
		for _, e := range ev.EgressEntries() {
			keys = append(keys, e.Key())
		}
	}
	return &acc{hour: hour, start: start, entryKeys: keys, covered: make([]atomic.Uint64, len(keys)), udpBytes: map[string]uint64{}, expRows: map[blockKey]*cagepolicy.ShadowBlock{}, unexRows: map[blockKey]*cagepolicy.ShadowBlock{}, unKeys: map[string]uint64{}}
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

const maxUnattributedKeys = 16

// unattributedJudgeable counts one unjudgeable event of a judgeable kind and
// remembers a bounded set of descriptors.
func (a *acc) unattributedJudgeable(desc string) {
	a.unattrJudge.Add(1)
	a.mu.Lock()
	if _, ok := a.unKeys[desc]; ok || len(a.unKeys) < maxUnattributedKeys {
		a.unKeys[desc]++
	}
	a.mu.Unlock()
}

type udpJudgeKey struct {
	addr netip.Addr
	port uint16
}

// noteUDPJudged reports whether this (destination, udp) pair still needs its
// ONE decision in this window (first), or that the table is full (over): the
// caller then makes the window incomplete rather than judge or ignore it.
func (a *acc) noteUDPJudged(addr netip.Addr, port uint16) (first, over bool) {
	k := udpJudgeKey{addr, port}
	a.udpMu.Lock()
	defer a.udpMu.Unlock()
	if _, ok := a.udpJudged[k]; ok {
		return false, false
	}
	if len(a.udpJudged) >= maxUDPJudgeKeys {
		return false, true
	}
	if a.udpJudged == nil {
		a.udpJudged = map[udpJudgeKey]struct{}{}
	}
	a.udpJudged[k] = struct{}{}
	return true, false
}

// noteUDPBytes records one outbound UDP byte event to dst ("ip|port").
func (a *acc) noteUDPBytes(dst string) {
	a.udpMu.Lock()
	if _, ok := a.udpBytes[dst]; ok || len(a.udpBytes) < maxUDPBytesKeys {
		a.udpBytes[dst]++
	} else {
		a.udpOverflow++
	}
	a.udpMu.Unlock()
}

func (a *acc) block(v Verdict, k Kind, at time.Time) {
	v.Key = clipKey(v.Key)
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
	w.UnattributedJudgeable = a.unattrJudge.Load()
	for i := range a.covered {
		if n := a.covered[i].Load(); n > 0 {
			if w.EgressCovered == nil {
				w.EgressCovered = map[string]uint64{}
			}
			w.EgressCovered[a.entryKeys[i]] = n
		}
	}
	a.udpMu.Lock()
	if len(a.udpBytes) > 0 {
		w.UDPBytes = make(map[string]uint64, len(a.udpBytes))
		for k, v := range a.udpBytes {
			w.UDPBytes[k] = v
		}
	}
	w.UDPBytesOverflow = a.udpOverflow
	a.udpMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.unKeys {
		w.UnattributedKeys = append(w.UnattributedKeys, k)
	}
	sort.Strings(w.UnattributedKeys)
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
	// the aggregate drop counter grew while no itemised counter did: loss of
	// unknown priority, so completeness cannot be claimed
	if d.DropAggregate > 0 && d.KernelHigh+d.KernelLow+d.ConsumerHigh+d.ConsumerLow+d.Decode+d.Ringbuf+d.ForkRateLimited == 0 {
		inc = append(inc, "drops_not_itemised")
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
	if w.UnattributedJudgeable > MaxUnattributedJudgeable {
		deg = append(deg, "unattributed_judgeable")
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

func marshalWindow(w Window) ([]byte, error) { return json.Marshal(w) }

// maxKeyLen bounds one row key (a path or address taken from the event) so a
// hostile name cannot blow a window past maxWindowBytes.
const maxKeyLen = 512

func clipKey(k string) string {
	if len(k) <= maxKeyLen {
		return k
	}
	return k[:maxKeyLen] + "...(truncated)"
}

// shrinkToFit makes the window fit maxWindowBytes DETERMINISTICALLY by
// dropping the lowest-ranked rows (rows are sorted by count, key). Every
// counter is kept and the dropped unexpected rows' events are accounted in
// UnexpectedOverflow, so a shrunk window still fails the gate for the
// behaviour it counted: evidence is reduced in detail, never dropped.
func (w *Window) shrinkToFit() {
	for {
		raw, err := json.Marshal(w)
		if err == nil && len(raw) < maxWindowBytes-1024 {
			return
		}
		switch {
		case len(w.UnexpectedRows) > 0:
			keep := len(w.UnexpectedRows) / 2
			for _, r := range w.UnexpectedRows[keep:] {
				w.UnexpectedOverflow += r.Count
			}
			w.UnexpectedRows = w.UnexpectedRows[:keep]
		case len(w.ExpectedRows) > 0:
			w.ExpectedRows = w.ExpectedRows[:len(w.ExpectedRows)/2]
		case len(w.UnattributedKeys) > 0:
			w.UnattributedKeys = w.UnattributedKeys[:len(w.UnattributedKeys)/2]
		default:
			return
		}
	}
}
