// Package cagedeny turns the kernel's cage verdict counters (the deny
// marker, pkg/egressguard DenyStats) into three things:
//
//  1. Events for the alert path, attributed to the workload, rate limited per
//     workload so a flood of denials cannot flood the alert bus or the stores.
//  2. A judge for the learning pipeline: a destination whose attempts were
//     only ever denied by the cage is not behaviour of the application and
//     must not become a learned item (pkg/baseline).
//  3. A status for `xhelixctl cage status` / `telemetry health` / `health`.
//
// Design limits, stated once: counters live in a bounded LRU map in the
// kernel, so a cold tuple can be evicted; the per-workload total never
// evicts, and Evicted reports total minus the tuples still held. Denials
// that happened before the cage hooks were attached, or by a program that was
// attached by an older package, are not counted at all.
package cagedeny

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// Source is the kernel counter reader (egressguard.Guard's DenyStats).
type Source interface {
	DenyStats() (egressguard.DenySnapshot, error)
}

// Config configures a Ledger. Zero budgets take the defaults below.
type Config struct {
	Source Source
	// Owners maps a policy owner cgroup id (the cage slice) to its workload.
	Owners func() map[uint64]string
	// StatePath, when set, persists the per-owner "already reported" totals
	// so a daemon restart reports only what happened since. Same-boot only.
	StatePath string
	BootID    func() string
	Now       func() time.Time

	// NovelBurst/NovelEvery: per-workload budget for "first time this tuple
	// was denied" events. SummaryBurst/SummaryEvery: per-workload budget for
	// summary events (the ones the rule counts). Over budget, tuple events
	// are counted (Suppressed) and summary deltas are carried into the next
	// summary, never lost.
	NovelBurst   int
	NovelEvery   time.Duration
	SummaryBurst int
	SummaryEvery time.Duration

	// Twin refusals (UDP refused where the cage allowed the TCP endpoint,
	// the getaddrinfo sort probe) never feed the probing summary, but they are
	// counted, and one twin_summary event is emitted per TwinWindow once a
	// workload has more than TwinThreshold of them in that window.
	// TwinTopMax bounds the per-destination table per workload; destinations
	// beyond it go to a single "other" bucket (itself counted).
	TwinThreshold int
	TwinWindow    time.Duration
	TwinTopMax    int
}

const (
	defaultNovelBurst   = 10
	defaultNovelEvery   = 3 * time.Second
	defaultSummaryBurst = 6
	defaultSummaryEvery = 10 * time.Second
	stateSaveEvery      = 10 * time.Second
	maxJudgeTuples      = 65536

	// DefaultTwinThreshold per TwinWindow (5 min). VM 153 measurement: a
	// benign workload that resolves a 4-address name and connects every 5 s
	// (deliberately chattier than real apps) produced 505 twin refusals in
	// 20.9 min, about 121 per 5 min. The default is 8x that.
	DefaultTwinThreshold = 1000
	defaultTwinWindow    = 5 * time.Minute
	defaultTwinTopMax    = 64
	twinWindowSetMax     = 1024
)

// Event is one thing the ledger wants reported.
type Event struct {
	Workload string
	// Kind is "tuple" (a destination denied for the first time) or "summary".
	Kind string

	// tuple events
	Tuple egressguard.DenyTuple
	// summary events
	Denied     uint64 // denials since the previous summary (carried deltas included)
	Tuples     int    // distinct tuples denied in that interval
	Novel      int    // of which first seen
	Suppressed uint64 // tuple events dropped by the budget since the previous summary
	Evicted    uint64 // denials whose tuple the kernel LRU no longer holds (cumulative)
	Total      uint64 // exact denials of this workload since the counters began
}

// twinKey is one UDP twin destination.
type twinKey struct {
	port uint16
	ip   netip.Addr
}

// twinState is one workload's twin-refusal accounting. Memory is bounded:
// tracked holds at most TwinTopMax destinations, win at most twinWindowSetMax.
type twinState struct {
	total      uint64
	tracked    map[twinKey]uint64
	other      uint64 // refusals to destinations beyond the table cap
	otherDests uint64 // destinations in the other bucket in the latest poll (gauge)
	winStart   time.Time
	winCount   uint64
	win        map[twinKey]struct{}
	alerted    bool
}

type tupleKey struct {
	owner uint64
	kind  uint32
	proto uint8
	port  uint16
	ip    netip.Addr
}

type seen struct{ denied, allowed uint64 }

// probeTwin is an endpoint the cage allowed over TCP.
type probeTwin struct {
	owner uint64
	port  uint16
	ip    netip.Addr
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, burst int, every time.Duration) bool {
	if b.last.IsZero() {
		b.tokens, b.last = float64(burst), now
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens += float64(el) / float64(every)
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type workloadState struct {
	novel, summary bucket
	carry          uint64 // denied delta not yet in a summary
	carryTuples    map[tupleKey]struct{}
	carryNovel     int
	suppressed     uint64
	lastDenial     time.Time
	lastTotal      uint64
}

type persisted struct {
	BootID string            `json:"boot_id"`
	MonoNS uint64            `json:"mono_ns"`
	Totals map[string]uint64 `json:"totals"` // owner cgroup id -> reported total
}

// judgeKey is what learning looks up. proto 0 is the protocol-less aggregate
// (every protocol to the destination, used for records whose transport is
// unknown and for bind ports); proto 6 / 17 is exactly one transport, so an
// allowed TCP attempt can never make a denied UDP tuple look learnable (and
// the reverse). This is separate from the advisory twin classification below,
// which only decides what is REPORTED.
type judgeKey struct {
	workload string
	bind     bool
	ip       netip.Addr
	port     uint16
	proto    uint8
}

// Ledger polls the kernel counters. Poll and the read methods are safe for
// concurrent use.
type Ledger struct {
	cfg Config

	mu        sync.Mutex
	last      map[tupleKey]seen
	state     map[uint64]*workloadState
	reported  map[uint64]uint64 // owner -> total already reported
	loaded    bool              // persisted state consulted
	hadState  bool
	stateMono uint64
	lastSave  time.Time
	dirty     bool

	twin map[uint64]*twinState

	judgeMu sync.RWMutex
	judge   map[judgeKey]seen
	strict  map[string]bool // workloads whose denials the kernel map no longer fully holds

	status Status
}

// New returns a Ledger. It reads no kernel state until Poll.
func New(cfg Config) *Ledger {
	if cfg.NovelBurst <= 0 {
		cfg.NovelBurst = defaultNovelBurst
	}
	if cfg.NovelEvery <= 0 {
		cfg.NovelEvery = defaultNovelEvery
	}
	if cfg.SummaryBurst <= 0 {
		cfg.SummaryBurst = defaultSummaryBurst
	}
	if cfg.SummaryEvery <= 0 {
		cfg.SummaryEvery = defaultSummaryEvery
	}
	if cfg.TwinThreshold <= 0 {
		cfg.TwinThreshold = DefaultTwinThreshold
	}
	if cfg.TwinWindow <= 0 {
		cfg.TwinWindow = defaultTwinWindow
	}
	if cfg.TwinTopMax <= 0 {
		cfg.TwinTopMax = defaultTwinTopMax
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Ledger{cfg: cfg, twin: map[uint64]*twinState{}, last: map[tupleKey]seen{}, state: map[uint64]*workloadState{}, reported: map[uint64]uint64{}, judge: map[judgeKey]seen{}}
}

func (l *Ledger) loadState() {
	l.loaded = true
	if l.cfg.StatePath == "" || l.cfg.BootID == nil {
		return
	}
	raw, err := os.ReadFile(l.cfg.StatePath)
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(raw, &p) != nil || p.BootID == "" || p.BootID != l.cfg.BootID() {
		return // other boot (counters and cgroup ids are boot scoped) or corrupt: start fresh
	}
	l.hadState, l.stateMono = true, p.MonoNS
	for k, v := range p.Totals {
		var id uint64
		if _, err := fmt.Sscanf(k, "%d", &id); err == nil {
			l.reported[id] = v
		}
	}
}

func (l *Ledger) saveState(now time.Time, mono uint64) {
	if l.cfg.StatePath == "" || l.cfg.BootID == nil || !l.dirty || now.Sub(l.lastSave) < stateSaveEvery {
		return
	}
	p := persisted{BootID: l.cfg.BootID(), MonoNS: mono, Totals: map[string]uint64{}}
	for id, v := range l.reported {
		p.Totals[fmt.Sprint(id)] = v
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return
	}
	tmp := l.cfg.StatePath + ".tmp"
	if err := os.MkdirAll(filepath.Dir(l.cfg.StatePath), 0o700); err != nil {
		l.status.StateError = err.Error()
		return
	}
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		l.status.StateError = err.Error()
		return
	}
	if err := os.Rename(tmp, l.cfg.StatePath); err != nil {
		l.status.StateError = err.Error()
		return
	}
	l.status.StateError = ""
	l.lastSave, l.dirty = now, false
}

// Flush forces the persisted state out (daemon shutdown).
func (l *Ledger) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastSave = time.Time{}
	l.saveState(l.cfg.Now(), l.status.LastMonoNS)
}

// Poll reads the kernel counters once and returns the events to report. A
// read error is returned and counted; the previous judge view stays in force.
func (l *Ledger) Poll() ([]Event, error) {
	snap, err := l.cfg.Source.DenyStats()
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.Now()
	if err != nil {
		l.status.PollErrors++
		l.status.LastError = err.Error()
		return nil, err
	}
	l.status.LastError = ""
	l.status.LastPoll = now
	if !l.loaded {
		l.loadState()
	}
	first := len(l.last) == 0 && l.status.Polls == 0
	l.status.Polls++
	l.status.KernelLost = snap.Lost

	names := map[uint64]string{}
	if l.cfg.Owners != nil {
		names = l.cfg.Owners()
	}
	judge := map[judgeKey]seen{}
	cur := make(map[tupleKey]seen, len(snap.Tuples))
	type tupleDelta struct {
		t     egressguard.DenyTuple
		key   tupleKey
		delta uint64
		novel bool
	}
	byOwner := map[uint64][]tupleDelta{}
	// A UDP refusal to an ip:port whose TCP twin the cage allowed is the
	// address-sorting probe of getaddrinfo (a UDP connect(), no packet sent),
	// not probing: it stays in the exact totals but feeds no tuple event,
	// summary or recent-denial time. See probeTwin.
	twin := map[probeTwin]bool{}
	for _, t := range snap.Tuples {
		if t.Protocol == 6 && t.Kind == egressguard.StatKindEgress && t.Allowed > 0 {
			twin[probeTwin{t.Owner, t.Port, t.IP.Unmap()}] = true
		}
	}
	probeDelta := map[uint64]uint64{}
	for _, ts := range l.twin {
		ts.otherDests = 0 // gauge, recounted from this snapshot
	}
	sumTuples := map[uint64]uint64{}
	sumAllowed := map[uint64]uint64{}
	var maxMono uint64
	capHit := false
	for _, t := range snap.Tuples {
		if t.LastNS > maxMono {
			maxMono = t.LastNS
		}
		k := tupleKey{t.Owner, t.Kind, t.Protocol, t.Port, t.IP}
		cur[k] = seen{t.Denied, t.Allowed}
		sumTuples[t.Owner] += t.Denied
		sumAllowed[t.Owner] += t.Allowed
		if name := names[t.Owner]; name != "" {
			// Each egress tuple lands in two entries (exact protocol and the
			// protocol-less aggregate), so the cap counts both.
			if len(judge) >= 2*maxJudgeTuples {
				capHit = true
				continue
			}
			isBind := t.Kind != egressguard.StatKindEgress
			jk := judgeKey{workload: name, bind: isBind, ip: t.IP.Unmap(), port: t.Port}
			s := judge[jk]
			s.denied += t.Denied
			s.allowed += t.Allowed
			judge[jk] = s
			if !isBind {
				jk.proto = t.Protocol
				s := judge[jk]
				s.denied += t.Denied
				s.allowed += t.Allowed
				judge[jk] = s
			}
		}
		prev, had := l.last[k]
		var d uint64
		switch {
		case t.Denied == 0:
		case had && t.Denied >= prev.denied:
			d = t.Denied - prev.denied
		case had: // counter went backwards: the LRU evicted and re-created it
			d = t.Denied
		case first && l.hadState && t.LastNS <= l.stateMono:
			// denied before the daemon last reported: not news
		default:
			d = t.Denied
		}
		if t.Protocol == 17 && t.Kind == egressguard.StatKindEgress && twin[probeTwin{t.Owner, t.Port, t.IP.Unmap()}] {
			probeDelta[t.Owner] += d
			if names[t.Owner] != "" {
				l.noteTwin(t.Owner, twinKey{t.Port, t.IP.Unmap()}, d, now)
			}
			continue
		}
		novel := t.Denied > 0 && !had && d > 0
		if d > 0 || novel {
			byOwner[t.Owner] = append(byOwner[t.Owner], tupleDelta{t, k, d, novel})
		}
	}
	l.last = cur
	// A workload whose kernel tuple map evicted denials can no longer be
	// judged by "this tuple was denied": the evicted tuples look exactly like
	// never-seen ones, and an attacker can force evictions with a flood of
	// unique destinations. For such a workload the judge flips to the exact
	// proof the cage can always give: a destination is learnable only if the
	// cage allowed at least one attempt (the allowed set is bounded by the
	// policy, so it never evicts). Same fail-closed rule if the judge table
	// itself is full.
	strict := map[string]bool{}
	for owner, total := range snap.TotalDenied {
		if name := names[owner]; name != "" && (total > sumTuples[owner] || capHit) {
			strict[name] = true
		}
	}
	l.judgeMu.Lock()
	l.judge, l.strict = judge, strict
	l.judgeMu.Unlock()
	l.status.MonoNS(maxMono)

	var out []Event
	owners := make([]uint64, 0, len(snap.TotalDenied))
	for o := range snap.TotalDenied {
		owners = append(owners, o)
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i] < owners[j] })
	ws := map[string]*WorkloadStatus{}
	for _, owner := range owners {
		total := snap.TotalDenied[owner]
		name := names[owner]
		if name == "" {
			continue // not a registered caged workload
		}
		st := l.state[owner]
		if st == nil {
			st = &workloadState{carryTuples: map[tupleKey]struct{}{}}
			l.state[owner] = st
		}
		rep, hadRep := l.reported[owner]
		var delta uint64
		if hadRep && total >= rep {
			delta = total - rep
		} else { // never reported, or the total went backwards (counters recreated)
			delta = total
		}
		l.reported[owner] = total
		if p := probeDelta[owner]; p >= delta {
			delta = 0
		} else {
			delta -= p
		}
		if delta > 0 {
			l.dirty = true
			st.lastDenial = now
			st.carry += delta
		}
		st.lastTotal = total
		if ts := l.twin[owner]; ts != nil && ts.winCount > uint64(l.cfg.TwinThreshold) && !ts.alerted {
			ts.alerted = true
			out = append(out, Event{Workload: name, Kind: "twin_summary", Denied: ts.winCount, Tuples: len(ts.win), Total: ts.total})
		}
		// Tuple events: only destinations denied for the first time, within
		// the per-workload budget. Everything else is covered by the summary.
		tds := byOwner[owner]
		sort.Slice(tds, func(i, j int) bool { return tds[i].delta > tds[j].delta })
		for _, td := range tds {
			if td.delta > 0 {
				st.carryTuples[td.key] = struct{}{}
			}
			if !td.novel {
				continue
			}
			st.carryNovel++
			if st.novel.take(now, l.cfg.NovelBurst, l.cfg.NovelEvery) {
				out = append(out, Event{Workload: name, Kind: "tuple", Tuple: td.t, Denied: td.delta})
			} else {
				st.suppressed++
			}
		}
		evicted := uint64(0)
		if total > sumTuples[owner] {
			evicted = total - sumTuples[owner]
		}
		if st.carry > 0 && st.summary.take(now, l.cfg.SummaryBurst, l.cfg.SummaryEvery) {
			out = append(out, Event{Workload: name, Kind: "summary", Denied: st.carry, Tuples: len(st.carryTuples), Novel: st.carryNovel, Suppressed: st.suppressed, Evicted: evicted, Total: total})
			st.carry, st.carryNovel, st.suppressed = 0, 0, 0
			st.carryTuples = map[tupleKey]struct{}{}
		}
		w := &WorkloadStatus{Workload: name, Denied: total, Tuples: 0, Allowed: sumAllowed[owner], Evicted: evicted, LastDenial: st.lastDenial, Pending: st.carry, Suppressed: st.suppressed}
		if ts := l.twin[owner]; ts != nil {
			w.Twin, w.TwinTracked, w.TwinOther, w.TwinOtherDests = ts.total, len(ts.tracked), ts.other, ts.otherDests
			for k, n := range ts.tracked {
				w.TwinTop = append(w.TwinTop, TupleView{Op: "connect", IP: ipString(k.ip), Port: k.port, Proto: "udp", Denied: n})
			}
			sort.Slice(w.TwinTop, func(i, j int) bool {
				if w.TwinTop[i].Denied != w.TwinTop[j].Denied {
					return w.TwinTop[i].Denied > w.TwinTop[j].Denied
				}
				return w.TwinTop[i].IP < w.TwinTop[j].IP
			})
			if len(w.TwinTop) > maxTopTuples {
				w.TwinTop = w.TwinTop[:maxTopTuples]
			}
		}
		ws[name] = w
	}
	for k, s := range cur {
		if name := names[k.owner]; name != "" {
			if w := ws[name]; w != nil && s.denied > 0 {
				w.Tuples++
				if s.allowed > 0 {
					w.Mixed++
				}
				w.Top = append(w.Top, TupleView{Op: opName(k.kind), IP: ipString(k.ip), Port: k.port, Proto: protoName(k.proto), Denied: s.denied, Allowed: s.allowed})
			}
		}
	}
	for _, w := range ws {
		sort.Slice(w.Top, func(i, j int) bool {
			if w.Top[i].Denied != w.Top[j].Denied {
				return w.Top[i].Denied > w.Top[j].Denied
			}
			return w.Top[i].IP+w.Top[i].Proto < w.Top[j].IP+w.Top[j].Proto
		})
		if len(w.Top) > maxTopTuples {
			w.Top = w.Top[:maxTopTuples]
		}
	}
	l.status.Workloads = ws
	l.saveState(now, maxMono)
	return out, nil
}

// DeniedOnly reports whether the cage denied attempts at this destination of
// this workload and none ever succeeded. The learner drops such tuples. It is
// false for unknown workloads, for tuples never denied, and for tuples with
// at least one allowed attempt (mixed: learn). Once the kernel has evicted
// denials of a workload (a flood of unique destinations), it is true for every
// destination without an allowed attempt of that workload: see Poll. ip is parsed leniently
// (IPv4-mapped IPv6 is unmapped).
func (l *Ledger) DeniedOnly(workload, ip string, port uint16) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return l.deniedOnly(judgeKey{workload: workload, ip: a.Unmap(), port: port})
}

// DeniedOnlyProto is DeniedOnly for exactly one transport ("tcp" or "udp"):
// only attempts over that protocol count, so an allowed TCP attempt to
// ip:port never makes a denied UDP attempt to the same ip:port learnable, and
// a denied UDP attempt never hides a real TCP destination. Any other protocol
// string is judged protocol-less (fail closed: any allowed attempt over any
// protocol is then required).
func (l *Ledger) DeniedOnlyProto(workload, ip string, port uint16, proto string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	k := judgeKey{workload: workload, ip: a.Unmap(), port: port}
	switch proto {
	case "tcp":
		k.proto = 6
	case "udp":
		k.proto = 17
	}
	return l.deniedOnly(k)
}

// DeniedBindOnly is DeniedOnly for a listen port the cage refused to bind.
func (l *Ledger) DeniedBindOnly(workload string, port uint16) bool {
	return l.deniedOnly(judgeKey{workload: workload, bind: true, port: port})
}

func (l *Ledger) deniedOnly(k judgeKey) bool {
	l.judgeMu.RLock()
	defer l.judgeMu.RUnlock()
	s, ok := l.judge[k]
	if l.strict[k.workload] {
		return s.allowed == 0 // evictions happened: only a proven success is learnable
	}
	return ok && s.denied > 0 && s.allowed == 0
}

// WorkloadStatus is one workload's denial accounting.
type WorkloadStatus struct {
	Workload   string    `json:"workload"`
	Denied     uint64    `json:"denied"`  // exact, since the kernel counters began
	Allowed    uint64    `json:"allowed"` // attempts the cage let through (exact: bounded by the allow set)
	Tuples     int       `json:"tuples"`  // distinct denied destinations still held
	Mixed      int       `json:"mixed"`   // of which also had an allowed attempt
	Evicted    uint64    `json:"evicted"` // denials whose tuple the LRU no longer holds
	LastDenial time.Time `json:"last_denial,omitempty"`
	Pending    uint64    `json:"pending"`    // denied delta waiting for the summary budget
	Suppressed uint64    `json:"suppressed"` // tuple events dropped by the budget
	// Top is the most-denied destinations still held by the kernel (at most 10).
	Top []TupleView `json:"top,omitempty"`

	// Twin refusals: UDP connects refused where the cage allowed the same
	// ip:port over TCP (the getaddrinfo sort probe, or an app probing over
	// UDP). They are in Denied but feed no probing summary, no recent-denial
	// time and no learning. Twin is exact since the daemon started, for
	// tuples the kernel still held when polled.
	Twin           uint64      `json:"twin"`
	TwinTracked    int         `json:"twin_tracked"`       // destinations in the bounded table
	TwinOther      uint64      `json:"twin_other"`         // refusals beyond the table cap
	TwinOtherDests uint64      `json:"twin_other_dests"`   // destinations in the other bucket now (gauge)
	TwinTop        []TupleView `json:"twin_top,omitempty"` // at most 10
}

// TupleView is one denied destination as shown to the operator.
type TupleView struct {
	Op      string `json:"op"` // connect | bind
	IP      string `json:"ip,omitempty"`
	Port    uint16 `json:"port"`
	Proto   string `json:"proto"`
	Denied  uint64 `json:"denied"`
	Allowed uint64 `json:"allowed"` // attempts of the same tuple the cage let through
}

const maxTopTuples = 10

func opName(kind uint32) string {
	if kind == egressguard.StatKindPeer {
		return "inbound" // a peer refused by the inbound peer rules (ip = peer, port = local port)
	}
	if kind == egressguard.StatKindBind {
		return "bind"
	}
	return "connect"
}

func ipString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// Status is the ledger's overall state.
type Status struct {
	Workloads  map[string]*WorkloadStatus `json:"workloads"`
	Polls      uint64                     `json:"polls"`
	PollErrors uint64                     `json:"poll_errors"`
	LastError  string                     `json:"last_error,omitempty"`
	LastPoll   time.Time                  `json:"last_poll,omitempty"`
	// KernelLost counts verdict records the kernel could not store.
	KernelLost uint64 `json:"kernel_lost"`
	StateError string `json:"state_error,omitempty"`
	LastMonoNS uint64 `json:"-"`
}

// MonoNS records the newest verdict timestamp seen (persisted watermark).
func (s *Status) MonoNS(v uint64) {
	if v > s.LastMonoNS {
		s.LastMonoNS = v
	}
}

// Status returns a copy of the current state.
func (l *Ledger) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.status
	s.Workloads = make(map[string]*WorkloadStatus, len(l.status.Workloads))
	for k, v := range l.status.Workloads {
		c := *v
		c.Top = append([]TupleView(nil), v.Top...)
		c.TwinTop = append([]TupleView(nil), v.TwinTop...)
		s.Workloads[k] = &c
	}
	return s
}

// noteTwin accounts one twin destination's new refusals (d, may be 0).
func (l *Ledger) noteTwin(owner uint64, k twinKey, d uint64, now time.Time) {
	ts := l.twin[owner]
	if ts == nil {
		ts = &twinState{tracked: map[twinKey]uint64{}, win: map[twinKey]struct{}{}}
		l.twin[owner] = ts
	}
	ts.total += d
	if _, ok := ts.tracked[k]; ok || len(ts.tracked) < l.cfg.TwinTopMax {
		ts.tracked[k] += d
	} else {
		ts.other += d
		ts.otherDests++
	}
	if d == 0 {
		return
	}
	if ts.winStart.IsZero() || now.Sub(ts.winStart) >= l.cfg.TwinWindow {
		ts.winStart, ts.winCount, ts.alerted = now, 0, false
		ts.win = map[twinKey]struct{}{}
	}
	ts.winCount += d
	if len(ts.win) < twinWindowSetMax {
		ts.win[k] = struct{}{}
	}
}
