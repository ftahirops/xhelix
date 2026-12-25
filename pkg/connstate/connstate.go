// Package connstate is the live per-process connection table.
//
// It maintains a map of every TCP/UDP flow the host has opened or
// accepted, tagged with the owning pid, executable, cgroup class,
// and (when known) the DNS name the destination was resolved from.
// It runs purely in observation mode: never blocks, never drops a
// packet. See docs/NETVISIBILITY.md for the design rationale.
//
// The table is fed by three external sources:
//
//   - eBPF connect/accept/close events from sensors/ebpf
//   - DNS query/response events from sensors/dnsresolver (Phase 2)
//   - Periodic reconciliation against /proc/net/{tcp,udp} +
//     conntrack via netlink (Phase 2 — interface defined here)
//
// The table itself is goroutine-safe; all mutating methods take a
// short critical section under a single RWMutex. Reads (Snapshot,
// Lookup) take the read lock and never block writers for long.
package connstate

import (
	"container/list"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
)

// State is the TCP/UDP flow lifecycle state.
type State uint8

const (
	StateUnknown     State = 0
	StateNew         State = 1 // syscall fired, no SYN yet
	StateSynSent     State = 2 // outbound SYN sent
	StateEstablished State = 3 // handshake complete (or first UDP datagram)
	StateFinWait     State = 4 // FIN seen, awaiting close
	StateClosed      State = 5 // clean shutdown
	StateReset       State = 6 // RST seen
	StateTimeout     State = 7 // reaped by reconciler
)

// String returns a stable lowercase token.
func (s State) String() string {
	switch s {
	case StateNew:
		return "new"
	case StateSynSent:
		return "syn_sent"
	case StateEstablished:
		return "established"
	case StateFinWait:
		return "fin_wait"
	case StateClosed:
		return "closed"
	case StateReset:
		return "reset"
	case StateTimeout:
		return "timeout"
	}
	return "unknown"
}

// Proto is the L4 protocol.
type Proto uint8

const (
	ProtoUnknown Proto = 0
	ProtoTCP     Proto = 6
	ProtoUDP     Proto = 17
)

// String returns a stable lowercase token.
func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	}
	return "unknown"
}

// Direction distinguishes outbound (locally initiated) from inbound
// (accepted) flows.
type Direction uint8

const (
	DirUnknown  Direction = 0
	DirOutbound Direction = 1
	DirInbound  Direction = 2
	// DirBidirectional: an unconnected UDP flow on an ephemeral (not
	// explicitly bound) local port whose first datagram was a receive and
	// that this process later sent to as well. Heuristic: outbound-CAPABLE
	// (consumers may use it) but NOT proven outbound.
	DirBidirectional Direction = 3
)

// String returns a stable lowercase token.
func (d Direction) String() string {
	switch d {
	case DirOutbound:
		return "outbound"
	case DirInbound:
		return "inbound"
	case DirBidirectional:
		return "bidirectional"
	}
	return "unknown"
}

// Tuple is the 5-tuple that keys a flow. SrcPort may be zero when
// the eBPF probe didn't capture it (current decoder limitation —
// see sensors/ebpf/decoder.go decodeNetEvent). In that case the key
// degenerates to a 4-tuple; multiple short-lived ephemeral-port
// connects to the same dst collapse into one Conn row, which is the
// right behaviour for the UI grouping.
type Tuple struct {
	Proto   Proto
	SrcAddr netip.Addr
	SrcPort uint16
	DstAddr netip.Addr
	DstPort uint16
}

// String returns "proto src:port -> dst:port".
func (t Tuple) String() string {
	return fmt.Sprintf("%s %s:%d -> %s:%d",
		t.Proto, t.SrcAddr, t.SrcPort, t.DstAddr, t.DstPort)
}

// Conn is one tracked flow.
type Conn struct {
	Tuple     Tuple
	Direction Direction
	State     State

	// Process attribution
	PID         uint32
	PPID        uint32
	Comm        string
	Exe         string // resolved executable path
	ExeSHA      string // hex SHA-256 of executable, when available
	CGroupClass cgroupclass.Class
	Unit        string // systemd unit or container id
	UserID      string // login uid, when ClassUser

	// DNS linkage (filled by Phase 2 dnsresolver)
	DNSName string

	// SNI from TLS ClientHello — populated by sensors/dpi when the
	// flow carries a TLS handshake the sniffer could observe.
	SNI string

	// ALPN is the client-offered ALPN (hint), populated by sensors/dpi
	// from the TLS ClientHello. It is the client's OFFERED protocol
	// list, not the negotiated one — treat as a strong hint.
	ALPN string

	// Sampled counters from eBPF send/receive return probes. Successful
	// return bytes below the sensor's 64-byte emission threshold are omitted;
	// missed probes, map admission failures, and unavailable symbols also
	// make these totals lower bounds rather than complete interface totals.
	BytesOut uint64
	BytesIn  uint64

	OpenedAt time.Time
	LastSeen time.Time
	ClosedAt time.Time

	// FromConnect: the row was created by a connect() event, so the flow
	// was tracked from its SYN (a row first created by a byte or accept
	// event joined mid-flow and may have missed the ClientHello).
	FromConnect bool

	// Origin is how the flow began, from kernel evidence only: a connect
	// event, an accept event, or unknown. Direction is derived from Origin
	// and from nothing else (never from ports or byte direction).
	Origin Origin
	// OriginBasis names the evidence: connect_event, accept_event,
	// udp_first_send / udp_first_recv (unconnected UDP: first observed
	// datagram), or preexisting (a data/close record arrived for a flow
	// whose connect/accept xhelix never saw; Origin stays unknown).
	OriginBasis string
	// Preexisting: the row was first created by a byte/close record with no
	// connect/accept seen (socket predates the sensor, or the event was lost).
	Preexisting bool
	// StartBootNS is the generation of the process that first owned the row.
	StartBootNS uint64
	// OpenedBootNS is the KERNEL time (CLOCK_BOOTTIME ns) of the record that
	// first created the row (0 = unknown). Unlike OpenedAt (wall clock of the
	// pipeline) it is comparable with other kernel event times.
	OpenedBootNS uint64
	// LocalAddr is the socket's local address when the record carried it
	// (not part of the key).
	LocalAddr netip.Addr

	// Recovered: the origin was restored from the long-TTL origin index after
	// the row had been swept/evicted (not derived from this record).
	Recovered bool

	counted flowCounted   // unexported: which counters this row already fed
	gel     *list.Element // global recency list node
	tier    uint8         // eviction tier list gel lives in (see evict.go)
	pel     *list.Element // per-process recency list node
}

// IntelVerdict is set by external enrichment (pkg/intel). We carry
// it on the Conn so the UI can colour rows without a second lookup.
// "clean" / "deny" / "unknown".
type IntelVerdict string

// Table is the live conn-table.
type Table struct {
	mu    sync.RWMutex
	conns map[Tuple]*Conn

	// Per-pid index for "show all conns for pid N" without scanning
	// the whole table. Values are aliases to the same *Conn.
	byPID map[uint32]map[Tuple]*Conn

	// tlsPID: per pid, which TLS hints (tlsSNI|tlsALPN) any of its rows carries.
	// A pid with none (a connect flood's refused connects never get one) skips
	// the per-event row scan in SNIForDst/ALPNForDst. Cleared with the pid's index.
	tlsPID map[uint32]uint8
	// scanned counts rows visited by those scans (tests).
	scanned atomic.Uint64

	// Per (pid, dst_ip) DNS hints from RecordDNS; consumed on
	// next OnConnect to enrich Conn.DNSName.
	dnsHints map[dnsHintKey]dnsHintEntry

	cap int
	now func() time.Time

	// Bounded O(1) eviction state (see evict.go).
	lru       [3]*list.List         // rows by eviction tier, front = most recent
	procLRU   map[uint32]*list.List // pid -> its rows, front = most recent
	procQuota int                   // max rows per process (0 = default)
	unbound   map[unboundKey]*Conn  // pid+peer -> still-unbound connect row
	oidx      originIndex           // long-TTL origin memory
	evict     evictCounters

	closed  uint64 // count of terminated flows since boot
	dropped uint64 // count of inserts dropped due to cap pressure

	fc     flowCounters // P2b-B flow-origin counters (guarded by mu)
	aud    auditCounters
	loss   func() LossCounters
	dedupe func() ConnectDedupeStats

	dnsHintEvicted uint64 // live DNS hints evicted by the hard cap
	dnsHintGen     map[dnsGenKey]int
	dnsHintQuota   int       // hints per process generation (0 = defaultDNSHintsPerGen)
	dnsHintOver    uint64    // hints refused because one process generation hit its quota
	dnsHintPruned  time.Time // last opportunistic prune
}

// New returns a Table with the given soft cap (cap<=0 -> 100000).
func New(cap int) *Table {
	if cap <= 0 {
		cap = 100_000
	}
	return &Table{
		conns:  make(map[Tuple]*Conn, 1024),
		byPID:  make(map[uint32]map[Tuple]*Conn, 256),
		tlsPID: make(map[uint32]uint8),
		cap:    cap,
		now:    time.Now,

		lru:     [3]*list.List{list.New(), list.New(), list.New()},
		procLRU: make(map[uint32]*list.List, 256),
		unbound: make(map[unboundKey]*Conn, 64),
		oidx:    newOriginIndex(),
	}
}

// ConnectEvent is the input shape for outbound connect() syscalls.
// Fields not known at the source (e.g. SrcPort from current eBPF)
// may be zero — Table tolerates this.
type ConnectEvent struct {
	Time        time.Time
	PID         uint32
	PPID        uint32
	Comm        string
	Exe         string
	ExeSHA      string
	CGroupClass cgroupclass.Class
	Unit        string
	UserID      string
	Tuple       Tuple
	// StartBootNS is the connecting process generation (0 = unknown); a
	// DNS hint recorded for another generation of the same pid never applies.
	StartBootNS uint64
	// BootNS is the kernel time of this record (0 = unknown).
	BootNS uint64
	// LocalAddr is the socket's local address when the record carried it
	// (informational; it is not part of the Tuple key).
	LocalAddr netip.Addr
	// UDPBound: the socket's local port was explicitly bound by the process
	// (kernel SOCK_BINDPORT_LOCK), i.e. a server-style socket, not an
	// ephemeral autobind. Only meaningful for unconnected-UDP data records.
	UDPBound bool
}

// AcceptEvent is the input shape for inbound accept() events.
type AcceptEvent = ConnectEvent

// OnEstablished promotes an existing flow into StateEstablished. The
// conntrack reconciler calls this when it sees ESTABLISHED in
// /proc/net/nf_conntrack.
func (t *Table) OnEstablished(tup Tuple, when time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok {
		c.State = StateEstablished
		t.touchLocked(c, when)
	}
}

// OnReset transitions a flow to StateReset.
func (t *Table) OnReset(tup Tuple, when time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok {
		c.State = StateReset
		t.touchLocked(c, when)
		c.ClosedAt = when
		t.closed++
	}
}

// AttachDNS records that this flow's destination was the result of a
// DNS lookup for qname by the same pid (within the resolver shim's
// recency window). Phase 2 — kept as a no-op-safe entry point now.
func (t *Table) AttachDNS(tup Tuple, qname string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok && c.DNSName == "" {
		c.DNSName = qname
	}
}

const (
	tlsSNI  uint8 = 1
	tlsALPN uint8 = 2
)

func (t *Table) markTLSLocked(pid uint32, bit uint8) {
	if pid != 0 {
		t.tlsPID[pid] |= bit
	}
}

// AttachSNI stamps the TLS ClientHello SNI onto an existing flow.
// Lookup is on the full tuple first; if SrcPort is unknown to the
// caller (sniffer can't always associate src-port reliably), it falls
// back to a per-PID dst-IP+port match — there is rarely more than
// one TLS session per (pid, dst-ip, dst-port).
func (t *Table) AttachSNI(tup Tuple, sni string) {
	if sni == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok {
		if c.SNI == "" {
			c.SNI = sni
			t.markTLSLocked(c.PID, tlsSNI)
		}
		return
	}
	// Fallback: walk conns with matching dst tuple but any src-port.
	for k, c := range t.conns {
		if k.Proto == tup.Proto && k.DstAddr == tup.DstAddr && k.DstPort == tup.DstPort {
			if c.SNI == "" {
				c.SNI = sni
				t.markTLSLocked(c.PID, tlsSNI)
			}
			return
		}
	}
}

// AttachALPN stamps the TLS ClientHello client-offered ALPN hint onto
// an existing flow. Lookup mirrors AttachSNI exactly: full tuple first,
// then a per-PID-independent dst-IP+port fallback for any src-port.
// Only sets when currently empty.
func (t *Table) AttachALPN(tup Tuple, alpn string) {
	if alpn == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok {
		if c.ALPN == "" {
			c.ALPN = alpn
			t.markTLSLocked(c.PID, tlsALPN)
		}
		return
	}
	// Fallback: walk conns with matching dst tuple but any src-port.
	for k, c := range t.conns {
		if k.Proto == tup.Proto && k.DstAddr == tup.DstAddr && k.DstPort == tup.DstPort {
			if c.ALPN == "" {
				c.ALPN = alpn
				t.markTLSLocked(c.PID, tlsALPN)
			}
			return
		}
	}
}

// RecordDNS pre-attributes a (pid, dst_ip → qname) mapping so the
// next OnConnect for that pid+ip can be enriched with the qname.
// Mappings expire after dnsAttributionTTL. Safe to call from the
// DNS observation path before the connect arrives.
func (t *Table) RecordDNS(pid uint32, qname string, ips []string) {
	t.RecordDNSAnswer(pid, 0, qname, ips, dnsAttributionTTL)
}

// RecordDNSAnswer is RecordDNS for a kernel-attributed answer (Phase L2.5):
// the hint is bound to the process generation (startBootNS, 0 = unknown)
// and valid for retention (answer TTL + grace). A hint is never applied to
// a connect from a different generation of the same pid. The hint table is
// hard-capped; it returns how many live hints were evicted to make room
// (a name that may now be missing: callers treat it as attribution loss).
func (t *Table) RecordDNSAnswer(pid uint32, startBootNS uint64, qname string, ips []string, retention time.Duration) (evicted uint64) {
	evicted, _ = t.RecordDNSAnswerQuota(pid, startBootNS, qname, ips, retention)
	return evicted
}

// SetDNSHintQuota sets the per-process-generation hint quota (<=0: default).
func (t *Table) SetDNSHintQuota(n int) {
	t.mu.Lock()
	t.dnsHintQuota = n
	t.mu.Unlock()
}

// defaultDNSHintsPerGen bounds the live name hints of one process
// generation so a single flooder cannot evict everyone else's hints.
const defaultDNSHintsPerGen = 1024

type dnsGenKey struct {
	pid   uint32
	start uint64
}

// RecordDNSAnswerQuota is RecordDNSAnswer plus per-generation accounting:
// overQuota counts hints REFUSED because this process generation already
// holds its quota of live hints. That is not global loss: the caller
// invalidates only that process's attribution. evicted (global cap) is.
func (t *Table) RecordDNSAnswerQuota(pid uint32, startBootNS uint64, qname string, ips []string, retention time.Duration) (evicted, overQuota uint64) {
	if pid == 0 || qname == "" || len(ips) == 0 {
		return 0, 0
	}
	if retention <= 0 {
		retention = dnsAttributionTTL
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsHints == nil {
		t.dnsHints = make(map[dnsHintKey]dnsHintEntry, 64)
	}
	if t.dnsHintGen == nil {
		t.dnsHintGen = make(map[dnsGenKey]int, 64)
	}
	quota := t.dnsHintQuota
	if quota <= 0 {
		quota = defaultDNSHintsPerGen
	}
	gen := dnsGenKey{pid, startBootNS}
	for _, ip := range ips {
		key := dnsHintKey{pid: pid, ip: ip}
		_, exists := t.dnsHints[key]
		if !exists && t.dnsHintGen[gen] >= quota {
			// Drop expired hints (at most every 5s), then re-check.
			if now.Sub(t.dnsHintPruned) > 5*time.Second {
				t.dnsHintPruned = now
				t.pruneDNSHintsLocked(now)
			}
			if t.dnsHintGen[gen] >= quota {
				overQuota++
				t.dnsHintOver++
				continue
			}
		}
		if !exists && len(t.dnsHints) >= maxDNSHints {
			t.pruneDNSHintsLocked(now)
			for len(t.dnsHints) >= maxDNSHints {
				for victim, ve := range t.dnsHints {
					t.delHintLocked(victim, ve)
					evicted++
					break
				}
			}
		}
		if old, ok := t.dnsHints[key]; ok {
			t.delHintLocked(key, old)
		}
		t.dnsHints[key] = dnsHintEntry{qname: qname, at: now, expires: now.Add(retention), start: startBootNS}
		t.dnsHintGen[gen]++
	}
	t.dnsHintEvicted += evicted
	// Opportunistic sweep — keep the map small (at most every 5s, so a
	// large table is not rescanned on every answer).
	if len(t.dnsHints) > 4096 && now.Sub(t.dnsHintPruned) > 5*time.Second {
		t.dnsHintPruned = now
		t.pruneDNSHintsLocked(now)
	}
	return evicted, overQuota
}

func (t *Table) delHintLocked(k dnsHintKey, e dnsHintEntry) {
	delete(t.dnsHints, k)
	g := dnsGenKey{k.pid, e.start}
	if n := t.dnsHintGen[g] - 1; n > 0 {
		t.dnsHintGen[g] = n
	} else {
		delete(t.dnsHintGen, g)
	}
}

// dnsAttributionTTL is the recency window for matching a pid's
// recent DNS answer against its next outbound connect (legacy
// RecordDNS callers without an answer TTL).
const dnsAttributionTTL = 60 * time.Second

// maxDNSHints hard-caps the (pid, ip) → name hint table.
const maxDNSHints = 65536

type dnsHintKey struct {
	pid uint32
	ip  string
}

type dnsHintEntry struct {
	qname   string
	at      time.Time
	expires time.Time
	start   uint64 // process generation (0 = unknown)
}

func (t *Table) lookupDNSHintLocked(pid uint32, start uint64, ip netip.Addr, now time.Time) string {
	if t.dnsHints == nil {
		return ""
	}
	key := dnsHintKey{pid: pid, ip: ip.String()}
	e, ok := t.dnsHints[key]
	if !ok {
		return ""
	}
	if now.After(e.expires) {
		t.delHintLocked(key, e)
		return ""
	}
	if e.start != 0 && start != 0 && e.start != start {
		return "" // pid reuse: another process generation's answer
	}
	return e.qname
}

func (t *Table) pruneDNSHintsLocked(now time.Time) {
	for k, e := range t.dnsHints {
		if now.After(e.expires) {
			t.delHintLocked(k, e)
		}
	}
}

// Snapshot returns a copy of every Conn currently in the table. The
// returned values are owned by the caller. Sorted by OpenedAt desc
// so the UI gets newest first.
func (t *Table) Snapshot() []Conn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Conn, 0, len(t.conns))
	for _, c := range t.conns {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].OpenedAt.After(out[j].OpenedAt)
	})
	return out
}

// SnapshotByPID returns Conns owned by pid.
func (t *Table) SnapshotByPID(pid uint32) []Conn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	m := t.byPID[pid]
	out := make([]Conn, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].OpenedAt.After(out[j].OpenedAt)
	})
	return out
}

// ALPNForDst returns the ALPN of pid's most recently opened connection to
// dstIP:dstPort that has one, or "". It scans pid's connections in place
// (no copy, no sort) — the per-event hot path used SnapshotByPID for this.
func (t *Table) ALPNForDst(pid uint32, dstIP string, dstPort uint16) string {
	dst, err := netip.ParseAddr(dstIP)
	if err != nil {
		return ""
	}
	dst = dst.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.tlsPID[pid]&tlsALPN == 0 {
		return ""
	}
	var best string
	var bestAt time.Time
	found := false
	for _, c := range t.byPID[pid] {
		t.scanned.Add(1)
		if c.ALPN == "" || c.Tuple.DstPort != dstPort || c.Tuple.DstAddr.Unmap() != dst {
			continue
		}
		if !found || c.OpenedAt.After(bestAt) {
			best, bestAt, found = c.ALPN, c.OpenedAt, true
		}
	}
	return best
}

// SNIForDst returns the SNI of pid's most recently opened connection to
// dstIP:dstPort that has one, or "". In-place scan like ALPNForDst: the
// per-event hot path used SnapshotByPID (copy + sort of every row of the
// process) for this.
func (t *Table) SNIForDst(pid uint32, dstIP string, dstPort uint16) string {
	dst, err := netip.ParseAddr(dstIP)
	if err != nil {
		return ""
	}
	dst = dst.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.tlsPID[pid]&tlsSNI == 0 {
		return ""
	}
	var best string
	var bestAt time.Time
	found := false
	for _, c := range t.byPID[pid] {
		t.scanned.Add(1)
		if c.SNI == "" || c.Tuple.DstPort != dstPort || c.Tuple.DstAddr.Unmap() != dst {
			continue
		}
		if !found || c.OpenedAt.After(bestAt) {
			best, bestAt, found = c.SNI, c.OpenedAt, true
		}
	}
	return best
}

// DstView is the part of a Conn row the deferred no-SNI check needs.
type DstView struct {
	SNI      string
	BytesOut uint64
}

// NewestToDst returns the view of pid's most recently opened row to
// dst:port (in place; no copy of the row, no sort).
func (t *Table) NewestToDst(pid uint32, dst netip.Addr, dstPort uint16) (DstView, bool) {
	dst = dst.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	var best DstView
	var bestAt time.Time
	found := false
	for _, c := range t.byPID[pid] {
		if c.Tuple.DstPort != dstPort || c.Tuple.DstAddr.Unmap() != dst {
			continue
		}
		if !found || c.OpenedAt.After(bestAt) {
			best, bestAt, found = DstView{SNI: c.SNI, BytesOut: c.BytesOut}, c.OpenedAt, true
		}
	}
	return best, found
}

// SnapshotByClass returns Conns whose owning process is in the given
// cgroup class. Used to power the "user apps" / "system services" /
// "containers" pre-grouped UI views.
func (t *Table) SnapshotByClass(class cgroupclass.Class) []Conn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Conn, 0, len(t.conns)/3)
	for _, c := range t.conns {
		if c.CGroupClass == class {
			out = append(out, *c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].OpenedAt.After(out[j].OpenedAt)
	})
	return out
}

// Lookup returns a copy of the Conn for tup, if any.
func (t *Table) Lookup(tup Tuple) (Conn, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if c, ok := t.conns[tup]; ok {
		return *c, true
	}
	return Conn{}, false
}

// Stats is the small status struct the TUI renders.
type Stats struct {
	Live    int
	ByState map[State]int
	ByClass map[cgroupclass.Class]int
	Closed  uint64
	Dropped uint64
	// DNSHints / DNSHintEvicted: live (pid, ip) → name hints and hints
	// evicted by the hard cap (Phase L2.5 attribution loss).
	DNSHints       int
	DNSHintEvicted uint64
	// DNSHintOverQuota counts hints refused because one process generation
	// hit its per-generation quota (NOT global loss).
	DNSHintOverQuota uint64
}

// Stats returns a current count snapshot.
func (t *Table) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := Stats{
		Live:    len(t.conns),
		ByState: make(map[State]int, 8),
		ByClass: make(map[cgroupclass.Class]int, 5),
		Closed:  t.closed,
		Dropped: t.dropped,

		DNSHints:         len(t.dnsHints),
		DNSHintEvicted:   t.dnsHintEvicted,
		DNSHintOverQuota: t.dnsHintOver,
	}
	for _, c := range t.conns {
		s.ByState[c.State]++
		s.ByClass[c.CGroupClass]++
	}
	return s
}

// Sweep removes terminal-state flows older than retainAfter and
// also reaps stuck non-terminal flows older than idleTimeout. Call
// this from a goroutine on a ~30s cadence. Returns the number of
// entries removed.
func (t *Table) Sweep(now time.Time, retainAfter, idleTimeout time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	removed := 0
	for tup, c := range t.conns {
		switch c.State {
		case StateClosed, StateReset, StateTimeout:
			if now.Sub(c.LastSeen) >= retainAfter {
				if c.State == StateTimeout {
					// Idle-expired, never seen closing: remember its origin so
					// a later burst on the same flow keeps its direction.
					t.stashOriginLocked(c)
				}
				t.removeLocked(tup)
				removed++
			}
		default:
			if idleTimeout > 0 && now.Sub(c.LastSeen) >= idleTimeout {
				c.State = StateTimeout
				c.ClosedAt = now
				t.reclassLocked(c)
				t.closed++
				// Mark for next sweep — don't delete now so the UI
				// shows the transition once.
			}
		}
	}
	return removed
}

// indexInsertLocked adds c to the byPID index (and the per-process recency
// list and unbound-connect index). Caller holds t.mu.
func (t *Table) indexInsertLocked(c *Conn) {
	if c.PID == 0 {
		return
	}
	m, ok := t.byPID[c.PID]
	if !ok {
		m = make(map[Tuple]*Conn, 4)
		t.byPID[c.PID] = m
	}
	m[c.Tuple] = c
	if c.SNI != "" {
		t.tlsPID[c.PID] |= tlsSNI
	}
	if c.ALPN != "" {
		t.tlsPID[c.PID] |= tlsALPN
	}
	t.procListInsertLocked(c)
	if c.Tuple.SrcPort == 0 {
		t.unbound[unboundKey{c.PID, c.Tuple.DstAddr, c.Tuple.DstPort}] = c
	}
}

// indexRemoveLocked removes a Tuple from the byPID index.
func (t *Table) indexRemoveLocked(pid uint32, tup Tuple) {
	if tup.SrcPort == 0 {
		k := unboundKey{pid, tup.DstAddr, tup.DstPort}
		if u, ok := t.unbound[k]; ok && u.Tuple == tup {
			delete(t.unbound, k)
		}
	}
	m, ok := t.byPID[pid]
	if !ok {
		return
	}
	if c := m[tup]; c != nil {
		t.procListRemoveLocked(pid, c)
	}
	delete(m, tup)
	if len(m) == 0 {
		delete(t.byPID, pid)
		delete(t.tlsPID, pid)
	}
}

func (t *Table) removeLocked(tup Tuple) {
	c, ok := t.conns[tup]
	if !ok {
		return
	}
	delete(t.conns, tup)
	t.indexRemoveLocked(c.PID, tup)
	if c.gel != nil {
		t.lru[c.tier].Remove(c.gel)
		c.gel = nil
	}
}

// mergeAttribution fills empty fields on c without overwriting
// already-populated ones. PID is the exception: the byPID index
// must be kept consistent if pid arrives late.
func mergeAttribution(c *Conn, pid, ppid uint32, comm, exe, exeSHA string,
	class cgroupclass.Class, unit, userID string) {
	if c.PID == 0 {
		c.PID = pid
	}
	if c.PPID == 0 {
		c.PPID = ppid
	}
	if c.Comm == "" {
		c.Comm = comm
	}
	if c.Exe == "" {
		c.Exe = exe
	}
	if c.ExeSHA == "" {
		c.ExeSHA = exeSHA
	}
	if c.CGroupClass == cgroupclass.ClassUnknown {
		c.CGroupClass = class
	}
	if c.Unit == "" {
		c.Unit = unit
	}
	if c.UserID == "" {
		c.UserID = userID
	}
}
