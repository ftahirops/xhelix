package connstate

// Flow-origin model (roadmap P2b-B, network -> process attribution).
//
// Every flow row records HOW it began, from kernel evidence only:
//
//	OriginConnect  a connect event (tcp_connect / sys_enter_connect) was seen
//	OriginAccept   an accept event (inet_csk_accept return) was seen
//	OriginUnknown  neither was seen (the socket predates the sensor, or the
//	               event was lost): the row is marked Preexisting
//
// Direction is derived from Origin and from nothing else: connect => outbound,
// accept => inbound, unknown => unknown. Ports, byte direction and "which side
// has the lower port" are never used. net_bytes / net_close / udp_close records
// join the row of their flow by 5-tuple (the table key omits the local address;
// see Tuple) and the owning process generation; when no row exists one is
// created with OriginUnknown and counted. An unknown-origin flow is NEVER
// defaulted to outbound.
//
// UDP: connected UDP sockets emit a connect event (the connect() syscall hook
// does not know the socket type, so that row is created as TCP with an unbound
// local port and adopted by the first UDP record from the same process for the
// same peer). An UNCONNECTED UDP socket has no connect/accept at all, so the
// first observed datagram decides: a send => OriginConnect, a receive =>
// OriginAccept, with basis udp_first_send / udp_first_recv and counted in
// udp_first_datagram_origin. A first SEND => OriginConnect. A first RECEIVE is
// split by bind evidence (kernel SOCK_BINDPORT_LOCK, carried as UDPBound): a
// port the process explicitly bound is a server socket => OriginAccept
// (udp_first_recv_bound); an ephemeral/autobound port is NOT proven inbound (a
// C2 server may speak first) => OriginAmbiguous "unknown_bidirectional", and
// when the same process later SENDS on that flow it becomes OriginBidirectional
// (outbound-capable, tag flow_direction=bidirectional, never "proven"
// outbound). All udp_first_* / bidirectional labels are HEURISTIC and are
// reported apart from the proven connect/accept ones. A connected UDP socket
// whose connect predates the sensor is OriginUnknown, not guessed.
//
// Persistence: a flow quiet for longer than the sweep idle timeout (or evicted
// under pressure) keeps its origin in a long-TTL index (evict.go), and data
// from the same process generation revives an idle-expired row, so a sparse C2
// connection does not decay to "unknown".

import (
	"sync"
	"sync/atomic"
	"time"
)

// Origin is how a flow began.
type Origin uint8

const (
	OriginUnknown Origin = 0
	OriginConnect Origin = 1
	OriginAccept  Origin = 2
	// OriginAmbiguous: unconnected UDP, first datagram a receive on an
	// ephemeral (not explicitly bound) port. Not proven inbound.
	OriginAmbiguous Origin = 3
	// OriginBidirectional: an OriginAmbiguous flow the owning process later
	// sent on. Outbound-capable, not proven outbound.
	OriginBidirectional Origin = 4
)

// String returns a stable lowercase token.
func (o Origin) String() string {
	switch o {
	case OriginConnect:
		return "connect"
	case OriginAccept:
		return "accept"
	case OriginAmbiguous:
		return "unknown_bidirectional"
	case OriginBidirectional:
		return "bidirectional"
	}
	return "unknown"
}

// Direction is the only way a Direction is ever produced from an Origin.
func (o Origin) Direction() Direction {
	switch o {
	case OriginConnect:
		return DirOutbound
	case OriginAccept:
		return DirInbound
	case OriginBidirectional:
		return DirBidirectional
	}
	return DirUnknown
}

// FlowInfo is what a data-path / close observation learned about its flow.
type FlowInfo struct {
	Origin      Origin
	Direction   Direction
	Basis       string
	Preexisting bool
	// Tracked is false when the row could not be created (table cap): the
	// flow is then unattributed and treated as unknown.
	Tracked bool
}

type flowCounted struct {
	proc, origin bool
	contrib      uint8 // 0 none, 1 proven direction, 2 heuristic direction
}

type flowCounters struct {
	total, byConnect, byAccept, byUnknown uint64
	byAmbiguous, byBidirectional          uint64
	withProcess, withDirection            uint64
	dirProven, dirHeuristic               uint64
	preexisting                           uint64
	reopened, upgraded, rebound           uint64
	udpFirstDatagram                      uint64
	noPeerClose                           uint64
	revived, recovered                    uint64
}

type auditCounters struct {
	consumerMu              sync.Mutex
	byConsumer              map[string]uint64
	acceptedCountedOutbound atomic.Uint64
	withheldInbound         atomic.Uint64
	withheldUnknown         atomic.Uint64
	// consumerSawNonOutbound: a record whose flow direction is neither
	// outbound nor bidirectional reached an outbound consumer block.
	consumerSawNonOutbound atomic.Uint64
	inboundListedPeer      atomic.Uint64 // accepted flow whose peer is on a threat list
	unknownBytes           atomic.Uint64 // net_bytes of unknown-origin flows
	udpPeerUnknownBytes    atomic.Uint64 // UDP recv/send with no recoverable peer
	totalFlowBytes         atomic.Uint64 // all net_bytes seen (denominator)
}

func isTerminal(s State) bool {
	return s == StateClosed || s == StateReset || s == StateTimeout
}

func infoOf(c *Conn) FlowInfo {
	return FlowInfo{Origin: c.Origin, Direction: c.Direction, Basis: c.OriginBasis, Preexisting: c.Preexisting, Tracked: true}
}

// contribOf classifies how well a direction label is evidenced.
func contribOf(o Origin, basis string) uint8 {
	switch o {
	case OriginConnect, OriginAccept:
		if len(basis) >= 4 && basis[:4] == "udp_" {
			return 2
		}
		return 1
	case OriginBidirectional:
		return 2
	}
	return 0
}

// setOriginLocked assigns the origin and keeps the counters consistent.
func (t *Table) setOriginLocked(c *Conn, o Origin, basis string) {
	if !c.counted.origin {
		c.counted.origin = true
		t.bumpOrigin(o, 1)
	} else if c.Origin != o {
		t.bumpOrigin(c.Origin, -1)
		t.bumpOrigin(o, 1)
		t.fc.upgraded++
	}
	c.Origin = o
	c.OriginBasis = basis
	c.Direction = o.Direction()
	nc := contribOf(o, basis)
	if nc != c.counted.contrib {
		t.bumpContrib(c.counted.contrib, -1)
		t.bumpContrib(nc, 1)
		if c.counted.contrib == 0 {
			t.fc.withDirection++
		} else if nc == 0 && t.fc.withDirection > 0 {
			t.fc.withDirection--
		}
		c.counted.contrib = nc
	}
	t.reclassLocked(c)
}

func (t *Table) bumpContrib(k uint8, d int) {
	var p *uint64
	switch k {
	case 1:
		p = &t.fc.dirProven
	case 2:
		p = &t.fc.dirHeuristic
	default:
		return
	}
	if d > 0 {
		*p++
	} else if *p > 0 {
		*p--
	}
}

func (t *Table) bumpOrigin(o Origin, d int) {
	var p *uint64
	switch o {
	case OriginConnect:
		p = &t.fc.byConnect
	case OriginAccept:
		p = &t.fc.byAccept
	case OriginAmbiguous:
		p = &t.fc.byAmbiguous
	case OriginBidirectional:
		p = &t.fc.byBidirectional
	default:
		p = &t.fc.byUnknown
	}
	if d > 0 {
		*p++
	} else if *p > 0 {
		*p--
	}
}

// attachLocked merges process attribution and keeps the process counter and
// the byPID index consistent.
func (t *Table) attachLocked(c *Conn, a ConnectEvent) {
	prevPID := c.PID
	mergeAttribution(c, a.PID, a.PPID, a.Comm, a.Exe, a.ExeSHA, a.CGroupClass, a.Unit, a.UserID)
	if c.StartBootNS == 0 {
		c.StartBootNS = a.StartBootNS
	}
	if !c.LocalAddr.IsValid() && a.LocalAddr.IsValid() {
		c.LocalAddr = a.LocalAddr
	}
	if prevPID == 0 && c.PID != 0 {
		t.indexInsertLocked(c)
	}
	if c.PID != 0 && !c.counted.proc {
		c.counted.proc = true
		t.fc.withProcess++
	}
}

// newRowLocked creates and counts a flow row. nil when the table is full and
// nothing can be evicted (counted in dropped).
func (t *Table) newRowLocked(tup Tuple, o Origin, basis string, st State, now time.Time, a ConnectEvent) *Conn {
	if a.PID != 0 {
		if l := t.procLRU[a.PID]; l != nil && l.Len() >= t.quotaLocked() {
			t.evictProcLocked(a.PID)
		}
	}
	if len(t.conns) >= t.cap && !t.evictGlobalLocked() {
		t.dropped++
		return nil
	}
	c := &Conn{
		Tuple: tup, State: st, OpenedAt: now, LastSeen: now,
		FromConnect: basis == "connect_event", OpenedBootNS: a.BootNS,
	}
	t.conns[tup] = c
	t.indexInsertLocked(c)
	t.fc.total++
	t.setOriginLocked(c, o, basis)
	t.attachLocked(c, a)
	return c
}

func sameProcess(c *Conn, a ConnectEvent) bool {
	if c.PID == 0 || c.PID != a.PID {
		return false
	}
	return c.StartBootNS == 0 || a.StartBootNS == 0 || c.StartBootNS == a.StartBootNS
}

// rebindLocked finds this process's still-unbound connect row (local port 0,
// created by the connect() syscall hook) for the same peer and re-keys it to
// the fully known tuple, so one connect() yields one flow, not two. A TCP row
// may be adopted by a UDP record (the syscall hook cannot tell the socket type).
// Only the SAME process generation may adopt it: a child (forked, so another
// pid) never inherits its parent's lingering unbound row.
func (t *Table) rebindLocked(tup Tuple, a ConnectEvent) *Conn {
	if a.PID == 0 {
		return nil
	}
	c := t.unbound[unboundKey{a.PID, tup.DstAddr, tup.DstPort}]
	if c == nil || c.Tuple.SrcPort != 0 || c.Origin != OriginConnect || isTerminal(c.State) || !sameProcess(c, a) {
		return nil
	}
	if k := c.Tuple; k.Proto != tup.Proto && !(k.Proto == ProtoTCP && tup.Proto == ProtoUDP) {
		return nil
	}
	if _, exists := t.conns[tup]; exists {
		return nil
	}
	old := c.Tuple
	delete(t.conns, old)
	t.indexRemoveLocked(c.PID, old)
	c.Tuple = tup
	t.conns[tup] = c
	t.indexInsertLocked(c)
	t.fc.rebound++
	return c
}

// locateLocked finds the row of tup: exact match, else this process's unbound
// connect row (see rebindLocked). It never matches by peer alone across
// processes.
func (t *Table) locateLocked(tup Tuple, a ConnectEvent) *Conn {
	if c, ok := t.conns[tup]; ok {
		return c
	}
	if tup.SrcPort != 0 {
		return t.rebindLocked(tup, a)
	}
	return nil
}

// OnConnect inserts (or refreshes) an outbound flow in StateNew. If the tuple
// already exists, fields that arrive later in the flow's life (process
// attribution, exe sha) are merged in instead of overwriting the row. A
// terminal row, or an accepted row, with the same 4-tuple is a NEW flow on a
// reused tuple (its close was missed): it is replaced and counted.
func (t *Table) OnConnect(e ConnectEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := e.Time
	if now.IsZero() {
		now = t.now()
	}
	c := t.conns[e.Tuple]
	if c != nil && (isTerminal(c.State) || c.Origin == OriginAccept) {
		t.removeLocked(e.Tuple)
		t.fc.reopened++
		c = nil
	}
	if c == nil && e.Tuple.SrcPort != 0 {
		c = t.rebindLocked(e.Tuple, e)
	}
	if c == nil {
		t.forgetOriginLocked(e.Tuple, e.PID, e.StartBootNS)
		if c = t.newRowLocked(e.Tuple, OriginConnect, "connect_event", StateNew, now, e); c == nil {
			return
		}
	} else if c.Origin == OriginUnknown {
		t.setOriginLocked(c, OriginConnect, "connect_event")
	}
	t.touchLocked(c, now)
	t.attachLocked(c, e)
	if c.State == StateUnknown {
		c.State = StateNew
		t.reclassLocked(c)
	}
	// DNS qname attribution from recent RecordDNS hints.
	if c.DNSName == "" && c.PID != 0 && c.Tuple.DstAddr.IsValid() {
		if q := t.lookupDNSHintLocked(c.PID, e.StartBootNS, c.Tuple.DstAddr, now); q != "" {
			c.DNSName = q
		}
	}
}

// OnAccept inserts (or refreshes) an inbound flow in StateEstablished
// (accept() returns when the handshake is already complete).
func (t *Table) OnAccept(e AcceptEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := e.Time
	if now.IsZero() {
		now = t.now()
	}
	c := t.conns[e.Tuple]
	if c != nil && (isTerminal(c.State) || c.Origin == OriginConnect) {
		t.removeLocked(e.Tuple)
		t.fc.reopened++
		c = nil
	}
	if c == nil {
		t.forgetOriginLocked(e.Tuple, e.PID, e.StartBootNS)
		if c = t.newRowLocked(e.Tuple, OriginAccept, "accept_event", StateEstablished, now, e); c == nil {
			return
		}
	} else if c.Origin == OriginUnknown {
		t.setOriginLocked(c, OriginAccept, "accept_event")
	}
	t.touchLocked(c, now)
	t.attachLocked(c, e)
}

// OnClose transitions an EXISTING flow to StateClosed (no row is created; use
// ObserveClose for kernel close records). The row stays for RetainAfter so the
// UI can render "recently closed."
func (t *Table) OnClose(tup Tuple, when time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.conns[tup]; ok {
		c.State = StateClosed
		t.touchLocked(c, when)
		c.ClosedAt = when
		t.closed++
	}
}

// UpdateBytes increments the byte counters on a matching flow (dir 0 =
// outbound data, 1 = inbound data). Silent; see ObserveData.
func (t *Table) UpdateBytes(tup Tuple, dir uint8, bytes uint64) {
	t.UpdateBytesAttributed(tup, dir, bytes, ConnectEvent{})
}

// UpdateBytesAttributed is ObserveData for a socket that has a kernel peer.
func (t *Table) UpdateBytesAttributed(tup Tuple, dir uint8, bytes uint64, attribution ConnectEvent) {
	t.ObserveData(tup, dir, bytes, false, attribution)
}

// ObserveData folds a send/receive record into its flow and returns the
// flow's origin. dir is the DATA direction (0 out, 1 in), which says nothing
// about who opened the flow. unconnectedUDP marks a datagram whose peer came
// from the message (no kernel peer on the socket). A flow with no row gets one
// with OriginUnknown (Preexisting) unless it is unconnected UDP, whose first
// datagram decides (see the package comment).
func (t *Table) ObserveData(tup Tuple, dir uint8, bytes uint64, unconnectedUDP bool, a ConnectEvent) FlowInfo {
	if bytes == 0 {
		return FlowInfo{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := a.Time
	if now.IsZero() {
		now = t.now()
	}
	c := t.locateLocked(tup, a)
	if c != nil && isTerminal(c.State) && !sameProcess(c, a) {
		t.removeLocked(c.Tuple)
		t.fc.reopened++
		c = nil
	}
	if c != nil && c.State == StateTimeout && sameProcess(c, a) {
		// Idle-expired (never seen closing) and the same process generation is
		// moving data again: the flow is alive and keeps its origin.
		c.State = StateEstablished
		c.ClosedAt = time.Time{}
		t.fc.revived++
	}
	if c == nil {
		o, basis := OriginUnknown, "preexisting"
		recovered := false
		if ro, rb, ok := t.recoverOriginLocked(tup, a, now); ok {
			o, basis, recovered = ro, rb, true
		} else if tup.Proto == ProtoUDP && unconnectedUDP {
			o, basis = udpFirstOrigin(dir, a.UDPBound)
			t.fc.udpFirstDatagram++
		}
		if c = t.newRowLocked(tup, o, basis, StateEstablished, now, a); c == nil {
			return FlowInfo{}
		}
		switch {
		case recovered:
			c.Recovered = true
			t.fc.recovered++
		case o == OriginUnknown:
			c.Preexisting = true
			t.fc.preexisting++
		}
	} else if c.Origin == OriginAmbiguous && dir == 0 && sameProcess(c, a) {
		// The process that first RECEIVED on an ephemeral port now sends to
		// that peer: the flow is two-way. Heuristic, not proven outbound.
		t.setOriginLocked(c, OriginBidirectional, "udp_bidirectional")
	}
	t.touchLocked(c, now)
	t.attachLocked(c, a)
	if dir == 0 {
		c.BytesOut += bytes
	} else {
		c.BytesIn += bytes
	}
	return infoOf(c)
}

// udpFirstOrigin applies the first-datagram rule for an unconnected UDP
// socket (see the package comment).
func udpFirstOrigin(dir uint8, bound bool) (Origin, string) {
	switch {
	case dir == 0:
		return OriginConnect, "udp_first_send"
	case bound:
		return OriginAccept, "udp_first_recv_bound"
	}
	return OriginAmbiguous, "udp_first_recv_unbound"
}

// ObserveClose applies a kernel close record. A close with no peer (a
// listening socket, or a never-connected socket) is not a flow and is ignored,
// except an unconnected UDP socket, which closes the flows it opened (matched
// by local port + owning process). A close for a flow with no row creates a
// closed OriginUnknown row (Preexisting) and counts it.
func (t *Table) ObserveClose(tup Tuple, when time.Time, a ConnectEvent) FlowInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	if when.IsZero() {
		when = t.now()
	}
	if !tup.DstAddr.IsValid() || tup.DstAddr.IsUnspecified() {
		if tup.Proto == ProtoUDP && tup.SrcPort != 0 && a.PID != 0 {
			var last *Conn
			for k, c := range t.byPID[a.PID] {
				if k.Proto == ProtoUDP && k.SrcPort == tup.SrcPort && !isTerminal(c.State) {
					c.State, c.ClosedAt = StateClosed, when
					t.touchLocked(c, when)
					t.closed++
					last = c
				}
			}
			if last != nil {
				return infoOf(last)
			}
		}
		t.fc.noPeerClose++
		return FlowInfo{}
	}
	c := t.locateLocked(tup, a)
	if c == nil {
		o, basis := OriginUnknown, "preexisting"
		ro, rb, recovered := t.recoverOriginLocked(tup, a, when)
		if recovered {
			o, basis = ro, rb
		}
		if c = t.newRowLocked(tup, o, basis, StateClosed, when, a); c == nil {
			return FlowInfo{}
		}
		if recovered {
			c.Recovered = true
			t.fc.recovered++
		} else {
			c.Preexisting = true
			t.fc.preexisting++
		}
		c.ClosedAt = when
		t.closed++
		t.touchLocked(c, when)
		return infoOf(c)
	}
	t.attachLocked(c, a)
	if !isTerminal(c.State) {
		c.State = StateClosed
		c.ClosedAt = when
		t.closed++
	}
	t.touchLocked(c, when)
	return infoOf(c)
}

// LossCounters are the telemetry-loss counters shown beside the ratios, so a
// ratio is never read without the evidence that was lost before it (set by the
// daemon through SetLossReporter; the eBPF sensor's drop counters).
type LossCounters struct {
	RingbufDrops  uint64 `json:"ringbuf_drops"`
	ConsumerDrops uint64 `json:"consumer_drops"`
	DecodeDrops   uint64 `json:"decode_drops"`
	KernelDrops   uint64 `json:"kernel_drops"`
}

// SetLossReporter installs the telemetry-loss source printed with FlowStats.
func (t *Table) SetLossReporter(f func() LossCounters) {
	t.mu.Lock()
	t.loss = f
	t.mu.Unlock()
}

// ConnectDedupeStats are the pipeline's connect-dedupe counters (the pipeline
// stage that recognises the second raw record of ONE connect() before rule
// evaluation; set by the daemon through SetDedupeReporter). Definitions:
//
//	events_total          raw net_connect records the stage examined
//	evaluated             records that continued down the pipeline (rules,
//	                      correlator, hot store, ...): one per observed connect
//	duplicates_suppressed records recognised as the second record of an
//	                      already-evaluated connect and withheld from rules and
//	                      every other consumer (a count of RECORDS, not connects)
//	duplicate_unmatched   kprobe records that found no tracepoint partner
//	                      (tracepoint lost, TCP fast open, in-kernel connect) and
//	                      were therefore promoted to primary and evaluated
//	reverse_merged        tracepoint records suppressed because the kprobe
//	                      record arrived first (kernel order never does this
//	                      for one thread; ringbuf reordering would)
//	unpaired_tracepoint   tracepoint primaries that never got a kprobe partner
//	                      within the window (failed connect before tcp_connect,
//	                      UDP connect): evaluated, not duplicates (lazy count)
//	row_enriched          suppressed kprobe records folded into the connstate row
//	chain_retained        suppressed records kept in the signed forensic chain
//	rule_evals_avoided    full rule-set evaluations skipped (== duplicates_suppressed)
//	state_evictions       dedupe-state entries evicted at the size cap
//	state_expired         dedupe-state entries aged out after the TTL
//
// Per-rule double-fire prevention is NOT counted: a suppressed record is never
// evaluated, so which rules it would have matched is unknown.
type ConnectDedupeStats struct {
	Enabled              bool   `json:"enabled"`
	EventsTotal          uint64 `json:"connect_events_total"`
	Evaluated            uint64 `json:"connect_evaluated"`
	DuplicatesSuppressed uint64 `json:"connect_duplicates_suppressed"`
	DuplicateUnmatched   uint64 `json:"connect_duplicate_unmatched"`
	ReverseMerged        uint64 `json:"connect_reverse_merged"`
	UnpairedTracepoint   uint64 `json:"connect_unpaired_tracepoint"`
	RowEnriched          uint64 `json:"connect_row_enriched"`
	ChainRetained        uint64 `json:"connect_chain_retained"`
	RuleEvalsAvoided     uint64 `json:"rule_evals_avoided"`
	StateEvictions       uint64 `json:"dedupe_state_evictions"`
	StateExpired         uint64 `json:"dedupe_state_expired"`
	StateSize            int    `json:"dedupe_state_size"`
}

// SetDedupeReporter installs the connect-dedupe counter source printed with FlowStats.
func (t *Table) SetDedupeReporter(f func() ConnectDedupeStats) {
	t.mu.Lock()
	t.dedupe = f
	t.mu.Unlock()
}

// NoteWithheld records an event of a non-outbound flow that was withheld from
// the outbound consumers.
func (t *Table) NoteWithheld(d Direction) {
	if d == DirInbound {
		t.aud.withheldInbound.Add(1)
	} else {
		t.aud.withheldUnknown.Add(1)
	}
}

// AuditOutbound is the outbound-consumer gate: it reports whether a flow
// event may feed an outbound-oriented consumer. It also keeps a defensive
// invariant counter: Direction is derived from Origin only, so an accepted flow
// can never be classified outbound; if some future code path ever produced
// (Origin=accept, Direction=outbound) it is refused HERE and counted in
// accepted_counted_outbound. That counter is therefore 0 by construction: the
// real evidence that accepted flows were kept out of outbound consumers is
// withheld_inbound_events (what was withheld) plus the consumer-level tests.
func (t *Table) AuditOutbound(i FlowInfo) bool {
	if i.Origin == OriginAccept && i.Direction == DirOutbound {
		t.aud.acceptedCountedOutbound.Add(1)
		return false
	}
	if i.Origin == OriginBidirectional && i.Direction == DirBidirectional {
		return true // outbound-capable heuristic (unconnected UDP seen both ways)
	}
	return i.Origin == OriginConnect && i.Direction == DirOutbound
}

// Consumer names for NoteConsumerNonOutbound.
const (
	ConsumerIntel    = "intel"
	ConsumerBeacon   = "beacon"
	ConsumerLedger   = "ledger"
	ConsumerFlowStat = "flowstats"
	ConsumerL1       = "l1"
	ConsumerEgress   = "egress_observer"
)

// NoteConsumerNonOutbound is the REAL guard behind accepted_counted_outbound:
// each outbound-oriented consumer block calls it when a record whose flow
// direction is neither outbound nor bidirectional reaches the block. The total
// must stay 0 (the gates ahead of every consumer keep non-outbound records out);
// a missing gate makes it non-zero.
func (t *Table) NoteConsumerNonOutbound(consumer string) {
	t.aud.consumerSawNonOutbound.Add(1)
	t.aud.consumerMu.Lock()
	if t.aud.byConsumer == nil {
		t.aud.byConsumer = map[string]uint64{}
	}
	t.aud.byConsumer[consumer]++
	t.aud.consumerMu.Unlock()
}

// NoteInboundListedPeer counts an accepted-flow peer that is on a threat list
// (counted, never alerted: internet scanners connect to listening hosts).
func (t *Table) NoteInboundListedPeer() { t.aud.inboundListedPeer.Add(1) }

// NoteFlowBytes accumulates net_bytes by flow direction so the share of bytes
// carried by unknown-origin flows is measurable.
func (t *Table) NoteFlowBytes(d Direction, n uint64) {
	t.aud.totalFlowBytes.Add(n)
	if d == DirUnknown {
		t.aud.unknownBytes.Add(n)
	}
}

// NoteUDPPeerUnknown counts UDP bytes whose peer could not be recovered
// (recv/read on an unconnected socket with a NULL msg_name).
func (t *Table) NoteUDPPeerUnknown(n uint64) {
	t.aud.udpPeerUnknownBytes.Add(n)
	t.aud.totalFlowBytes.Add(n)
}

// FlowStats are the P2b-B counters. Ratios are cumulative since start over
// flows xhelix tracked, not over all kernel connections: flows whose records
// were dropped never entered (see Loss, shown beside).
type FlowStats struct {
	FlowsTotal    uint64 `json:"flows_total"`
	FlowsByOrigin struct {
		Connect uint64 `json:"connect"`
		Accept  uint64 `json:"accept"`
		Unknown uint64 `json:"unknown"`
		// UnknownBidirectional: unconnected UDP, first datagram a receive on
		// an ephemeral port (not proven inbound). Bidirectional: the same
		// flow once the process also sent on it (heuristic, outbound-capable).
		UnknownBidirectional uint64 `json:"unknown_bidirectional"`
		Bidirectional        uint64 `json:"bidirectional"`
	} `json:"flows_by_origin"`
	FlowsOriginUnknown uint64 `json:"flows_origin_unknown"`
	FlowsWithProcess   uint64 `json:"flows_with_process"`
	FlowsWithDirection uint64 `json:"flows_with_direction"`
	// ProcessAttachRatio = flows_with_process / flows_total: the share of
	// tracked flows whose owning pid is known.
	ProcessAttachRatio float64 `json:"process_attach_ratio"`
	// DirectionProvenRatio = flows whose direction rests on a connect/accept
	// EVENT / flows_total. DirectionHeuristicShare = flows labelled by a
	// heuristic (unconnected-UDP first datagram, bound-port rule, bidirectional)
	// / flows_total. DirectionKnownRatio is their sum, kept for compatibility
	// (legacy name; it over-states certainty, prefer the split).
	DirectionProvenRatio    float64 `json:"direction_proven_ratio"`
	DirectionHeuristicShare float64 `json:"direction_heuristic_share"`
	DirectionKnownRatio     float64 `json:"direction_known_ratio"`
	// ProcessAttachRatio caveat: it counts rows, and a row created from a
	// byte/close record of a pre-existing socket still carries the pid of the
	// process that did I/O; it says nothing about flows whose records were
	// lost, nor whether that pid is the socket's original opener (inherited
	// sockets). RatiosDefined: false before the first flow.
	RatiosDefined bool `json:"ratios_defined"`
	// ConsumerSawNonOutbound is the REAL guard counter: records of a
	// non-outbound (and non-bidirectional) flow that reached an outbound
	// consumer block. Must be 0. ConsumerSawNonOutboundBy splits it.
	ConsumerSawNonOutbound   uint64            `json:"consumer_saw_non_outbound"`
	ConsumerSawNonOutboundBy map[string]uint64 `json:"consumer_saw_non_outbound_by,omitempty"`
	// InboundListedPeer: accepted-flow peers on a threat list (counted, not alerted).
	InboundListedPeer uint64 `json:"inbound_listed_peer"`
	// UnknownBytes / UnknownBytesShare: net_bytes carried by unknown-origin
	// flows and their share of all net_bytes observed.
	UnknownBytes      uint64  `json:"unknown_bytes"`
	UnknownBytesShare float64 `json:"unknown_bytes_share"`
	// UDPPeerUnknownBytes: UDP bytes with no recoverable peer (NULL msg_name).
	UDPPeerUnknownBytes uint64 `json:"udp_peer_unknown_bytes"`
	// Eviction accounting.
	RowsEvictedTerminal    uint64 `json:"rows_evicted_terminal"`
	RowsEvictedLowValue    uint64 `json:"rows_evicted_low_value"`
	RowsEvictedLiveConnect uint64 `json:"rows_evicted_live_connect"`
	RowsEvictedProcQuota   uint64 `json:"rows_evicted_proc_quota"`
	OriginIndexSize        int    `json:"origin_index_size"`
	OriginIndexEvicted     uint64 `json:"origin_index_evicted"`
	OriginsRecovered       uint64 `json:"origins_recovered"`
	RowsRevived            uint64 `json:"rows_revived"`
	// UnknownFromLossEstimate: an UPPER-bound estimate of unknown-origin flows
	// that are plausibly explained by dropped records (ring-buffer + consumer
	// + kernel + decode drops) rather than pre-existing sockets: each dropped
	// connect/accept record can leave later bytes of that flow unknown.
	UnknownFromLossEstimate uint64 `json:"unknown_from_loss_estimate"`
	// AcceptedCountedOutbound must stay 0: accepted flows handed to an
	// outbound consumer (always refused).
	AcceptedCountedOutbound uint64 `json:"accepted_counted_outbound"`
	// Withheld*: events of inbound / unknown-origin flows kept away from the
	// outbound consumers (intel bad-ip, beacon, ledger, flowstats, ...).
	WithheldInbound        uint64 `json:"withheld_inbound_events"`
	WithheldUnknown        uint64 `json:"withheld_unknown_events"`
	PreexistingFlows       uint64 `json:"preexisting_flows"`
	UDPFirstDatagramOrigin uint64 `json:"udp_first_datagram_origin"`
	OriginUpgraded         uint64 `json:"origin_upgraded"`
	FlowsReopened          uint64 `json:"flows_reopened"`
	ConnectRowsRebound     uint64 `json:"connect_rows_rebound"`
	CloseNoPeerIgnored     uint64 `json:"close_no_peer_ignored"`
	RowsDropped            uint64 `json:"rows_dropped_cap"`
	LiveRows               int    `json:"live_rows"`
	// Loss is the telemetry loss counted by the sensor over the same period:
	// a ratio over tracked flows says nothing about flows that were lost.
	Loss LossCounters `json:"loss"`
	// ConnectDedupe: the pipeline's connect-dedupe counters (nil when no
	// reporter is installed).
	ConnectDedupe *ConnectDedupeStats `json:"connect_dedupe,omitempty"`
}

// FlowStats returns the flow-origin counters.
func (t *Table) FlowStats() FlowStats {
	t.mu.RLock()
	f := t.fc
	live, dropped, loss, dedupe := len(t.conns), t.dropped, t.loss, t.dedupe
	ev, oidxSize, oidxEvicted := t.evict, len(t.oidx.m), t.oidx.evicted
	t.mu.RUnlock()
	var s FlowStats
	s.FlowsTotal = f.total
	s.FlowsByOrigin.Connect, s.FlowsByOrigin.Accept, s.FlowsByOrigin.Unknown = f.byConnect, f.byAccept, f.byUnknown
	s.FlowsByOrigin.UnknownBidirectional, s.FlowsByOrigin.Bidirectional = f.byAmbiguous, f.byBidirectional
	s.FlowsOriginUnknown = f.byUnknown + f.byAmbiguous
	s.FlowsWithProcess, s.FlowsWithDirection = f.withProcess, f.withDirection
	if f.total > 0 {
		s.RatiosDefined = true
		s.ProcessAttachRatio = float64(f.withProcess) / float64(f.total)
		s.DirectionProvenRatio = float64(f.dirProven) / float64(f.total)
		s.DirectionHeuristicShare = float64(f.dirHeuristic) / float64(f.total)
		s.DirectionKnownRatio = float64(f.dirProven+f.dirHeuristic) / float64(f.total)
	}
	s.ConsumerSawNonOutbound = t.aud.consumerSawNonOutbound.Load()
	t.aud.consumerMu.Lock()
	if len(t.aud.byConsumer) > 0 {
		s.ConsumerSawNonOutboundBy = make(map[string]uint64, len(t.aud.byConsumer))
		for k, v := range t.aud.byConsumer {
			s.ConsumerSawNonOutboundBy[k] = v
		}
	}
	t.aud.consumerMu.Unlock()
	s.InboundListedPeer = t.aud.inboundListedPeer.Load()
	s.UnknownBytes, s.UDPPeerUnknownBytes = t.aud.unknownBytes.Load(), t.aud.udpPeerUnknownBytes.Load()
	if tot := t.aud.totalFlowBytes.Load(); tot > 0 {
		s.UnknownBytesShare = float64(s.UnknownBytes+s.UDPPeerUnknownBytes) / float64(tot)
	}
	s.RowsEvictedTerminal, s.RowsEvictedLowValue, s.RowsEvictedLiveConnect, s.RowsEvictedProcQuota =
		ev.terminal, ev.lowValue, ev.liveConnect, ev.procQuota
	s.OriginIndexSize, s.OriginIndexEvicted, s.OriginsRecovered = oidxSize, oidxEvicted, f.recovered
	s.RowsRevived = f.revived
	s.AcceptedCountedOutbound = t.aud.acceptedCountedOutbound.Load()
	s.WithheldInbound, s.WithheldUnknown = t.aud.withheldInbound.Load(), t.aud.withheldUnknown.Load()
	s.PreexistingFlows, s.UDPFirstDatagramOrigin = f.preexisting, f.udpFirstDatagram
	s.OriginUpgraded, s.FlowsReopened, s.ConnectRowsRebound = f.upgraded, f.reopened, f.rebound
	s.CloseNoPeerIgnored = f.noPeerClose
	s.RowsDropped, s.LiveRows = dropped, live
	if loss != nil {
		s.Loss = loss()
		s.UnknownFromLossEstimate = s.Loss.RingbufDrops + s.Loss.ConsumerDrops + s.Loss.KernelDrops + s.Loss.DecodeDrops
		if s.FlowsOriginUnknown < s.UnknownFromLossEstimate {
			s.UnknownFromLossEstimate = s.FlowsOriginUnknown
		}
	}
	if dedupe != nil {
		d := dedupe()
		s.ConnectDedupe = &d
	}
	return s
}
