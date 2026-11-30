// Package dnscapture turns kernel-captured DNS payloads (sensors/ebpf
// XH_EV_DNS_QUERY / XH_EV_DNS_ANSWER, Phase L2.5) into PID-attributed name
// resolutions.
//
// The kernel side only copies a bounded prefix (≤512 bytes) of what a
// process sent to / received from a port-53 peer on its OWN sockets, in the
// process's own syscall context, with header sanity only. Everything else is
// done here, in userspace, with golang.org/x/net/dns/dnsmessage:
//
//   - a response is accepted only when the SAME socket of the SAME process
//     generation (pid + kernel start time) sent a matching query shortly
//     before: same transaction id, same question (name case-insensitively,
//     type, class), same peer address, peer port 53, same transport and
//     local port. Each query is consumed by at most one response.
//     Unsolicited responses, wrong-id/wrong-question responses and responses
//     from another peer/port are counted and rejected (spoof resistance).
//   - A/AAAA records are taken only from the CNAME chain that starts at the
//     queried name (records for unrelated owners in the same message are
//     ignored).
//   - TCP/53 is reassembled per socket (2-byte length prefix); a capture
//     truncated by the kernel cap is parsed leniently and then the stream is
//     abandoned (honest: large TCP answers are partially seen).
//
// The Tracker also answers the Phase L3 "dns_attribution" question
// (Observed): did this process generation get at least one attributed DNS
// response recently, with no capture loss in the blanking window? A process
// that resolves only through an invisible path (DoH, nscd, systemd-resolved
// varlink via nss-resolve) never gets one and stays "unavailable".
//
// All state is bounded; evictions and losses are counted.
package dnscapture

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Dir is the capture direction.
type Dir uint8

const (
	DirQuery  Dir = 1 // the process sent this (to a port-53 peer)
	DirAnswer Dir = 2 // the process received this (from a port-53 peer)
)

// Transport protocol numbers.
const (
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17
)

// DNSPort is the only peer port accepted.
const DNSPort = 53

// Process is the kernel identity of the capturing task's process.
type Process struct {
	PID         uint32
	StartBootNS uint64 // thread-group leader start_boottime; 0 = unknown
	PIDNS       uint64
	CGroupID    uint64
}

type procKey struct {
	pid   uint32
	start uint64
}

func (p Process) key() procKey { return procKey{p.PID, p.StartBootNS} }

// Record is one kernel capture.
type Record struct {
	Dir       Dir
	Proto     uint8
	SockID    uint64 // kernel socket identity (correlation only)
	LocalPort uint16
	Peer      netip.Addr
	PeerPort  uint16
	PeerKnown bool
	// Total is the byte count the syscall moved (recv return value for an
	// answer, requested size for a query). Total > len(Data) means the
	// kernel cap truncated the capture.
	Total uint32
	Data  []byte
	Proc  Process
	Comm  string
	At    time.Time
}

// Resolution is one accepted, attributed DNS response.
type Resolution struct {
	Proc      Process
	Comm      string
	QName     string // the queried name (lower case, no trailing dot)
	QType     string
	Canonical string // end of the CNAME chain starting at QName
	RCode     string
	IPs       []netip.Addr
	TTL       time.Duration // min TTL over the records used (clamped to MaxTTL)
	Retention time.Duration // TTL + Grace: how long a name hint stays valid
	Resolver  netip.AddrPort
	Truncated bool // the captured message was truncated (partial answers)
	At        time.Time
}

// Outcome classifies what Observe did with a record (or one TCP message).
type Outcome string

const (
	OutcomeQuery          Outcome = "query"    // a query was recorded as pending
	OutcomeAccepted       Outcome = "accepted" // response matched a pending query
	OutcomeBuffered       Outcome = "buffered" // TCP: waiting for more stream bytes
	OutcomeUnsolicited    Outcome = "rejected_unsolicited"
	OutcomeMismatch       Outcome = "rejected_mismatch" // socket had a pending query but id/question differ
	OutcomePeer           Outcome = "rejected_peer"     // id/question match but peer/port/transport differ
	OutcomeMalformed      Outcome = "rejected_malformed"
	OutcomeUnattributed   Outcome = "rejected_unattributed" // no kernel process generation
	OutcomeIgnoredQuery   Outcome = "ignored_query"         // query capture without a usable question
	OutcomeStreamOverflow Outcome = "rejected_stream_overflow"
)

// Config bounds the tracker. Zero values take the defaults.
type Config struct {
	PendingTTL   time.Duration // query → response matching window (10s)
	MaxPending   int           // outstanding queries (4096)
	MaxStreams   int           // TCP reassembly streams (1024)
	MaxProcesses int           // process generations with attribution state (16384)
	// Horizon: Observed requires an accepted response for the process
	// generation at most this long ago (10m).
	Horizon time.Duration
	// LossBlank: any capture loss makes Observed false for this long (65m:
	// MaxTTL + Grace, the longest a lost answer could still be in use).
	LossBlank time.Duration
	MaxTTL    time.Duration // TTL clamp (1h)
	Grace     time.Duration // name-hint grace beyond TTL (300s)
	MaxIPs    int           // per response (32)
	// Per-process-generation quotas (anti-blanking): one flooding process
	// can exhaust only ITS share; the overflow invalidates only ITS
	// attribution and never feeds the global loss signal.
	MaxPendingPerProc int // outstanding queries per process generation (64)
	MaxStreamsPerProc int // TCP reassembly streams per process generation (16)
	// HintMargin: name hints are retained at least Horizon+HintMargin so a
	// hint cannot expire before the attribution window it supports ends (60s).
	HintMargin time.Duration
}

func (c Config) withDefaults() Config {
	if c.PendingTTL <= 0 {
		c.PendingTTL = 10 * time.Second
	}
	if c.MaxPending <= 0 {
		c.MaxPending = 4096
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = 1024
	}
	if c.MaxProcesses <= 0 {
		c.MaxProcesses = 16384
	}
	if c.Horizon <= 0 {
		c.Horizon = 10 * time.Minute
	}
	if c.MaxTTL <= 0 {
		c.MaxTTL = time.Hour
	}
	if c.Grace <= 0 {
		c.Grace = 300 * time.Second
	}
	if c.LossBlank <= 0 {
		c.LossBlank = c.MaxTTL + c.Grace
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = 32
	}
	if c.MaxPendingPerProc <= 0 {
		c.MaxPendingPerProc = 64
	}
	if c.MaxStreamsPerProc <= 0 {
		c.MaxStreamsPerProc = 16
	}
	if c.HintMargin <= 0 {
		c.HintMargin = 60 * time.Second
	}
	return c
}

// Stats are cumulative counters.
type Stats struct {
	Queries         uint64 `json:"queries"`
	Answers         uint64 `json:"answers"`
	Accepted        uint64 `json:"accepted"`
	Unsolicited     uint64 `json:"rejected_unsolicited"`
	Mismatch        uint64 `json:"rejected_mismatch"`
	PeerMismatch    uint64 `json:"rejected_peer"`
	Malformed       uint64 `json:"rejected_malformed"`
	Unattributed    uint64 `json:"rejected_unattributed"`
	TruncatedParsed uint64 `json:"truncated_parsed"`
	PendingEvicted  uint64 `json:"pending_evicted"`
	PendingExpired  uint64 `json:"pending_expired"`
	StreamsDropped  uint64 `json:"streams_dropped"`
	ProcsEvicted    uint64 `json:"procs_evicted"`
	LossEvents      uint64 `json:"loss_events"`
	// Per-process-generation quota overflows. These are NOT global loss
	// (see Lost): they invalidate only the offending process's attribution.
	PendingProcOverflow uint64 `json:"pending_proc_overflow"`
	StreamProcOverflow  uint64 `json:"stream_proc_overflow"`
	ProcsInvalidated    uint64 `json:"procs_invalidated"`
	Pending             int    `json:"pending"`
	Streams             int    `json:"streams"`
	Processes           int    `json:"processes"`
}

// Lost is the subset of counters that can hide an attributable response
// (telemetry loss accounting). Rejections and per-process quota overflows
// are not global loss.
func (s Stats) Lost() uint64 { return s.PendingEvicted + s.StreamsDropped + s.LossEvents }

type pendKey struct {
	proc  procKey
	sock  uint64
	id    uint16
	qtype dnsmessage.Type
	qname string
}

type pendVal struct {
	qclass dnsmessage.Class
	peer   netip.AddrPort
	local  uint16
	proto  uint8
	at     time.Time
}

type sockKey struct {
	proc procKey
	sock uint64
}

type streamKey struct {
	sock sockKey
	dir  Dir
}

type stream struct {
	buf  []byte
	last time.Time
}

type procState struct {
	last time.Time
	// lossAt: this generation's own capture was lost (quota overflow);
	// Observed is false for it for LossBlank.
	lossAt time.Time
}

type procLoad struct {
	pending, streams int
}

// maxStreamBuf bounds one TCP reassembly buffer (2-byte prefix + message
// prefix; the kernel never captures more than 512 bytes per recv).
const maxStreamBuf = 4096

// Tracker matches queries with responses. Safe for concurrent use.
type Tracker struct {
	cfg Config

	mu          sync.Mutex
	pending     map[pendKey]pendVal
	sockPending map[sockKey]int
	streams     map[streamKey]*stream
	procs       map[procKey]procState
	load        map[procKey]*procLoad
	lastSweep   time.Time
	lossAt      time.Time
	st          Stats
}

// New returns a tracker with cfg's bounds.
func New(cfg Config) *Tracker {
	return &Tracker{
		cfg:         cfg.withDefaults(),
		pending:     map[pendKey]pendVal{},
		sockPending: map[sockKey]int{},
		streams:     map[streamKey]*stream{},
		procs:       map[procKey]procState{},
		load:        map[procKey]*procLoad{},
	}
}

// Config returns the effective configuration.
func (t *Tracker) Config() Config { return t.cfg }

// Stats returns a snapshot of the counters.
func (t *Tracker) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.st
	s.Pending, s.Streams, s.Processes = len(t.pending), len(t.streams), len(t.procs)
	return s
}

// NoteLoss records that DNS captures may have been lost at (or shortly
// before) at: Observed is false for every process for LossBlank.
func (t *Tracker) NoteLoss(at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.LossEvents++
	if at.After(t.lossAt) {
		t.lossAt = at
	}
}

// Observed reports whether proc's DNS resolution was observed through the
// captured path: at least one accepted response for this process generation
// within Horizon before at, and no capture loss within LossBlank before at.
// A process without a kernel start time is never observed.
func (t *Tracker) Observed(proc Process, at time.Time) bool {
	if proc.PID == 0 || proc.StartBootNS == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.lossAt.IsZero() && at.Sub(t.lossAt) < t.cfg.LossBlank {
		return false
	}
	st, ok := t.procs[proc.key()]
	if !ok || st.last.IsZero() {
		return false
	}
	if !st.lossAt.IsZero() && at.Sub(st.lossAt) < t.cfg.LossBlank {
		return false
	}
	return at.Sub(st.last) <= t.cfg.Horizon
}

// Forget drops the attribution state of an exited process generation.
func (t *Tracker) Forget(proc Process) {
	t.mu.Lock()
	delete(t.procs, proc.key())
	t.mu.Unlock()
}

// Sweep expires pending queries and idle streams.
func (t *Tracker) Sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepPendingLocked(now)
	t.expireStreamsLocked(now)
	for k, s := range t.procs {
		if now.Sub(s.last) > t.cfg.Horizon && (s.lossAt.IsZero() || now.Sub(s.lossAt) >= t.cfg.LossBlank) {
			delete(t.procs, k)
		}
	}
}

func (t *Tracker) sweepPendingLocked(now time.Time) {
	for k, v := range t.pending {
		if now.Sub(v.at) > t.cfg.PendingTTL {
			t.deletePendingLocked(k)
			t.st.PendingExpired++
		}
	}
}

func (t *Tracker) loadLocked(p procKey) *procLoad {
	l := t.load[p]
	if l == nil {
		l = &procLoad{}
		t.load[p] = l
	}
	return l
}

func (t *Tracker) releaseLoadLocked(p procKey) {
	if l := t.load[p]; l != nil && l.pending <= 0 && l.streams <= 0 {
		delete(t.load, p)
	}
}

func (t *Tracker) deleteStreamLocked(k streamKey) {
	if _, ok := t.streams[k]; !ok {
		return
	}
	delete(t.streams, k)
	if l := t.load[k.sock.proc]; l != nil {
		l.streams--
		t.releaseLoadLocked(k.sock.proc)
	}
}

// invalidateProcLocked marks only this process generation's attribution as
// lost (its own quota overflowed). It never touches the global loss signal.
func (t *Tracker) invalidateProcLocked(proc procKey, at time.Time) {
	t.st.ProcsInvalidated++
	st, ok := t.procs[proc]
	if !ok {
		t.makeRoomForProcLocked(at)
	}
	st.lossAt = at
	t.procs[proc] = st
}

func (t *Tracker) deletePendingLocked(k pendKey) {
	delete(t.pending, k)
	if l := t.load[k.proc]; l != nil {
		l.pending--
		t.releaseLoadLocked(k.proc)
	}
	sk := sockKey{k.proc, k.sock}
	if n := t.sockPending[sk] - 1; n > 0 {
		t.sockPending[sk] = n
	} else {
		delete(t.sockPending, sk)
	}
}

// Observe processes one capture. It returns the accepted resolutions (zero
// or more: a TCP record may complete several messages) and the outcome of
// the last message handled.
func (t *Tracker) Observe(rec Record) ([]Resolution, Outcome) {
	if rec.Proc.PID == 0 || rec.Proc.StartBootNS == 0 {
		t.mu.Lock()
		t.st.Unattributed++
		t.mu.Unlock()
		return nil, OutcomeUnattributed
	}
	if rec.Peer.IsValid() {
		rec.Peer = rec.Peer.Unmap()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if rec.Dir == DirAnswer {
		t.st.Answers++
	} else {
		t.st.Queries++
	}
	msgs, truncated, outcome := t.messagesLocked(rec)
	if outcome != "" {
		return nil, outcome
	}
	var out []Resolution
	last := OutcomeBuffered
	for i, m := range msgs {
		trunc := truncated && i == len(msgs)-1
		if rec.Dir == DirQuery {
			last = t.queryLocked(rec, m)
			continue
		}
		res, o := t.answerLocked(rec, m, trunc)
		last = o
		if o == OutcomeAccepted {
			out = append(out, res)
		}
	}
	return out, last
}

// messagesLocked returns the DNS messages carried by rec: the datagram for
// UDP, or the messages completed by this segment for TCP. truncated marks
// the final message as cut by the kernel cap.
func (t *Tracker) messagesLocked(rec Record) ([][]byte, bool, Outcome) {
	cut := int(rec.Total) > len(rec.Data)
	if rec.Proto != ProtoTCP {
		if len(rec.Data) < 12 {
			t.st.Malformed++
			return nil, false, OutcomeMalformed
		}
		return [][]byte{rec.Data}, cut, ""
	}
	k := streamKey{sockKey{rec.Proc.key(), rec.SockID}, rec.Dir}
	s := t.streams[k]
	if s == nil {
		pk := rec.Proc.key()
		if l := t.load[pk]; l != nil && l.streams >= t.cfg.MaxStreamsPerProc {
			t.expireStreamsLocked(rec.At)
		}
		if l := t.load[pk]; l != nil && l.streams >= t.cfg.MaxStreamsPerProc {
			// This process alone is over its share: invalidate only it.
			t.st.StreamProcOverflow++
			t.invalidateProcLocked(pk, rec.At)
			return nil, false, OutcomeStreamOverflow
		}
		if len(t.streams) >= t.cfg.MaxStreams {
			t.expireStreamsLocked(rec.At)
			if len(t.streams) >= t.cfg.MaxStreams {
				t.st.StreamsDropped++
				return nil, false, OutcomeStreamOverflow
			}
		}
		s = &stream{}
		t.streams[k] = s
		t.loadLocked(pk).streams++
	}
	s.last = rec.At
	if len(s.buf)+len(rec.Data) > maxStreamBuf {
		// One process's own oversized stream: per-process, not global loss.
		t.deleteStreamLocked(k)
		t.st.StreamProcOverflow++
		t.invalidateProcLocked(rec.Proc.key(), rec.At)
		return nil, false, OutcomeStreamOverflow
	}
	s.buf = append(s.buf, rec.Data...)
	var msgs [][]byte
	truncated := false
	for len(s.buf) >= 2 {
		n := int(s.buf[0])<<8 | int(s.buf[1])
		if n < 12 {
			t.deleteStreamLocked(k)
			t.st.Malformed++
			return msgs, false, outcomeIfEmpty(msgs, OutcomeMalformed)
		}
		if len(s.buf)-2 >= n {
			msgs = append(msgs, append([]byte(nil), s.buf[2:2+n]...))
			s.buf = s.buf[2+n:]
			continue
		}
		if cut {
			// The rest of this message was never captured: parse what we
			// have and abandon the stream (it cannot be resynchronised).
			if len(s.buf)-2 >= 12 {
				msgs = append(msgs, append([]byte(nil), s.buf[2:]...))
				truncated = true
			}
			t.deleteStreamLocked(k)
			if !truncated {
				t.st.StreamProcOverflow++
				t.invalidateProcLocked(rec.Proc.key(), rec.At)
			}
			return msgs, truncated, outcomeIfEmpty(msgs, OutcomeStreamOverflow)
		}
		break
	}
	if len(s.buf) == 0 || cut {
		// A cut segment desynchronises the stream even when it ended on a
		// message boundary: the uncaptured bytes are gone.
		t.deleteStreamLocked(k)
	}
	if len(msgs) == 0 {
		return nil, false, OutcomeBuffered
	}
	return msgs, false, ""
}

func (t *Tracker) expireStreamsLocked(now time.Time) {
	for sk, old := range t.streams {
		if now.Sub(old.last) > 3*t.cfg.PendingTTL {
			t.deleteStreamLocked(sk)
		}
	}
}

func outcomeIfEmpty(msgs [][]byte, o Outcome) Outcome {
	if len(msgs) == 0 {
		return o
	}
	return ""
}

func (t *Tracker) queryLocked(rec Record, m []byte) Outcome {
	var p dnsmessage.Parser
	h, err := p.Start(m)
	if err != nil || h.Response || h.OpCode != 0 {
		t.st.Malformed++
		return OutcomeIgnoredQuery
	}
	q, err := p.Question()
	if err != nil {
		t.st.Malformed++
		return OutcomeIgnoredQuery
	}
	name, ok := normName(q.Name)
	if !ok || !rec.PeerKnown || rec.PeerPort != DNSPort {
		t.st.Malformed++
		return OutcomeIgnoredQuery
	}
	k := pendKey{proc: rec.Proc.key(), sock: rec.SockID, id: h.ID, qtype: q.Type, qname: name}
	if _, exists := t.pending[k]; !exists {
		if l := t.load[k.proc]; l != nil && l.pending >= t.cfg.MaxPendingPerProc {
			// Expire stale queries (at most once a second), then re-check.
			if rec.At.Sub(t.lastSweep) >= time.Second {
				t.lastSweep = rec.At
				t.sweepPendingLocked(rec.At)
			}
			if l := t.load[k.proc]; l != nil && l.pending >= t.cfg.MaxPendingPerProc {
				// This process alone is over its share: drop ITS new query
				// and invalidate only ITS attribution (not global loss).
				t.st.PendingProcOverflow++
				t.invalidateProcLocked(k.proc, rec.At)
				return OutcomeQuery
			}
		}
		if len(t.pending) >= t.cfg.MaxPending {
			t.sweepPendingLocked(rec.At)
			for len(t.pending) >= t.cfg.MaxPending {
				for victim := range t.pending {
					t.deletePendingLocked(victim)
					t.st.PendingEvicted++
					break
				}
			}
		}
		t.sockPending[sockKey{k.proc, k.sock}]++
		t.loadLocked(k.proc).pending++
	}
	t.pending[k] = pendVal{qclass: q.Class, peer: netip.AddrPortFrom(rec.Peer, rec.PeerPort), local: rec.LocalPort, proto: rec.Proto, at: rec.At}
	return OutcomeQuery
}

func (t *Tracker) answerLocked(rec Record, m []byte, truncated bool) (Resolution, Outcome) {
	var p dnsmessage.Parser
	h, err := p.Start(m)
	if err != nil || !h.Response || h.OpCode != 0 {
		t.st.Malformed++
		return Resolution{}, OutcomeMalformed
	}
	q, err := p.Question()
	if err != nil {
		t.st.Malformed++
		return Resolution{}, OutcomeMalformed
	}
	name, ok := normName(q.Name)
	if !ok {
		t.st.Malformed++
		return Resolution{}, OutcomeMalformed
	}
	sk := sockKey{rec.Proc.key(), rec.SockID}
	k := pendKey{proc: sk.proc, sock: rec.SockID, id: h.ID, qtype: q.Type, qname: name}
	pv, found := t.pending[k]
	if found && rec.At.Sub(pv.at) > t.cfg.PendingTTL {
		t.deletePendingLocked(k)
		t.st.PendingExpired++
		found = false
	}
	if !found {
		if t.sockPending[sk] > 0 {
			t.st.Mismatch++
			return Resolution{}, OutcomeMismatch
		}
		t.st.Unsolicited++
		return Resolution{}, OutcomeUnsolicited
	}
	if pv.qclass != q.Class || !rec.PeerKnown || rec.PeerPort != DNSPort || pv.proto != rec.Proto ||
		netip.AddrPortFrom(rec.Peer, rec.PeerPort) != pv.peer ||
		(pv.local != 0 && rec.LocalPort != 0 && pv.local != rec.LocalPort) {
		t.st.PeerMismatch++
		return Resolution{}, OutcomePeer
	}
	t.deletePendingLocked(k)
	if err := p.SkipAllQuestions(); err != nil {
		truncated = true
	}
	res := Resolution{
		Proc: rec.Proc, Comm: rec.Comm, QName: name, QType: typeName(q.Type), RCode: rcodeName(h.RCode),
		Resolver: pv.peer, At: rec.At,
	}
	cnames := map[string]string{}
	type addrRR struct {
		ip  netip.Addr
		ttl uint32
	}
	addrs := map[string][]addrRR{}
	ttls := map[string]uint32{}
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			truncated = true
			break
		}
		owner, ok := normName(ah.Name)
		if !ok || ah.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				truncated = true
				break
			}
			continue
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				truncated = true
				break
			}
			addrs[owner] = append(addrs[owner], addrRR{netip.AddrFrom4(r.A), ah.TTL})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				truncated = true
				break
			}
			addrs[owner] = append(addrs[owner], addrRR{netip.AddrFrom16(r.AAAA).Unmap(), ah.TTL})
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				truncated = true
				break
			}
			if target, ok := normName(r.CNAME); ok {
				if _, dup := cnames[owner]; !dup {
					cnames[owner] = target
					ttls[owner] = ah.TTL
				}
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				truncated = true
			}
		}
		if truncated {
			break
		}
	}
	// Follow the chain from the queried name; only on-chain records count.
	minTTL := uint32(0)
	haveTTL := false
	noteTTL := func(v uint32) {
		if !haveTTL || v < minTTL {
			minTTL, haveTTL = v, true
		}
	}
	cur := name
	seen := map[string]bool{}
	for hop := 0; hop < 16 && !seen[cur]; hop++ {
		seen[cur] = true
		if rrs := addrs[cur]; len(rrs) > 0 {
			set := map[netip.Addr]bool{}
			for _, r := range rrs {
				if !set[r.ip] && len(res.IPs) < t.cfg.MaxIPs {
					set[r.ip] = true
					res.IPs = append(res.IPs, r.ip)
				}
				noteTTL(r.ttl)
			}
			break
		}
		next, ok := cnames[cur]
		if !ok {
			break
		}
		noteTTL(ttls[cur])
		cur = next
	}
	res.Canonical = cur
	sort.Slice(res.IPs, func(i, j int) bool { return res.IPs[i].Less(res.IPs[j]) })
	ttl := time.Duration(minTTL) * time.Second
	if ttl > t.cfg.MaxTTL {
		ttl = t.cfg.MaxTTL
	}
	res.TTL, res.Retention, res.Truncated = ttl, t.HintRetention(ttl), truncated
	if truncated {
		t.st.TruncatedParsed++
	}
	t.st.Accepted++
	t.noteProcLocked(rec.Proc, rec.At)
	return res, OutcomeAccepted
}

// HintRetention is how long a name hint for an answer with this TTL stays
// valid: max(TTL+Grace, Horizon+HintMargin), so a hint cannot expire before
// the attribution window (Horizon) it supports ends.
func (t *Tracker) HintRetention(ttl time.Duration) time.Duration {
	r := ttl + t.cfg.Grace
	if floor := t.cfg.Horizon + t.cfg.HintMargin; r < floor {
		r = floor
	}
	return r
}

// InvalidateProc marks one process generation's attribution as lost for
// LossBlank (e.g. its name-hint quota overflowed). Other processes are not
// affected and the global loss signal is not raised.
func (t *Tracker) InvalidateProc(proc Process, at time.Time) {
	if proc.PID == 0 || proc.StartBootNS == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.invalidateProcLocked(proc.key(), at)
}

func (t *Tracker) makeRoomForProcLocked(at time.Time) {
	if len(t.procs) < t.cfg.MaxProcesses {
		return
	}
	for victim, st := range t.procs {
		if at.Sub(st.last) > t.cfg.Horizon && (st.lossAt.IsZero() || at.Sub(st.lossAt) >= t.cfg.LossBlank) {
			delete(t.procs, victim)
		}
	}
	for len(t.procs) >= t.cfg.MaxProcesses {
		for victim := range t.procs {
			delete(t.procs, victim) // conservative: the victim is only "not observed"
			t.st.ProcsEvicted++
			break
		}
	}
}

func (t *Tracker) noteProcLocked(proc Process, at time.Time) {
	k := proc.key()
	st, ok := t.procs[k]
	if !ok {
		t.makeRoomForProcLocked(at)
	}
	st.last = at
	t.procs[k] = st
}

// normName lower-cases and strips the trailing dot. Names with bytes outside
// the hostname alphabet (plus '_' and '*') are rejected.
func normName(n dnsmessage.Name) (string, bool) {
	s := strings.TrimSuffix(n.String(), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + ('a' - 'A')
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '*':
		default:
			return "", false
		}
	}
	return string(b), true
}

func typeName(t dnsmessage.Type) string {
	return strings.TrimPrefix(t.String(), "Type")
}

func rcodeName(r dnsmessage.RCode) string {
	return strings.TrimPrefix(r.String(), "RCode")
}
