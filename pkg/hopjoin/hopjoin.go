// Package hopjoin joins a php-fpm (FastCGI) request to the nginx-side inbound
// connection that caused it, using only facts the KERNEL observed on both ends
// (roadmap P2b-F, docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md §8.9).
//
// A join needs ALL of:
//
//  1. socket pair: a client-side capture {sk, peer} and the worker's
//     server-side read {sk, peer} describe one AF_UNIX connection
//     (client.sk == server.peer && client.peer == server.sk, same listener
//     inode). The ids are opaque kernel socket identities, only compared.
//  2. payload: the PARAMS content nginx WROTE hashes equal to the PARAMS content
//     the worker READ (hash + length). There is NO time window on this match: a
//     client capture stays pending for PendingTTL (default 60 s) because the
//     worker only reads when a pool child is free, so a saturated pool (exactly
//     during a flood) must not refuse everything. Only the pair+hash identify
//     the request; the accept-before-request / not-closed-before-request check
//     uses the CLIENT write time (when the web server wrote), never the read.
//  3. writer: the process that wrote the client capture must be a web server by
//     its kernel-observed canonical exe path (Config.ClientExes, exact match,
//     never basename/comm). Without this the join would only prove "the same
//     process accepted the TCP connection and wrote the unix capture": a
//     compromised www-data process can listen, accept its OWN connection and
//     forge PARAMS naming it. Refused writer_not_web_server.
//  4. edge connection: the REMOTE_ADDR/REMOTE_PORT in those PARAMS name an
//     inbound TCP connection that the KERNEL saw ACCEPTED by the SAME process
//     generation that wrote the client capture, and exactly one such connection
//     is a candidate.
//
// Anything else is a counted refusal, never a guess. A process other than the
// accepting one (a local attacker connecting to the FastCGI socket and forging
// PARAMS that name somebody else's connection) can never satisfy (3): the
// accept belongs to another process generation (counted forged_remote).
// X-Forwarded-For and every other HTTP_* header are never consulted.
//
// All tables are bounded and report their evictions. Time is the kernel's
// monotonic boot clock (event_boot_ns), so the package is deterministic and has
// no wall-clock dependency.
package hopjoin

import (
	"container/list"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/proctree"
)

const (
	// DefaultPendingTTL is how long a client capture stays joinable. It bounds
	// memory only; it is deliberately long (queue time behind a saturated
	// php-fpm pool is not an attack signal).
	DefaultPendingTTL uint64 = 60_000_000_000 // 60s
	// DefaultClosedRetain keeps a closed accepted connection joinable this long
	// (it only matters for ledger memory: a request cannot start after close).
	DefaultClosedRetain uint64 = 60_000_000_000
	DefaultMaxAccepts          = 65536
	DefaultMaxPending          = 4096
	DefaultMaxPerPair          = 8
	DefaultMaxIngress          = 16384
)

// Config bounds the tables. Zero values take the defaults.
type Config struct {
	PendingTTL uint64 // ns
	// ClientExes are the canonical exe paths accepted as the FastCGI client
	// (web server). Empty = no writer is accepted (every join is refused
	// writer_not_web_server): there is no implicit default here, the config
	// layer supplies one.
	ClientExes   []string
	ClosedRetain uint64 // ns
	MaxAccepts   int
	MaxPending   int
	MaxPerPair   int
	MaxIngress   int
}

// Refusal names why a join was not made.
type Refusal string

const (
	RefusedNone            Refusal = ""
	RefusedNoClientCapture Refusal = "no_client_capture"
	RefusedPairMismatch    Refusal = "pair_mismatch"
	RefusedHashMismatch    Refusal = "hash_mismatch"
	RefusedExpired         Refusal = "expired"
	RefusedNoRemoteTuple   Refusal = "no_remote_tuple"
	RefusedNoAccept        Refusal = "no_accept"
	RefusedAmbiguous       Refusal = "ambiguous"
	RefusedForgedRemote    Refusal = "forged_remote"
	// RefusedWriterNotWebServer: the process that wrote the client capture is
	// not an allowlisted web-server exe (or its exe is known but not listed).
	RefusedWriterNotWebServer Refusal = "writer_not_web_server"
	// RefusedWriterUnknown: no kernel-observed canonical exe for the writer.
	RefusedWriterUnknown Refusal = "writer_exe_unknown"
	// RefusedServerPort: PARAMS SERVER_PORT disagrees with the local port of the
	// accepted connection the join would name.
	RefusedServerPort Refusal = "server_port_mismatch"
)

// Capture is one FastCGI PARAMS capture over an AF_UNIX connection.
type Capture struct {
	Proc     proctree.ProcessIdentity // process generation that issued the syscall
	Sk, Peer uint64                   // opaque socket ids
	Ino      uint64                   // listener socket-file inode
	Dev      uint32                   // s_dev of the listener inode's superblock
	// WriterExe/WriterUID: client-side only. The writer's kernel-observed
	// canonical exe path ("" = unknown) and uid.
	WriterExe  string
	WriterUID  uint32
	Hash       string // hash of (clen, captured bytes)
	Clen       uint32
	RemoteAddr netip.Addr // client-side only; zero when absent/invalid
	RemotePort uint16
	ServerPort uint16
	BootNS     uint64 // kernel time of the event
}

// Accept is one kernel-observed inbound TCP accept.
type Accept struct {
	Proc      proctree.ProcessIdentity
	PeerAddr  netip.Addr
	PeerPort  uint16
	LocalPort uint16
	BootNS    uint64
}

// Ingress is the edge connection a request was joined to.
type Ingress struct {
	Addr      netip.Addr
	Port      uint16
	LocalPort uint16
	ConnID    string
	Proc      proctree.ProcessIdentity
	AcceptNS  uint64
	// WriterExe is the canonical exe of the web server that wrote the request.
	WriterExe string
}

// Decision is the outcome of JoinServer.
type Decision struct {
	Joined  bool
	Refusal Refusal
	// Joinable is true when a client-side capture existed on the socket pair
	// (the denominator of the headline ratio, whatever came of the rest).
	Joinable bool
	Ingress  Ingress
}

type peerKey struct {
	addr netip.Addr
	port uint16
}

type acceptRec struct {
	Accept
	id       string
	closedNS uint64
	el       *list.Element
}

type pendingRec struct {
	Capture
	el        *list.Element
	untrusted bool // writer not an allowlisted web server: can never join, evicted first
}

// Tracker holds the accept ledger, the pending client captures and counters.
type Tracker struct {
	cfg Config

	mu      sync.Mutex
	nowNS   uint64 // newest kernel time seen (logical clock)
	accepts map[acceptKey]*acceptRec
	byPeer  map[peerKey][]*acceptRec
	aOrder  *list.List // *acceptRec, front = oldest

	pending  map[uint64][]*pendingRec // client sk -> captures, oldest first
	pOrder   *list.List               // *pendingRec (allowlisted writers), front = oldest
	uOrder   *list.List               // *pendingRec (other writers: noise), front = oldest
	pendingN int
	clientOK map[string]bool // allowlisted writer exes

	seenMu sync.Mutex
	seen   map[uint64]*SeenUnix // listener inode -> traffic seen

	ingressMu     sync.Mutex
	ingressAnchor map[string]uint64 // conn id -> source anchor id
	ingressOrder  []string

	c counters
}

type acceptKey struct {
	proc      proctree.ProcessIdentity
	addr      netip.Addr
	port      uint16
	localPort uint16
}

type counters struct {
	phpTotal, phpUnix, phpTCP atomic.Uint64
	clientCaptures            atomic.Uint64
	joinable                  atomic.Uint64
	proven                    atomic.Uint64 // all three proofs held
	joinedAttached            atomic.Uint64

	refNoClient, refPair, refHash, refExpired   atomic.Uint64
	refNoRemote, refNoAccept, refAmb, refForged atomic.Uint64
	refWriter, refWriterUnknown, refServerPort  atomic.Uint64
	// clientNoise: captures that expired or were evicted without ever being
	// matched by a server read (body writes that look like BEGIN+PARAMS, forged
	// or abandoned requests).
	clientNoise atomic.Uint64

	acceptsSeen, acceptsClosed, acceptsEvicted, acceptsEvictedOpen atomic.Uint64
	pendingEvicted, pendingPairEvicted, pendingExpired             atomic.Uint64
	ingressMinted, ingressEvicted                                  atomic.Uint64

	dbQueries, dbJoined                         atomic.Uint64
	dbServerEvents, dbServerJoined              atomic.Uint64
	dbRefNoConnect, dbRefNotWorker, dbRefNoReq  atomic.Uint64
	dbRefAddr, dbRefNoProc, dbRefAmbiguous      atomic.Uint64
	dbRefClientNoRequest                        atomic.Uint64
	dbRefRowClosed, dbRefRowNewer, dbRefRowTime atomic.Uint64
}

// New builds a Tracker.
func New(cfg Config) *Tracker {
	if cfg.PendingTTL == 0 {
		cfg.PendingTTL = DefaultPendingTTL
	}
	if cfg.ClosedRetain == 0 {
		cfg.ClosedRetain = DefaultClosedRetain
	}
	if cfg.MaxAccepts <= 0 {
		cfg.MaxAccepts = DefaultMaxAccepts
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = DefaultMaxPending
	}
	if cfg.MaxPerPair <= 0 {
		cfg.MaxPerPair = DefaultMaxPerPair
	}
	if cfg.MaxIngress <= 0 {
		cfg.MaxIngress = DefaultMaxIngress
	}
	ok := map[string]bool{}
	for _, e := range cfg.ClientExes {
		if validExe(e) {
			ok[e] = true
		}
	}
	return &Tracker{
		cfg:           cfg,
		uOrder:        list.New(),
		clientOK:      ok,
		accepts:       map[acceptKey]*acceptRec{},
		byPeer:        map[peerKey][]*acceptRec{},
		aOrder:        list.New(),
		pending:       map[uint64][]*pendingRec{},
		pOrder:        list.New(),
		ingressAnchor: map[string]uint64{},
	}
}

// validExe: an absolute, already-clean path (what a kernel exec record carries
// for a canonical exe). Anything else can never match the allowlist.
func validExe(p string) bool {
	return p != "" && p[0] == '/' && path.Clean(p) == p
}

func (t *Tracker) tick(ns uint64) {
	if ns > t.nowNS {
		t.nowNS = ns
	}
}

// ConnID is the stable id of an accepted connection: the accepting process
// generation plus the kernel time of the accept.
func ConnID(p proctree.ProcessIdentity, acceptNS uint64) string {
	return "i" + strconv.FormatUint(uint64(p.PID), 10) + "." +
		strconv.FormatUint(p.StartBootNS, 36) + "." + strconv.FormatUint(acceptNS, 36)
}

// ---------------------------------------------------------------- accept ledger

// OnAccept records a kernel-observed inbound TCP accept.
func (t *Tracker) OnAccept(a Accept) {
	if !a.PeerAddr.IsValid() || a.PeerPort == 0 || !a.Proc.Valid() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tick(a.BootNS)
	t.c.acceptsSeen.Add(1)
	k := acceptKey{a.Proc, a.PeerAddr, a.PeerPort, a.LocalPort}
	if old := t.accepts[k]; old != nil {
		t.removeAcceptLocked(old) // a re-accepted tuple replaces its predecessor
	}
	r := &acceptRec{Accept: a, id: ConnID(a.Proc, a.BootNS)}
	r.el = t.aOrder.PushBack(r)
	t.accepts[k] = r
	pk := peerKey{a.PeerAddr, a.PeerPort}
	t.byPeer[pk] = append(t.byPeer[pk], r)
	for len(t.accepts) > t.cfg.MaxAccepts {
		front := t.aOrder.Front()
		if front == nil {
			break
		}
		v := front.Value.(*acceptRec)
		t.c.acceptsEvicted.Add(1)
		if v.closedNS == 0 {
			t.c.acceptsEvictedOpen.Add(1) // a live connection lost: a later join would be no_accept
		}
		t.removeAcceptLocked(v)
	}
	t.sweepAcceptsLocked()
}

func (t *Tracker) removeAcceptLocked(r *acceptRec) {
	delete(t.accepts, acceptKey{r.Proc, r.PeerAddr, r.PeerPort, r.LocalPort})
	if r.el != nil {
		t.aOrder.Remove(r.el)
		r.el = nil
	}
	pk := peerKey{r.PeerAddr, r.PeerPort}
	l := t.byPeer[pk]
	for i, x := range l {
		if x == r {
			l = append(l[:i], l[i+1:]...)
			break
		}
	}
	if len(l) == 0 {
		delete(t.byPeer, pk)
	} else {
		t.byPeer[pk] = l
	}
}

// sweepAcceptsLocked drops closed connections past the retention (oldest first,
// bounded work per call).
func (t *Tracker) sweepAcceptsLocked() {
	for i := 0; i < 8; i++ {
		front := t.aOrder.Front()
		if front == nil {
			return
		}
		v := front.Value.(*acceptRec)
		if v.closedNS == 0 || t.nowNS < v.closedNS+t.cfg.ClosedRetain {
			return
		}
		t.removeAcceptLocked(v)
	}
}

// OnClose marks the accepted connection closed (it stays for ClosedRetain so a
// late-processed request is still joinable; a request cannot START after the
// close, which the join checks).
func (t *Tracker) OnClose(proc proctree.ProcessIdentity, peer netip.Addr, peerPort, localPort uint16, bootNS uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tick(bootNS)
	if r := t.accepts[acceptKey{proc, peer, peerPort, localPort}]; r != nil && r.closedNS == 0 {
		r.closedNS = bootNS
		t.c.acceptsClosed.Add(1)
	}
}

// ------------------------------------------------------------ client captures

// OnClient records a client-side capture (a process wrote BEGIN+PARAMS to a
// socket whose peer is the FastCGI listener). Captures from writers that are
// not allowlisted web servers are kept (so the join can name the refusal) but
// in a separate, smaller, evicted-first queue: they can never join, so they must
// not push out a genuine capture.
func (t *Tracker) OnClient(c Capture) {
	if c.Sk == 0 || c.Peer == 0 || c.Hash == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tick(c.BootNS)
	t.c.clientCaptures.Add(1)
	t.expirePendingLocked()
	l := t.pending[c.Sk]
	for len(l) >= t.cfg.MaxPerPair {
		t.removePendingLocked(l[0])
		t.c.pendingPairEvicted.Add(1)
		t.c.clientNoise.Add(1)
		l = t.pending[c.Sk]
	}
	r := &pendingRec{Capture: c}
	r.untrusted = c.WriterExe == "" || !t.clientOK[c.WriterExe]
	if r.untrusted {
		r.el = t.uOrder.PushBack(r)
	} else {
		r.el = t.pOrder.PushBack(r)
	}
	t.pending[c.Sk] = append(t.pending[c.Sk], r)
	t.pendingN++
	// noise gets at most a quarter of the table
	maxNoise := t.cfg.MaxPending / 4
	if maxNoise < 1 {
		maxNoise = 1
	}
	for t.uOrder.Len() > maxNoise {
		t.removePendingLocked(t.uOrder.Front().Value.(*pendingRec))
		t.c.pendingEvicted.Add(1)
		t.c.clientNoise.Add(1)
	}
	for t.pendingN > t.cfg.MaxPending {
		front := t.uOrder.Front() // never-joinable noise first, then the oldest genuine
		if front == nil {
			front = t.pOrder.Front()
		}
		if front == nil {
			break
		}
		t.removePendingLocked(front.Value.(*pendingRec))
		t.c.pendingEvicted.Add(1)
		t.c.clientNoise.Add(1)
	}
}

func (t *Tracker) removePendingLocked(r *pendingRec) {
	if r.el != nil {
		if r.untrusted {
			t.uOrder.Remove(r.el)
		} else {
			t.pOrder.Remove(r.el)
		}
		r.el = nil
	}
	l := t.pending[r.Sk]
	for i, x := range l {
		if x == r {
			l = append(l[:i], l[i+1:]...)
			break
		}
	}
	if len(l) == 0 {
		delete(t.pending, r.Sk)
	} else {
		t.pending[r.Sk] = l
	}
	t.pendingN--
}

// expirePendingLocked drops captures older than PendingTTL, oldest first (a
// bounded amount of work per call). It runs on OnClient only, NOT on JoinServer:
// a server read that arrives after the TTL but before the sweep reaches the
// capture is refused `expired` (visible), never silently `no_client_capture`.
// An expired capture was never matched: counted as client_capture_noise.
func (t *Tracker) expirePendingLocked() {
	for _, q := range []*list.List{t.uOrder, t.pOrder} {
		for i := 0; i < 16; i++ {
			front := q.Front()
			if front == nil {
				break
			}
			v := front.Value.(*pendingRec)
			if t.nowNS < v.BootNS+t.cfg.PendingTTL {
				break
			}
			t.removePendingLocked(v)
			t.c.pendingExpired.Add(1)
			t.c.clientNoise.Add(1)
		}
	}
}

// ------------------------------------------------------------------- the join

// JoinServer decides the join of a worker-side PARAMS capture. On success the
// matching client capture is consumed. It never guesses: every refusal is
// counted by reason.
func (t *Tracker) JoinServer(s Capture) Decision {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tick(s.BootNS)
	refuse := func(r Refusal, joinable bool) Decision {
		switch r {
		case RefusedNoClientCapture:
			t.c.refNoClient.Add(1)
		case RefusedPairMismatch:
			t.c.refPair.Add(1)
		case RefusedHashMismatch:
			t.c.refHash.Add(1)
		case RefusedExpired:
			t.c.refExpired.Add(1)
		case RefusedNoRemoteTuple:
			t.c.refNoRemote.Add(1)
		case RefusedNoAccept:
			t.c.refNoAccept.Add(1)
		case RefusedAmbiguous:
			t.c.refAmb.Add(1)
		case RefusedForgedRemote:
			t.c.refForged.Add(1)
		case RefusedWriterNotWebServer:
			t.c.refWriter.Add(1)
		case RefusedWriterUnknown:
			t.c.refWriterUnknown.Add(1)
		case RefusedServerPort:
			t.c.refServerPort.Add(1)
		}
		return Decision{Refusal: r, Joinable: joinable}
	}
	if s.Peer == 0 || s.Sk == 0 {
		return refuse(RefusedNoClientCapture, false)
	}
	// (1) socket pair: client.sk == server.peer && client.peer == server.sk, same
	// listener (inode AND device).
	cands := t.pending[s.Peer]
	if len(cands) == 0 {
		return refuse(RefusedNoClientCapture, false)
	}
	var pair []*pendingRec
	for _, c := range cands {
		if c.Peer == s.Sk && c.Ino == s.Ino && c.Dev == s.Dev {
			pair = append(pair, c)
		}
	}
	if len(pair) == 0 {
		return refuse(RefusedPairMismatch, false)
	}
	t.c.joinable.Add(1)
	// (2) payload. No window: the pair+hash identify the request. A client write
	// after the server read is causally impossible, so such a candidate is no
	// match; one older than the TTL is `expired`.
	var match *pendingRec
	expired := false
	for _, c := range pair { // oldest first
		if c.Hash != s.Hash || c.Clen != s.Clen || c.BootNS > s.BootNS {
			continue
		}
		if s.BootNS-c.BootNS > t.cfg.PendingTTL {
			expired = true
			continue
		}
		match = c
		break
	}
	if match == nil {
		if expired {
			return refuse(RefusedExpired, true)
		}
		return refuse(RefusedHashMismatch, true)
	}
	// Consumed even if a later proof refuses: the capture belongs to this read.
	t.removePendingLocked(match)
	// (3) the writer must be a web server (kernel-observed canonical exe).
	if match.WriterExe == "" {
		return refuse(RefusedWriterUnknown, true)
	}
	if !t.clientOK[match.WriterExe] {
		return refuse(RefusedWriterNotWebServer, true)
	}
	// (4) edge connection owned by the process that wrote the client capture.
	if !match.RemoteAddr.IsValid() || match.RemotePort == 0 {
		return refuse(RefusedNoRemoteTuple, true)
	}
	all := t.byPeer[peerKey{match.RemoteAddr, match.RemotePort}]
	var mine []*acceptRec
	for _, a := range all {
		if a.Proc != match.Proc || a.BootNS > match.BootNS {
			continue
		}
		if a.closedNS != 0 && a.closedNS < match.BootNS {
			continue // closed before the request was written: a stale reuse of the port
		}
		mine = append(mine, a)
	}
	if len(mine) == 0 {
		for _, a := range all {
			if a.Proc != match.Proc && (a.closedNS == 0 || a.closedNS >= match.BootNS) {
				return refuse(RefusedForgedRemote, true) // somebody ELSE's live connection
			}
		}
		return refuse(RefusedNoAccept, true)
	}
	if match.ServerPort != 0 { // where observable: the accepted socket's local port IS SERVER_PORT
		var f []*acceptRec
		for _, a := range mine {
			if a.LocalPort == match.ServerPort {
				f = append(f, a)
			}
		}
		if len(f) == 0 {
			return refuse(RefusedServerPort, true)
		}
		mine = f
	}
	if len(mine) > 1 { // prefer the still-open connections
		var open []*acceptRec
		for _, a := range mine {
			if a.closedNS == 0 {
				open = append(open, a)
			}
		}
		if len(open) > 0 {
			mine = open
		}
	}
	if len(mine) != 1 {
		return refuse(RefusedAmbiguous, true)
	}
	a := mine[0]
	t.c.proven.Add(1)
	return Decision{Joined: true, Joinable: true, Ingress: Ingress{
		Addr: a.PeerAddr, Port: a.PeerPort, LocalPort: a.LocalPort, ConnID: a.id, Proc: a.Proc, AcceptNS: a.BootNS,
		WriterExe: match.WriterExe,
	}}
}

// ------------------------------------------------------------ ingress anchors

// IngressAnchor returns the cached source anchor of an edge connection.
func (t *Tracker) IngressAnchor(connID string) (uint64, bool) {
	t.ingressMu.Lock()
	defer t.ingressMu.Unlock()
	id, ok := t.ingressAnchor[connID]
	return id, ok
}

// PutIngressAnchor caches the anchor minted for an edge connection (bounded).
func (t *Tracker) PutIngressAnchor(connID string, id uint64) {
	t.ingressMu.Lock()
	defer t.ingressMu.Unlock()
	if _, ok := t.ingressAnchor[connID]; !ok {
		if len(t.ingressOrder) >= t.cfg.MaxIngress {
			delete(t.ingressAnchor, t.ingressOrder[0])
			t.ingressOrder = t.ingressOrder[1:]
			t.c.ingressEvicted.Add(1)
		}
		t.ingressOrder = append(t.ingressOrder, connID)
		t.c.ingressMinted.Add(1)
	}
	t.ingressAnchor[connID] = id
}

// ------------------------------------------------------------------- counters

// NoteRequest counts a worker-side FastCGI request start (unix or tcp).
func (t *Tracker) NoteRequest(unix bool) {
	t.c.phpTotal.Add(1)
	if unix {
		t.c.phpUnix.Add(1)
	} else {
		t.c.phpTCP.Add(1)
	}
}

// SeenUnix is the FastCGI traffic observed per armed listener inode.
type SeenUnix struct {
	Ino    uint64 `json:"ino"`
	Server uint64 `json:"server_params_events"`
	Client uint64 `json:"client_captures"`
}

const maxSeenInodes = 512

// NoteUnixSeen counts a unix FastCGI capture against its listener inode
// (bounded; proves per path that the capture is bound AND seeing traffic).
func (t *Tracker) NoteUnixSeen(ino uint64, server bool) {
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	if t.seen == nil {
		t.seen = map[uint64]*SeenUnix{}
	}
	e := t.seen[ino]
	if e == nil {
		if len(t.seen) >= maxSeenInodes {
			return
		}
		e = &SeenUnix{Ino: ino}
		t.seen[ino] = e
	}
	if server {
		e.Server++
	} else {
		e.Client++
	}
}

// UnixSeen returns the per-inode traffic counters, ordered by inode.
func (t *Tracker) UnixSeen() []SeenUnix {
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	out := make([]SeenUnix, 0, len(t.seen))
	for _, e := range t.seen {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ino < out[j].Ino })
	return out
}

// NoteJoinedAttached counts a request that carries its edge connection (the
// join held AND the request root was attached).
func (t *Tracker) NoteJoinedAttached() { t.c.joinedAttached.Add(1) }

// DB hop counters (see pkg/pipeline/hopdb.go).
func (t *Tracker) NoteDBQuery(joined bool) {
	t.c.dbQueries.Add(1)
	if joined {
		t.c.dbJoined.Add(1)
	} else {
		t.c.dbRefClientNoRequest.Add(1)
	}
}

// DBRefusal names a mysqld-side join refusal.
type DBRefusal string

const (
	DBNoConnectRow DBRefusal = "no_connect_row"
	DBAddrMismatch DBRefusal = "addr_mismatch"
	DBNotWorker    DBRefusal = "client_not_worker"
	DBNoRequest    DBRefusal = "no_request"
	DBNoProc       DBRefusal = "client_unproven"
	DBAmbiguous    DBRefusal = "ambiguous_client"
	// DBRowClosed: the client's connect row is already closed/terminal, so it is
	// a previous connection that used the same 4-tuple (ephemeral-port reuse).
	DBRowClosed DBRefusal = "row_closed"
	// DBRowNewer: the connect row was first seen AFTER the server event, i.e. it
	// belongs to a LATER connection on the same 4-tuple.
	DBRowNewer DBRefusal = "row_newer_than_event"
	// DBRowTimeUnknown: the row carries no kernel open time, so it cannot be
	// ordered against the server event.
	DBRowTimeUnknown DBRefusal = "row_time_unknown"
)

// NoteDBServer counts a server-side DB event and its join outcome.
func (t *Tracker) NoteDBServer(joined bool, r DBRefusal) {
	t.c.dbServerEvents.Add(1)
	if joined {
		t.c.dbServerJoined.Add(1)
		return
	}
	switch r {
	case DBNoConnectRow:
		t.c.dbRefNoConnect.Add(1)
	case DBAddrMismatch:
		t.c.dbRefAddr.Add(1)
	case DBNotWorker:
		t.c.dbRefNotWorker.Add(1)
	case DBNoRequest:
		t.c.dbRefNoReq.Add(1)
	case DBNoProc:
		t.c.dbRefNoProc.Add(1)
	case DBAmbiguous:
		t.c.dbRefAmbiguous.Add(1)
	case DBRowClosed:
		t.c.dbRefRowClosed.Add(1)
	case DBRowNewer:
		t.c.dbRefRowNewer.Add(1)
	case DBRowTimeUnknown:
		t.c.dbRefRowTime.Add(1)
	}
}

// Stats is the report served as "hop.stats".
//
// HEADLINE: JoinedRatioOfAllRequests = joined / php_requests_total. Every php
// request (unix AND tcp, joinable or not) is in the denominator, so a TCP
// FastCGI deployment, requests that bypassed nginx and requests whose client
// capture was lost all lower it. The other ratios are conditional views and
// must be read with their stated denominator.
type Stats struct {
	PHPRequestsTotal uint64 `json:"php_requests_total"`
	PHPRequestsUnix  uint64 `json:"php_requests_unix"`
	PHPRequestsTCP   uint64 `json:"php_requests_tcp"`
	ClientCaptures   uint64 `json:"client_captures"`
	// Joinable: server PARAMS reads for which a client (web-server-side)
	// capture existed on the same socket pair. Excludes no_client_capture and
	// pair_mismatch, so a ratio over it is CONDITIONAL on a capture existing.
	Joinable       uint64 `json:"joinable_requests"`
	JoinedToEdge   uint64 `json:"joined_to_edge_conn"`
	JoinProofsHeld uint64 `json:"join_proofs_held"`
	Refused        struct {
		NoClientCapture    uint64 `json:"no_client_capture"`
		PairMismatch       uint64 `json:"pair_mismatch"`
		HashMismatch       uint64 `json:"hash_mismatch"`
		NoAccept           uint64 `json:"no_accept"`
		Ambiguous          uint64 `json:"ambiguous"`
		Expired            uint64 `json:"expired"`
		ForgedRemote       uint64 `json:"forged_remote"`
		NoRemoteTuple      uint64 `json:"no_remote_tuple"`
		WriterNotWebServer uint64 `json:"writer_not_web_server"`
		WriterExeUnknown   uint64 `json:"writer_exe_unknown"`
		ServerPortMismatch uint64 `json:"server_port_mismatch"`
	} `json:"refused"`
	// JoinedRatioOfAllRequests = joined / php_requests_total (the honest
	// headline). JoinedRatioOfUnix = joined / unix requests. TCPShare = tcp /
	// total (TCP FastCGI is never joined). UnixNoClientCaptureRate = unix
	// requests with no client capture on their socket pair / unix requests.
	// JoinedRatioOfJoinable = joined / joinable (conditional, see Joinable).
	JoinedRatioOfAll           float64 `json:"joined_ratio_of_all_requests"`
	JoinedRatioOfAllDef        bool    `json:"joined_ratio_of_all_requests_defined"`
	JoinedRatioOfUnix          float64 `json:"joined_ratio_of_unix_requests"`
	JoinedRatioOfUnixDef       bool    `json:"joined_ratio_of_unix_requests_defined"`
	TCPShare                   float64 `json:"tcp_share"`
	TCPShareDef                bool    `json:"tcp_share_defined"`
	UnixNoClientCaptureRate    float64 `json:"unix_no_client_capture_rate"`
	UnixNoClientCaptureRateDef bool    `json:"unix_no_client_capture_rate_defined"`
	JoinedRatioOfJoinable      float64 `json:"joined_ratio_of_joinable"`
	JoinedRatioOfJoinableDef   bool    `json:"joined_ratio_of_joinable_defined"`

	Tables struct {
		AcceptsLive        int    `json:"accepts_live"`
		AcceptsSeen        uint64 `json:"accepts_seen"`
		AcceptsClosed      uint64 `json:"accepts_closed"`
		AcceptsEvicted     uint64 `json:"accepts_evicted"`
		AcceptsEvictedOpen uint64 `json:"accepts_evicted_open"`
		PendingNow         int    `json:"pending_client_captures"`
		PendingNoiseNow    int    `json:"pending_noise_captures"`
		PendingEvicted     uint64 `json:"pending_evicted"`
		PendingPairEvicted uint64 `json:"pending_per_pair_evicted"`
		PendingExpired     uint64 `json:"pending_expired"`
		// ClientCaptureNoise: captures that expired or were evicted without a
		// matching server read (see Tracker.OnClient).
		ClientCaptureNoise   uint64 `json:"client_capture_noise"`
		IngressAnchorsMinted uint64 `json:"ingress_anchors_minted"`
		IngressEvicted       uint64 `json:"ingress_anchors_evicted"`
	} `json:"tables"`

	DB struct {
		QueriesTotal      uint64 `json:"db_queries_total"`
		JoinedToClientReq uint64 `json:"db_joined_to_client_request"`
		ServerEventsTotal uint64 `json:"db_server_events_total"`
		ServerJoined      uint64 `json:"db_server_joined_to_client_request"`
		Refused           struct {
			ClientNoRequest uint64 `json:"client_query_without_request"`
			NoConnectRow    uint64 `json:"no_connect_row"`
			AddrMismatch    uint64 `json:"addr_mismatch"`
			ClientNotWorker uint64 `json:"client_not_worker"`
			NoRequest       uint64 `json:"no_request"`
			ClientUnproven  uint64 `json:"client_unproven"`
			Ambiguous       uint64 `json:"ambiguous_client"`
			RowClosed       uint64 `json:"row_closed"`
			RowNewer        uint64 `json:"row_newer_than_event"`
			RowTimeUnknown  uint64 `json:"row_time_unknown"`
		} `json:"refused"`
	} `json:"db"`
}

// Stats returns a counter snapshot.
func (t *Tracker) Stats() Stats {
	var s Stats
	c := &t.c
	s.PHPRequestsTotal, s.PHPRequestsUnix, s.PHPRequestsTCP = c.phpTotal.Load(), c.phpUnix.Load(), c.phpTCP.Load()
	s.ClientCaptures = c.clientCaptures.Load()
	s.Joinable = c.joinable.Load()
	s.JoinedToEdge = c.joinedAttached.Load()
	s.JoinProofsHeld = c.proven.Load()
	s.Refused.NoClientCapture, s.Refused.PairMismatch = c.refNoClient.Load(), c.refPair.Load()
	s.Refused.HashMismatch, s.Refused.NoAccept = c.refHash.Load(), c.refNoAccept.Load()
	s.Refused.Ambiguous, s.Refused.Expired = c.refAmb.Load(), c.refExpired.Load()
	s.Refused.ForgedRemote, s.Refused.NoRemoteTuple = c.refForged.Load(), c.refNoRemote.Load()
	s.Refused.WriterNotWebServer, s.Refused.WriterExeUnknown, s.Refused.ServerPortMismatch = c.refWriter.Load(), c.refWriterUnknown.Load(), c.refServerPort.Load()
	if s.PHPRequestsTotal > 0 {
		s.JoinedRatioOfAll, s.JoinedRatioOfAllDef = float64(s.JoinedToEdge)/float64(s.PHPRequestsTotal), true
		s.TCPShare, s.TCPShareDef = float64(s.PHPRequestsTCP)/float64(s.PHPRequestsTotal), true
	}
	if s.PHPRequestsUnix > 0 {
		s.UnixNoClientCaptureRate, s.UnixNoClientCaptureRateDef = float64(s.Refused.NoClientCapture)/float64(s.PHPRequestsUnix), true
	}
	if s.Joinable > 0 {
		s.JoinedRatioOfJoinable, s.JoinedRatioOfJoinableDef = float64(s.JoinedToEdge)/float64(s.Joinable), true
	}
	if s.PHPRequestsUnix > 0 {
		s.JoinedRatioOfUnix, s.JoinedRatioOfUnixDef = float64(s.JoinedToEdge)/float64(s.PHPRequestsUnix), true
	}
	t.mu.Lock()
	s.Tables.AcceptsLive = len(t.accepts)
	s.Tables.PendingNow = t.pendingN
	s.Tables.PendingNoiseNow = t.uOrder.Len()
	t.mu.Unlock()
	s.Tables.AcceptsSeen, s.Tables.AcceptsClosed = c.acceptsSeen.Load(), c.acceptsClosed.Load()
	s.Tables.AcceptsEvicted, s.Tables.AcceptsEvictedOpen = c.acceptsEvicted.Load(), c.acceptsEvictedOpen.Load()
	s.Tables.PendingEvicted, s.Tables.PendingPairEvicted, s.Tables.PendingExpired = c.pendingEvicted.Load(), c.pendingPairEvicted.Load(), c.pendingExpired.Load()
	s.Tables.ClientCaptureNoise = c.clientNoise.Load()
	s.Tables.IngressAnchorsMinted, s.Tables.IngressEvicted = c.ingressMinted.Load(), c.ingressEvicted.Load()
	s.DB.QueriesTotal, s.DB.JoinedToClientReq = c.dbQueries.Load(), c.dbJoined.Load()
	s.DB.ServerEventsTotal, s.DB.ServerJoined = c.dbServerEvents.Load(), c.dbServerJoined.Load()
	s.DB.Refused.ClientNoRequest = c.dbRefClientNoRequest.Load()
	s.DB.Refused.NoConnectRow, s.DB.Refused.AddrMismatch = c.dbRefNoConnect.Load(), c.dbRefAddr.Load()
	s.DB.Refused.ClientNotWorker, s.DB.Refused.NoRequest = c.dbRefNotWorker.Load(), c.dbRefNoReq.Load()
	s.DB.Refused.ClientUnproven, s.DB.Refused.Ambiguous = c.dbRefNoProc.Load(), c.dbRefAmbiguous.Load()
	s.DB.Refused.RowClosed, s.DB.Refused.RowNewer, s.DB.Refused.RowTimeUnknown = c.dbRefRowClosed.Load(), c.dbRefRowNewer.Load(), c.dbRefRowTime.Load()
	return s
}
