// Package requestscope is the per-worker request state machine behind
// per-request chains (roadmap P2b-E, docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_
// 2026-11-29.md section 8.1 row E).
//
// A serial pool worker (php-fpm, mod_php/prefork, gunicorn sync) serves ONE
// request at a time. The tracker follows, per worker PROCESS GENERATION (kernel
// identity: boot id + pid + start time), the kernel-observed FastCGI boundary
// markers in ring order:
//
//	fcgi BEGIN_REQUEST (worker recv)  -> a request is being opened
//	fcgi PARAMS content (worker recv) -> request identity; THE request start
//	fcgi END_REQUEST    (worker send) -> the response is complete
//	net_close of the FastCGI socket   -> the connection (and any request) ended
//	worker exit                       -> state dropped
//
// and decides, for each PARAMS event, whether it opens a NEW request (the
// worker's current request root is REPLACED, never accumulated), continues the
// previous one, or is ambiguous (a second BEGIN with a different requestId
// arrived before the previous request ended: multiplexing). It never guesses:
// an ambiguous interval attributes nothing.
//
// The package is pure state + counters. Minting roots and attaching them to the
// process tree is done by the pipeline (it needs the SourceMinter and
// ProcTree); this package only keeps the authoritative per-worker/per-root
// bookkeeping, so it is unit-testable without a pipeline.
//
// Marker integrity (defence in depth; the kernel frames the FastCGI stream so
// body bytes never become markers, see sensors/ebpf/progs/all.bpf.c): a BEGIN
// that arrives while the worker's current request is still open is SUSPECT
// (forged or multiplexed): the current request is demoted to tail but its root
// is NOT removed (an attacker's forged BEGIN must not blind the worker); an
// identity-bearing PARAMS that follows a different-id suspect BEGIN makes the
// interval ambiguous, and any END/close/next valid BEGIN ends that ambiguity
// (serial php-fpm does not multiplex), so a forged id never survives across
// requests. A forged END only demotes to tail and is counted (end_suspect).
// A worker whose markers come from more than one thread is non_serial_worker:
// it is ambiguous for life (per-process roots cannot be right for two
// concurrent connections).
//
// Request lifetime (documented contract):
//
//	start  = the PARAMS event of that request on that worker generation
//	end    = END_REQUEST send, or the FastCGI socket close, or the next request on
//	         the worker (which REPLACES the root)
//	events after end and before the next BEGIN keep the previous request's
//	root and are labelled phase=request_tail; a BEGIN detaches it (effects
//	between BEGIN and PARAMS are unrooted, counted begin_without_params when the
//	PARAMS never arrives); they are never attributed to the next request. A child spawned during request N keeps N's root for life (a
//	snapshot taken at spawn), even while the worker serves N+1.
package requestscope

import (
	"container/list"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/fastcgi"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/proctree"
)

const (
	// DefaultMaxWorkers bounds tracked worker generations. Past it the oldest
	// quiescent worker is evicted (counted); an evicted worker simply restarts
	// as "no request yet" and is never attributed from stale state.
	DefaultMaxWorkers = 4096
	// DefaultMaxRoots bounds the per-root record table (phase/tail and route
	// lookups for children that outlive their request).
	DefaultMaxRoots = 131072
	historyLen      = 8
	maxRouteLen     = 128
	// DefaultOldTail: a descendant of a request that ended longer ago than this
	// is a daemonized leftover, not a request effect (request_tail_descendant_old).
	DefaultOldTail = 15 * time.Minute
	// rootInUseWindow: a root evicted though touched this recently was in use.
	rootInUseWindow = 5 * time.Minute
)

// WorkerRef names one worker process generation.
type WorkerRef struct {
	ID       proctree.ProcessIdentity
	CGroupID uint64
}

// RootRec is the record of one minted request root.
type RootRec struct {
	Root     lineage.LineageID
	Worker   proctree.ProcessIdentity
	RID      string
	Route    string // URI path without query string
	Method   string
	StartNS  uint64 // kernel time of the PARAMS event
	Ended    bool
	EndedAt  time.Time         // when the request ended (zero while open)
	UnitRoot lineage.LineageID // the launcher (unit) root the request root replaced; 0 if none
	// Ingress is the edge connection this request was JOINED to from kernel
	// facts on both ends (P2b-F); zero = not joined. Read-only context.
	Ingress Ingress
}

// Ingress names the nginx-accepted client connection that caused a request.
type Ingress struct {
	Valid  bool
	IP     string
	Port   uint16
	ConnID string
	Anchor lineage.LineageID // the ingress (connection) source anchor; the request anchor's parent
	// WriterExe is the canonical exe of the web server that wrote the request.
	WriterExe string
}

type outKey struct {
	tid uint32
	id  uint16
}

type worker struct {
	ref          WorkerRef
	seq          uint64
	cur          *RootRec
	hist         [historyLen]*RootRec
	histN        int
	pending      *RootRec // the request whose PARAMS just opened it, until Commit/NoRoot
	outstanding  map[outKey]struct{}
	beginSeen    bool
	paramsOpen   bool // a BEGIN was seen and its PARAMS has not arrived yet
	ambiguous    bool // overlap interval open: nothing is attributed
	suspectBegin bool // a BEGIN arrived while a request was open (forged or multiplexed)
	ambParams    bool // a PARAMS was seen during the current ambiguity interval
	nonSerial    bool // markers came from >1 thread: ambiguous for life
	firstTID     uint32
	tainted      bool
	unitRoot     lineage.LineageID // the launcher root this worker's requests replaced
	lastTouchSeq uint64
}

type rootEntry struct {
	rec      *RootRec
	lastSeen time.Time
}

// Counters are the cheap atomics behind request.stats.
type counters struct {
	requestsSeen             atomic.Uint64
	requestsAttached         atomic.Uint64
	attachNoNode             atomic.Uint64
	attachConflict           atomic.Uint64
	attachNoHost             atomic.Uint64
	attachMintFailed         atomic.Uint64
	attachReplaced           atomic.Uint64
	begins                   atomic.Uint64
	ends                     atomic.Uint64
	closes                   atomic.Uint64
	overlaps                 atomic.Uint64
	ambiguousRequests        atomic.Uint64
	beginWithoutEnd          atomic.Uint64
	paramsWithoutBegin       atomic.Uint64
	paramsContinuation       atomic.Uint64
	workerEventsTotal        atomic.Uint64
	withRequestRoot          atomic.Uint64
	requestTail              atomic.Uint64
	beginSuspectOverlap      atomic.Uint64
	endSuspect               atomic.Uint64
	overlapExpired           atomic.Uint64
	nonSerialWorker          atomic.Uint64
	beginWithoutParams       atomic.Uint64
	workerTainted            atomic.Uint64
	rootsEvictedInUse        atomic.Uint64
	requestTailDescOld       atomic.Uint64
	paramsTruncated          atomic.Uint64
	ambiguousEvents          atomic.Uint64
	unattributedWorkerEvents atomic.Uint64
	unrootedInRequestScope   atomic.Uint64
	causalSetAmbiguous       atomic.Uint64
	wrongRequestRejected     atomic.Uint64
	spawnFixups              atomic.Uint64
	spawnRootRemoved         atomic.Uint64
	workersEvicted           atomic.Uint64
	rootsEvicted             atomic.Uint64
	nginxIDsStamped          atomic.Uint64
}

// Tracker is the per-worker request state. Safe for concurrent use.
type Tracker struct {
	mu         sync.Mutex
	maxWorkers int
	maxRoots   int
	workers    map[proctree.ProcessIdentity]*worker
	cgroups    map[uint64]int                      // cgroup id -> tracked worker count
	roots      map[lineage.LineageID]*list.Element // value: *rootEntry
	rootLRU    *list.List                          // front = most recently active
	oldTail    time.Duration
	now        func() time.Time
	nginxSeq   map[proctree.ProcessIdentity]uint64
	tick       uint64
	c          counters
}

// New returns a Tracker with default bounds.
func New() *Tracker { return NewWithCaps(0, 0) }

// NewWithCaps is New with explicit bounds (<=0 selects the default).
func NewWithCaps(maxWorkers, maxRoots int) *Tracker {
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}
	if maxRoots <= 0 {
		maxRoots = DefaultMaxRoots
	}
	return &Tracker{
		maxWorkers: maxWorkers, maxRoots: maxRoots,
		workers: map[proctree.ProcessIdentity]*worker{},
		cgroups: map[uint64]int{},
		roots:   map[lineage.LineageID]*list.Element{},
		rootLRU: list.New(),
		oldTail: DefaultOldTail,
		now:     time.Now,
	}
}

// SetOldTailAfter sets how long after its end a request's descendants stop
// counting as request effects (<=0 keeps the default).
func (t *Tracker) SetOldTailAfter(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if d > 0 {
		t.oldTail = d
	}
}

func (t *Tracker) workerLocked(ref WorkerRef, create bool) *worker {
	if w := t.workers[ref.ID]; w != nil {
		t.tick++
		w.lastTouchSeq = t.tick
		return w
	}
	if !create {
		return nil
	}
	if len(t.workers) >= t.maxWorkers {
		t.evictWorkerLocked()
	}
	t.tick++
	w := &worker{ref: ref, outstanding: map[outKey]struct{}{}, lastTouchSeq: t.tick}
	t.workers[ref.ID] = w
	t.cgroups[ref.CGroupID]++
	return w
}

func (t *Tracker) evictWorkerLocked() {
	var oldest *worker
	for _, w := range t.workers {
		if oldest == nil || w.lastTouchSeq < oldest.lastTouchSeq {
			oldest = w
		}
	}
	if oldest != nil {
		t.dropWorkerLocked(oldest.ref.ID)
		t.c.workersEvicted.Add(1)
	}
}

func (t *Tracker) dropWorkerLocked(id proctree.ProcessIdentity) {
	w := t.workers[id]
	if w == nil {
		return
	}
	delete(t.workers, id)
	if n := t.cgroups[w.ref.CGroupID] - 1; n > 0 {
		t.cgroups[w.ref.CGroupID] = n
	} else {
		delete(t.cgroups, w.ref.CGroupID)
	}
}

// tidCheckLocked enforces serial-worker discipline: a pool worker generation
// serves from ONE thread (php-fpm is single-threaded). Markers from a second
// thread mean concurrent connections that one per-process root cannot label
// correctly (a threaded FastCGI server, every connection using requestId 1):
// the worker becomes non_serial_worker, ambiguous for life, counted once.
func (t *Tracker) tidCheckLocked(w *worker, tid uint32) {
	if tid == 0 {
		return
	}
	if w.firstTID == 0 {
		w.firstTID = tid
		return
	}
	if tid != w.firstTID && !w.nonSerial {
		w.nonSerial = true
		t.c.nonSerialWorker.Add(1)
	}
}

func hasID(w *worker, id uint16) bool {
	for k := range w.outstanding {
		if k.id == id {
			return true
		}
	}
	return false
}

func (t *Tracker) expireAmbiguityLocked(w *worker) {
	w.outstanding = map[outKey]struct{}{}
	w.ambiguous, w.ambParams, w.suspectBegin = false, false, false
	t.c.overlapExpired.Add(1)
}

// BeginDecision is what the caller must do after OnBegin.
type BeginDecision struct {
	// Detach: the previous request's root no longer applies to the worker (a new
	// request cycle opened after the previous one ended). Effects between this
	// BEGIN and the request's PARAMS are unrooted; children keep their spawn
	// snapshot through the history.
	Detach bool
	// Ambiguous: the worker is in an ambiguity interval (non-serial worker, or a
	// BEGIN inside an ambiguity interval); the caller detaches and clears.
	Ambiguous bool
}

// OnBegin records a BEGIN_REQUEST header read by the worker (tid is the kernel
// thread that read it, 0 if unknown).
//
// A BEGIN while the worker's current request is still open (no END seen) is
// SUSPECT: it may be a forged header from a request body, or multiplexing, or a
// lost END. The current request is demoted to tail (never kept "active") but its
// root is NOT detached, so a forged BEGIN cannot blind the worker; counted
// begin_without_end (same requestId: nginx reuses id 1) or begin_suspect_overlap
// (different id: the serial worker does not multiplex). An identity-bearing
// PARAMS that follows a different-id suspect BEGIN makes the interval ambiguous
// (see OnParams); any END, socket close, or the next BEGIN after a PARAMS inside
// the ambiguity ends it.
func (t *Tracker) OnBegin(ref WorkerRef, tid uint32, reqID uint16) BeginDecision {
	t.c.begins.Add(1)
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workerLocked(ref, true)
	t.tidCheckLocked(w, tid)
	if w.paramsOpen {
		t.c.beginWithoutParams.Add(1) // the previous BEGIN's PARAMS never arrived
	}
	w.beginSeen, w.paramsOpen = true, true
	key := outKey{tid, reqID}
	if w.nonSerial {
		t.endCurrentLocked(w)
		w.cur = nil
		return BeginDecision{Ambiguous: true}
	}
	if w.ambiguous {
		if w.ambParams || hasID(w, reqID) {
			t.expireAmbiguityLocked(w) // a full BEGIN/PARAMS pair passed, or the id is reused: a new request
		} else {
			w.outstanding[key] = struct{}{}
			return BeginDecision{Ambiguous: true}
		}
	}
	if w.cur != nil && !w.cur.Ended {
		t.endCurrentLocked(w)
		if hasID(w, reqID) {
			t.c.beginWithoutEnd.Add(1)
		} else {
			t.c.beginSuspectOverlap.Add(1)
			w.suspectBegin = true
		}
		w.outstanding[key] = struct{}{}
		return BeginDecision{}
	}
	// The previous request ended (tail) or there is none: a new cycle.
	if hasID(w, reqID) {
		t.c.beginWithoutEnd.Add(1) // END was missed
	}
	w.outstanding = map[outKey]struct{}{key: {}}
	w.suspectBegin = false
	w.cur = nil
	return BeginDecision{Detach: true}
}

func (t *Tracker) endCurrentLocked(w *worker) {
	if w.cur != nil && !w.cur.Ended {
		w.cur.Ended = true
		w.cur.EndedAt = t.now()
	}
}

// OnEnd records an END_REQUEST written by the worker. It marks the current
// request ended and, since a serial worker holds one request, clears every
// outstanding id and any ambiguity (a forged id never survives the END of the
// real request). An END whose id matches nothing outstanding is counted
// end_suspect (forged, or its BEGIN was lost): it only demotes to tail.
func (t *Tracker) OnEnd(ref WorkerRef, tid uint32, reqID uint16) {
	t.c.ends.Add(1)
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workerLocked(ref, false)
	if w == nil {
		return
	}
	t.tidCheckLocked(w, tid)
	t.endCurrentLocked(w)
	if w.nonSerial {
		return
	}
	if !hasID(w, reqID) {
		t.c.endSuspect.Add(1)
		return
	}
	if w.paramsOpen {
		t.c.beginWithoutParams.Add(1)
	}
	w.paramsOpen = false
	w.outstanding = map[outKey]struct{}{}
	w.ambiguous, w.ambParams, w.suspectBegin = false, false, false
}

// OnClose records the close of a FastCGI socket by the worker: any request on
// that connection is over.
func (t *Tracker) OnClose(ref WorkerRef) {
	t.c.closes.Add(1)
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workerLocked(ref, false)
	if w == nil {
		return
	}
	if w.paramsOpen {
		t.c.beginWithoutParams.Add(1)
	}
	w.outstanding = map[outKey]struct{}{}
	w.ambiguous, w.ambParams, w.suspectBegin = false, false, false
	w.paramsOpen = false
	t.endCurrentLocked(w)
}

// OnExit drops the worker's state (the process is gone). Root records stay so
// children that outlive it still resolve their phase and route.
func (t *Tracker) OnExit(id proctree.ProcessIdentity) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w := t.workers[id]; w != nil {
		t.endCurrentLocked(w)
		t.dropWorkerLocked(id)
	}
}

// ParamsKind is the decision for one PARAMS event.
type ParamsKind uint8

const (
	// ParamsNewRequest: a new request opened. The caller mints a root, attaches
	// it with proctree.AttachRequestRoot and then calls Commit (or NoRoot).
	ParamsNewRequest ParamsKind = iota
	// ParamsContinuation: a further PARAMS record of the request already open.
	ParamsContinuation
	// ParamsAmbiguous: the worker is in an ambiguity interval; attribute nothing.
	ParamsAmbiguous
)

// ParamsDecision is returned by OnParams.
type ParamsDecision struct {
	Kind ParamsKind
	Seq  uint64 // per-worker-generation request sequence (ParamsNewRequest)
	RID  string // unique request id (ParamsNewRequest)
}

// UniqueRID builds the request id from the worker's identity and its
// per-generation sequence: unique across identical consecutive requests,
// across the worker's restarts (start time) and across pid reuse.
func UniqueRID(prefix string, id proctree.ProcessIdentity, seq uint64) string {
	return prefix + strconv.FormatUint(uint64(id.PID), 10) + "." +
		strconv.FormatUint(id.StartBootNS, 36) + "." + strconv.FormatUint(seq, 36)
}

func (w *worker) pushHistLocked(rec *RootRec) {
	w.hist[w.histN%historyLen] = rec
	w.histN++
}

// OnParams decides what a PARAMS content event means. hasIdentity says whether
// the content carried any request identity key (host, uri, method, script);
// hasHost whether it carried a usable vhost. startNS is the kernel time of the
// event: every NEW request (rooted or not) is recorded in the worker's history
// at that time, so a child created during a rootless request resolves to "no
// root" rather than to the previous request's.
//
// A PARAMS with identity but no host that follows a rooted PARAMS of the SAME
// open request is a continuation (further PARAMS record / the capture cut
// before HTTP_HOST) and must not detach the good root; no_host applies only to
// the first PARAMS of a request.
func (t *Tracker) OnParams(ref WorkerRef, tid uint32, hasIdentity, hasHost bool, startNS uint64) ParamsDecision {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workerLocked(ref, true)
	t.tidCheckLocked(w, tid)
	rootless := func() {
		w.paramsOpen = false
		t.c.ambiguousRequests.Add(1)
		w.pushHistLocked(&RootRec{Worker: ref.ID, StartNS: startNS, Ended: true})
	}
	if w.nonSerial {
		rootless()
		return ParamsDecision{Kind: ParamsAmbiguous}
	}
	if w.ambiguous {
		w.ambParams = true
		rootless()
		return ParamsDecision{Kind: ParamsAmbiguous}
	}
	if w.suspectBegin && hasIdentity {
		// A different-id BEGIN opened while a request was open and now a PARAMS
		// follows: multiplexing, or a lost END. Cannot tell: attribute nothing
		// until the interval ends (END, close, or the next BEGIN after a PARAMS).
		w.suspectBegin = false
		w.ambiguous, w.ambParams = true, true
		t.c.overlaps.Add(1)
		rootless()
		return ParamsDecision{Kind: ParamsAmbiguous}
	}
	open := w.cur != nil && !w.cur.Ended
	if w.beginSeen && !w.paramsOpen && (!hasIdentity || (!hasHost && open)) {
		t.c.paramsContinuation.Add(1)
		return ParamsDecision{Kind: ParamsContinuation}
	}
	if w.beginSeen && !w.paramsOpen {
		t.c.paramsWithoutBegin.Add(1)
	}
	w.paramsOpen = false
	w.seq++
	t.c.requestsSeen.Add(1)
	t.endCurrentLocked(w)
	rid := UniqueRID("f", ref.ID, w.seq)
	rec := &RootRec{Worker: ref.ID, RID: rid, StartNS: startNS}
	w.pending = rec
	w.pushHistLocked(rec)
	return ParamsDecision{Kind: ParamsNewRequest, Seq: w.seq, RID: rid}
}

func (t *Tracker) touchLocked(el *list.Element) *RootRec {
	e := el.Value.(*rootEntry)
	e.lastSeen = t.now()
	t.rootLRU.MoveToFront(el)
	return e.rec
}

// Commit records a successfully minted+attached request root as the worker's
// current request. unitRoot is the launcher root it replaced (0 if none).
func (t *Tracker) Commit(ref WorkerRef, root lineage.LineageID, rid, route, method string, startNS uint64, unitRoot lineage.LineageID) {
	route = fastcgi.SanitizePath(route, maxRouteLen)
	method = fastcgi.SanitizeMethod(method)
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workerLocked(ref, true)
	rec := w.pending
	if rec == nil || rec.RID != rid {
		rec = &RootRec{Worker: ref.ID, StartNS: startNS}
		w.pushHistLocked(rec)
	}
	w.pending = nil
	t.endCurrentLocked(w)
	rec.Root, rec.RID, rec.Route, rec.Method, rec.UnitRoot = root, rid, route, method, unitRoot
	rec.Ended, rec.EndedAt = false, time.Time{}
	if startNS != 0 {
		rec.StartNS = startNS
	}
	w.cur = rec
	if unitRoot != 0 {
		w.unitRoot = unitRoot
	}
	if len(t.roots) >= t.maxRoots {
		if back := t.rootLRU.Back(); back != nil {
			e := back.Value.(*rootEntry)
			if ow := t.workers[e.rec.Worker]; (ow != nil && ow.cur == e.rec) || t.now().Sub(e.lastSeen) < rootInUseWindow {
				t.c.rootsEvictedInUse.Add(1)
			}
			t.rootLRU.Remove(back)
			delete(t.roots, e.rec.Root)
			t.c.rootsEvicted.Add(1)
		}
	}
	t.roots[root] = t.rootLRU.PushFront(&rootEntry{rec: rec, lastSeen: t.now()})
	t.c.requestsAttached.Add(1)
}

// SetIngress records the edge connection a committed request root was joined
// to. A no-op for an unknown root.
func (t *Tracker) SetIngress(root lineage.LineageID, in Ingress) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.roots[root]; ok {
		e.Value.(*rootEntry).rec.Ingress = in
		return true
	}
	return false
}

// FindWorker returns the single tracked worker generation with the given kernel
// pid + start time. ok is false when none or more than one matches (the DB hop
// must never pick between two candidates).
func (t *Tracker) FindWorker(pid uint32, startBootNS uint64) (proctree.ProcessIdentity, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out proctree.ProcessIdentity
	n := 0
	for id := range t.workers {
		if id.PID == pid && id.StartBootNS == startBootNS {
			out = id
			n++
		}
	}
	return out, n == 1
}

// NoRoot records that the request that just opened has no root (mint refused,
// attach refused, no host): the worker must not keep serving the previous
// request's root, so the current request is cleared. The request stays in the
// history as rootless.
func (t *Tracker) NoRoot(ref WorkerRef) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w := t.workerLocked(ref, false); w != nil {
		t.endCurrentLocked(w)
		w.cur = nil
		if w.pending != nil {
			w.pending.Ended = true
			w.pending = nil
		}
	}
}

// ClearCurrent forgets the worker's current request (used when the worker
// becomes ambiguous and the caller detached its root).
func (t *Tracker) ClearCurrent(ref WorkerRef) { t.NoRoot(ref) }

// WorkerUnitRoot returns the launcher (unit/container) root the worker's
// requests replaced, remembered separately because every detach empties the
// worker's causal set.
func (t *Tracker) WorkerUnitRoot(id proctree.ProcessIdentity) lineage.LineageID {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w := t.workers[id]; w != nil {
		return w.unitRoot
	}
	return 0
}

// NoteWorkerTainted records (once per worker generation) that the worker's
// causal set carries foreign taint besides its request root: it stays Ambiguous
// for life, so its events never count as clean request effects.
func (t *Tracker) NoteWorkerTainted(id proctree.ProcessIdentity) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w := t.workers[id]; w != nil && !w.tainted {
		w.tainted = true
		t.c.workerTainted.Add(1)
	}
}

// RootRecord returns the record of a minted request root.
func (t *Tracker) RootRecord(root lineage.LineageID) (RootRec, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	el := t.roots[root]
	if el == nil {
		return RootRec{}, false
	}
	return *t.touchLocked(el), true
}

// IsRequestRoot reports whether id is a request root this tracker minted.
func (t *Tracker) IsRequestRoot(id lineage.LineageID) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	el := t.roots[id]
	if el == nil {
		return false
	}
	t.touchLocked(el)
	return true
}

// OldTail reports whether the request ended longer than the old-tail horizon
// ago (its descendants are daemonized leftovers, not request effects).
func (t *Tracker) OldTail(rec RootRec) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return rec.Ended && !rec.EndedAt.IsZero() && t.now().Sub(rec.EndedAt) > t.oldTail
}

// WorkerState is a worker's request state for event classification.
type WorkerState uint8

const (
	WorkerUnknown   WorkerState = iota // not a tracked worker
	WorkerNoRequest                    // tracked; no request root has ever been committed
	WorkerActive                       // serving a request
	WorkerTail                         // current request ended; between requests
	WorkerAmbiguous                    // overlap interval
	WorkerUnrooted                     // had requests, the current one has no root
)

// State returns the worker's current state and its current root.
func (t *Tracker) State(id proctree.ProcessIdentity) (WorkerState, lineage.LineageID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workers[id]
	switch {
	case w == nil:
		return WorkerUnknown, 0
	case w.ambiguous || w.nonSerial:
		return WorkerAmbiguous, 0
	case w.cur == nil && w.seq == 0:
		return WorkerNoRequest, 0
	case w.cur == nil:
		return WorkerUnrooted, 0
	case w.cur.Ended:
		return WorkerTail, w.cur.Root
	}
	return WorkerActive, w.cur.Root
}

// IsWorker reports whether id is a tracked worker generation.
func (t *Tracker) IsWorker(id proctree.ProcessIdentity) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.workers[id] != nil
}

// HasWorkerIn reports whether any tracked worker lives in the cgroup (cheap
// gate before walking ancestry for a process in that cgroup).
func (t *Tracker) HasWorkerIn(cgroupID uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cgroups[cgroupID] > 0
}

// AnyWorkers reports whether any worker is tracked.
func (t *Tracker) AnyWorkers() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.workers) > 0
}

// RootAt answers "which request root did a child created at kernel time
// childStartNS inherit from this worker": the latest retained request whose
// start is at or before it, INCLUDING requests that never got a root (found with
// a zero root). found=false means the child predates every retained request (or
// none exists): it must carry no request root either way.
func (t *Tracker) RootAt(parent proctree.ProcessIdentity, childStartNS uint64) (root lineage.LineageID, found bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.workers[parent]
	if w == nil {
		return 0, false
	}
	var best *RootRec
	for _, r := range w.hist {
		if r != nil && r.StartNS <= childStartNS && (best == nil || r.StartNS > best.StartNS) {
			best = r
		}
	}
	if best == nil {
		return 0, false
	}
	// A rootless request is a found record with a zero root: a child created
	// during it must carry no request root (never the previous request's).
	return best.Root, true
}

// NextSeq returns the next per-process-generation sequence for the nginx-tier
// request id (event-driven workers are not tracked as serial workers). The map
// is bounded: past the cap it is reset, which can only repeat a sequence after
// thousands of other workers were seen (the generation still differs).
func (t *Tracker) NextSeq(id proctree.ProcessIdentity) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nginxSeq == nil || len(t.nginxSeq) >= t.maxWorkers {
		t.nginxSeq = map[proctree.ProcessIdentity]uint64{}
	}
	t.nginxSeq[id]++
	return t.nginxSeq[id]
}

// --- counters ---------------------------------------------------------------

// Note* record classification outcomes (called by the pipeline).
func (t *Tracker) NoteAttachNoNode()     { t.c.attachNoNode.Add(1) }
func (t *Tracker) NoteAttachConflict()   { t.c.attachConflict.Add(1); t.c.wrongRequestRejected.Add(1) }
func (t *Tracker) NoteAttachNoHost()     { t.c.attachNoHost.Add(1) }
func (t *Tracker) NoteAttachMintFailed() { t.c.attachMintFailed.Add(1) }
func (t *Tracker) NoteAttachReplaced()   { t.c.attachReplaced.Add(1) }
func (t *Tracker) NoteSpawnFixup()       { t.c.spawnFixups.Add(1) }
func (t *Tracker) NoteSpawnRootRemoved() {
	t.c.spawnRootRemoved.Add(1)
	t.c.wrongRequestRejected.Add(1)
}
func (t *Tracker) NoteCausalAmbiguous() { t.c.causalSetAmbiguous.Add(1) }
func (t *Tracker) NoteNginxID()         { t.c.nginxIDsStamped.Add(1) }
func (t *Tracker) NoteParamsTruncated() { t.c.paramsTruncated.Add(1) }

// Event outcome classes for NoteEvent.
const (
	EventWithRoot = iota
	EventTail
	EventAmbiguous
	EventUnattributed // worker (or descendant) that has served no request yet
	EventUnrooted     // in request scope but carries no request root
	// EventTailDescendantOld: a descendant of a request that ended longer ago
	// than the old-tail horizon (a daemonized leftover). Never a success.
	EventTailDescendantOld
)

// NoteEvent counts one effect (exec/connect/file/dns) event of a worker or one
// of its descendants.
func (t *Tracker) NoteEvent(class int) {
	t.c.workerEventsTotal.Add(1)
	switch class {
	case EventWithRoot:
		t.c.withRequestRoot.Add(1)
	case EventTail:
		t.c.requestTail.Add(1)
	case EventAmbiguous:
		t.c.ambiguousEvents.Add(1)
	case EventUnattributed:
		t.c.unattributedWorkerEvents.Add(1)
	case EventUnrooted:
		t.c.unrootedInRequestScope.Add(1)
	case EventTailDescendantOld:
		t.c.requestTailDescOld.Add(1)
	}
}

// Stats is the snapshot served as request.stats (tracker part).
type Stats struct {
	WorkersTracked int `json:"workers_tracked"`

	RequestsSeen     uint64 `json:"requests_seen"`
	RequestsAttached uint64 `json:"requests_attached"`
	AttachFailures   struct {
		NoNode     uint64 `json:"no_node"`
		Conflict   uint64 `json:"conflict"`
		NoHost     uint64 `json:"no_host"`
		MintFailed uint64 `json:"mint_failed"`
	} `json:"attach_failures"`
	AttachReplaced uint64 `json:"attach_replaced_launcher_or_prev_root"`

	Begins             uint64 `json:"fcgi_begins"`
	Ends               uint64 `json:"fcgi_ends"`
	Closes             uint64 `json:"fcgi_socket_closes"`
	Overlaps           uint64 `json:"overlap_intervals"`
	AmbiguousRequests  uint64 `json:"ambiguous_requests"`
	BeginWithoutEnd    uint64 `json:"begin_without_end"`
	ParamsWithoutBegin uint64 `json:"params_without_begin"`
	ParamsContinuation uint64 `json:"params_continuation"`
	// Marker-integrity / loss counters (what each measures: a BEGIN that arrived
	// while a request was open; an END matching nothing outstanding; a BEGIN whose
	// PARAMS never arrived; a PARAMS whose BEGIN was lost; a BEGIN with no END).
	BeginSuspectOverlap uint64 `json:"begin_suspect_overlap"`
	EndSuspect          uint64 `json:"end_suspect"`
	OverlapExpired      uint64 `json:"overlap_expired"`
	NonSerialWorker     uint64 `json:"non_serial_worker"`
	BeginWithoutParams  uint64 `json:"begin_without_params"`
	WorkerTainted       uint64 `json:"worker_tainted"`
	ParamsTruncated     uint64 `json:"params_truncated"`
	RootsEvictedInUse   uint64 `json:"roots_evicted_in_use"`

	WorkerEventsTotal        uint64 `json:"worker_events_total"`
	WithRequestRoot          uint64 `json:"with_request_root"`
	RequestTail              uint64 `json:"request_tail"`
	RequestTailDescOld       uint64 `json:"request_tail_descendant_old"`
	AmbiguousEvents          uint64 `json:"ambiguous"`
	UnattributedWorkerEvents uint64 `json:"unattributed_worker_events"`
	UnrootedInRequestScope   uint64 `json:"unrooted_in_request_scope"`
	CausalSetAmbiguous       uint64 `json:"causal_set_ambiguous"`
	WrongRequestRejected     uint64 `json:"wrong_request_rejected"`
	SpawnFixups              uint64 `json:"spawn_fixups"`
	SpawnRootRemoved         uint64 `json:"spawn_root_removed"`
	WorkersEvicted           uint64 `json:"workers_evicted"`
	RootsEvicted             uint64 `json:"roots_evicted"`
	NginxIDsStamped          uint64 `json:"nginx_ids_stamped"`
}

// Stats returns the counters.
func (t *Tracker) Stats() Stats {
	var s Stats
	t.mu.Lock()
	s.WorkersTracked = len(t.workers)
	t.mu.Unlock()
	c := &t.c
	s.RequestsSeen, s.RequestsAttached = c.requestsSeen.Load(), c.requestsAttached.Load()
	s.AttachFailures.NoNode, s.AttachFailures.Conflict = c.attachNoNode.Load(), c.attachConflict.Load()
	s.AttachFailures.NoHost, s.AttachFailures.MintFailed = c.attachNoHost.Load(), c.attachMintFailed.Load()
	s.AttachReplaced = c.attachReplaced.Load()
	s.Begins, s.Ends, s.Closes = c.begins.Load(), c.ends.Load(), c.closes.Load()
	s.Overlaps, s.AmbiguousRequests = c.overlaps.Load(), c.ambiguousRequests.Load()
	s.BeginWithoutEnd, s.ParamsWithoutBegin, s.ParamsContinuation = c.beginWithoutEnd.Load(), c.paramsWithoutBegin.Load(), c.paramsContinuation.Load()
	s.WorkerEventsTotal, s.WithRequestRoot, s.RequestTail = c.workerEventsTotal.Load(), c.withRequestRoot.Load(), c.requestTail.Load()
	s.AmbiguousEvents, s.UnattributedWorkerEvents, s.UnrootedInRequestScope = c.ambiguousEvents.Load(), c.unattributedWorkerEvents.Load(), c.unrootedInRequestScope.Load()
	s.BeginSuspectOverlap, s.EndSuspect, s.OverlapExpired = c.beginSuspectOverlap.Load(), c.endSuspect.Load(), c.overlapExpired.Load()
	s.NonSerialWorker, s.BeginWithoutParams, s.WorkerTainted = c.nonSerialWorker.Load(), c.beginWithoutParams.Load(), c.workerTainted.Load()
	s.ParamsTruncated, s.RootsEvictedInUse, s.RequestTailDescOld = c.paramsTruncated.Load(), c.rootsEvictedInUse.Load(), c.requestTailDescOld.Load()
	s.CausalSetAmbiguous, s.WrongRequestRejected = c.causalSetAmbiguous.Load(), c.wrongRequestRejected.Load()
	s.SpawnFixups, s.SpawnRootRemoved = c.spawnFixups.Load(), c.spawnRootRemoved.Load()
	s.WorkersEvicted, s.RootsEvicted, s.NginxIDsStamped = c.workersEvicted.Load(), c.rootsEvicted.Load(), c.nginxIDsStamped.Load()
	return s
}

// NormalizeRoute collapses the variable segments of a request path (numbers,
// hex hashes of 8+ digits, UUIDs, long opaque tokens) to "{id}" so route
// cardinality stays bounded for learning. The empty path stays empty.
func NormalizeRoute(route string) string {
	if route == "" {
		return ""
	}
	parts := strings.Split(route, "/")
	for i, seg := range parts {
		if variableSegment(seg) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func variableSegment(s string) bool {
	if s == "" {
		return false
	}
	digits, hexOnly := 0, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-':
		default:
			hexOnly = false
		}
	}
	if digits == len(s) {
		return true
	}
	return hexOnly && len(s) >= 8 && digits > 0
}
