package pipeline

import (
	"context"
	"strconv"
	"testing"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/pkg/systemdroot"
	"github.com/xhelix/xhelix/pkg/webroot"
)

const (
	rqNS = uint64(4026531836)
	rqCG = uint64(300) // php-fpm.service
)

type rqEnv struct {
	t       *testing.T
	p       *Pipeline
	store   *source.Store
	tree    *proctree.Graph
	ctx     context.Context
	start   map[uint32]uint64
	now     uint64
	origins *lineage.Store
}

func newRQEnv(t *testing.T, withUnit bool) *rqEnv {
	t.Helper()
	store, err := source.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	origins := lineage.NewStore()
	tree := proctree.New(0)
	p := &Pipeline{
		ProcTree:     tree,
		SourceMinter: source.NewMinter(store, lineage.NewMinter(), origins, "h"),
		Origins:      origins,
		WebRoots:     webroot.New(),
		Requests:     requestscope.New(),
		Emit:         func(model.Alert) {},
	}
	if withUnit {
		p.SystemdRoots = systemdroot.New()
		p.CGroupClassifier = cgroupclass.NewWithReader(0, func(string) ([]byte, error) {
			return []byte("0::/system.slice/php-fpm.service\n"), nil
		})
	}
	return &rqEnv{t: t, p: p, store: store, tree: tree, ctx: context.Background(), start: map[uint32]uint64{}, now: 10_000_000, origins: origins}
}

func (e *rqEnv) tick() uint64 { e.now += 1000; return e.now }

func (e *rqEnv) ident(pid uint32) *model.KernelIdentity {
	if _, ok := e.start[pid]; !ok {
		e.now += 1000
		e.start[pid] = e.now
	}
	return &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: e.start[pid], EventBootNS: e.tick(), PIDNamespaceID: rqNS}
}

func (e *rqEnv) newEvent(sensor string, pid uint32, kind string) model.Event {
	ev := model.NewEvent(sensor, model.SeverityInfo)
	ev.PID, ev.CGroupID, ev.Comm = pid, rqCG, "php-fpm"
	ev.KernelIdentity = e.ident(pid)
	ev.Tags["kind"] = kind
	return ev
}

func (e *rqEnv) spawn(exec bool, pid, parent uint32) model.Event {
	// A child's start time is "now" (its creation), strictly after the parent's.
	e.now += 1000
	e.start[pid] = e.now
	ev := e.newEvent("ebpf.proc", pid, "proc_spawn")
	ev.ParentPID = parent
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[parent], rqNS
	if !exec {
		ev.Sensor, ev.Tags["kind"] = "ebpf.fork", "proc_fork"
		ev.KernelIdentity.ParentCGroupID = rqCG
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

// execAgain re-delivers an exec record for an existing child generation (the
// child forked, then exec'd).
func (e *rqEnv) exec(pid, parent uint32) model.Event {
	ev := e.newEvent("ebpf.proc", pid, "proc_spawn")
	ev.ParentPID = parent
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[parent], rqNS
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) begin(pid uint32, reqID int) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_ctl")
	ev.Tags["fcgi_ctl"], ev.Tags["fcgi_request_id"] = "begin", strconv.Itoa(reqID)
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) end(pid uint32, reqID int) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_ctl")
	ev.Tags["fcgi_ctl"], ev.Tags["fcgi_request_id"] = "end", strconv.Itoa(reqID)
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) params(pid uint32, host, uri string) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_request")
	if host != "" {
		ev.Tags["http_host"] = host
	}
	if uri != "" {
		ev.Tags["http_uri"], ev.Tags["http_method"] = uri, "GET"
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) connect(pid uint32) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_connect")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", "8080"
	ev.Tags["protocol"] = "tcp"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) closeFCGI(pid uint32) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_close")
	ev.Tags["src_port"], ev.Tags["dst_port"], ev.Tags["dst_ip"] = "9000", "40000", "127.0.0.1"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) exit(pid uint32) {
	ev := e.newEvent("ebpf.exit", pid, "proc_exit")
	e.p.Handle(e.ctx, ev)
}

func (e *rqEnv) primary(pid uint32) (lineage.LineageID, int, bool) {
	id := proctree.ProcessIdentity{BootID: "boot", PID: pid, StartBootNS: e.start[pid], PIDNamespaceID: rqNS}
	r, set := e.tree.SourceOfProcess(id, rqCG)
	return r, set.Len(), set.Ambiguous()
}

// request runs one full serial request on worker pid and returns the params event.
func (e *rqEnv) request(pid uint32, host, uri string) model.Event {
	e.begin(pid, 1)
	ev := e.params(pid, host, uri)
	return ev
}

// The headline bug: the worker's root must be REPLACED per request, never piled
// up; identical consecutive requests must still get distinct ids and chains.
func TestRequestRootReplacedNotAccumulated(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	var roots []lineage.LineageID
	chains := map[string]bool{}
	rids := map[string]bool{}
	for i := 0; i < 20; i++ {
		// requests 5/6/7 are IDENTICAL (same host, uri) to prove uniqueness
		uri := "/p" + strconv.Itoa(i)
		if i >= 5 && i <= 7 {
			uri = "/same"
		}
		pev := e.request(w, "site.test", uri)
		r, n, amb := e.primary(w)
		if r == 0 || n != 1 || amb {
			t.Fatalf("request %d: primary=%d causal=%d ambiguous=%v (must be exactly one root)", i, r, n, amb)
		}
		for _, old := range roots {
			if old == r {
				t.Fatalf("request %d reused root %d", i, r)
			}
		}
		roots = append(roots, r)
		c := e.connect(w)
		if c.Tags["root_id"] != strconv.FormatUint(uint64(r), 10) || c.Tags["request_id"] != pev.Tags["request_id"] {
			t.Fatalf("request %d connect root_id=%s request_id=%s want %d / %s", i, c.Tags["root_id"], c.Tags["request_id"], r, pev.Tags["request_id"])
		}
		if c.Tags["phase"] != "request" {
			t.Fatalf("request %d phase=%q", i, c.Tags["phase"])
		}
		if chains[c.Tags["chain_id"]] || rids[c.Tags["request_id"]] {
			t.Fatalf("request %d chain/request id not unique: %s %s", i, c.Tags["chain_id"], c.Tags["request_id"])
		}
		chains[c.Tags["chain_id"]], rids[c.Tags["request_id"]] = true, true
		if c.Tags["request_route"] != uri {
			t.Fatalf("route %q want %q", c.Tags["request_route"], uri)
		}
		e.end(w, 1)
	}
	st := e.p.RequestStats()
	if st.RequestsSeen != 20 || st.RequestsAttached != 20 || st.AmbiguousEvents != 0 || st.WrongRequestRejected != 0 {
		t.Fatalf("stats %+v", st.Stats)
	}
	if st.WithRequestRoot != 20 || st.WorkerEventsTotal != 20 {
		t.Fatalf("counted with=%d total=%d", st.WithRequestRoot, st.WorkerEventsTotal)
	}
}

// A child keeps the request root current when IT was spawned, even while the
// worker has moved on, and a record processed late is corrected by start time.
func TestRequestChildSnapshotAtSpawn(t *testing.T) {
	e := newRQEnv(t, false)
	const w, c1, c2 = 100, 201, 202
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	r1, _, _ := e.primary(w)
	e.spawn(false, c1, w)
	e.exec(c1, w)
	e.end(w, 1)
	e.request(w, "site.test", "/two")
	r2, _, _ := e.primary(w)
	if r1 == r2 {
		t.Fatal("roots equal")
	}
	// child of request 1 still running: its effects carry request 1, as tail
	cc := e.connect(c1)
	if cc.Tags["root_id"] != strconv.FormatUint(uint64(r1), 10) || cc.Tags["phase"] != "request_tail" {
		t.Fatalf("child of request1: root_id=%s phase=%s want %d request_tail", cc.Tags["root_id"], cc.Tags["phase"], r1)
	}
	// the worker's own effect belongs to request 2
	wc := e.connect(w)
	if wc.Tags["root_id"] != strconv.FormatUint(uint64(r2), 10) || wc.Tags["phase"] != "request" {
		t.Fatalf("worker: root_id=%s phase=%s", wc.Tags["root_id"], wc.Tags["phase"])
	}
	// request-2 child
	e.spawn(true, c2, w)
	if r, _, _ := e.primary(c2); r != r2 {
		t.Fatalf("request-2 child root %d want %d", r, r2)
	}
	// Late-processed record: a child whose kernel start precedes request 2 but
	// whose first record is handled after request 2's PARAMS (fork record lost)
	// must NOT inherit request 2's root from the worker.
	const c3 = 203
	e.now += 1000
	e.start[c3] = e.start[w] + 1 // created right after the worker, before ANY request
	// request 1 started after the child's start too, so no retained request
	// predates it: it must carry NO request root.
	ev := e.newEvent("ebpf.proc", c3, "proc_spawn")
	ev.ParentPID = w
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[w], rqNS
	e.p.Handle(e.ctx, ev)
	if r, _, _ := e.primary(c3); r != 0 {
		t.Fatalf("pre-request child inherited root %d", r)
	}
	st := e.p.RequestStats()
	if st.SpawnRootRemoved == 0 || st.WrongRequestRejected == 0 {
		t.Fatalf("expected a spawn correction counted, got removed=%d wrong=%d", st.SpawnRootRemoved, st.WrongRequestRejected)
	}
}

// The systemd unit root must not overwrite a request root, and a worker holding
// the unit root has it REPLACED (not piled up) by the request root.
func TestRequestSystemdRootNoOverwrite(t *testing.T) {
	e := newRQEnv(t, true)
	const w, c = 100, 201
	e.spawn(false, w, 1) // gets the unit root via attributeSystemdRoot
	unit, _, _ := e.primary(w)
	if unit == 0 {
		t.Fatal("worker did not get the unit root")
	}
	pev := e.request(w, "site.test", "/x")
	r, n, amb := e.primary(w)
	if r == unit || r == 0 || n != 1 || amb {
		t.Fatalf("worker primary=%d unit=%d set=%d amb=%v", r, unit, n, amb)
	}
	if pev.Tags["request_unit_root_id"] != strconv.FormatUint(uint64(unit), 10) {
		t.Fatalf("unit root not remembered as parent scope: %q", pev.Tags["request_unit_root_id"])
	}
	// child of the request, forked and exec'd: attributeSystemdRoot runs for it
	e.spawn(false, c, w)
	e.exec(c, w)
	if rc, _, _ := e.primary(c); rc != r {
		t.Fatalf("child root %d (unit %d) want request root %d", rc, unit, r)
	}
	if e.p.RequestStats().AttachReplaced == 0 {
		t.Fatal("launcher replacement not counted")
	}
}

// Two overlapping requests (different requestIds, no END between) are
// ambiguous: nothing is attributed until both ended, never a guess.
func TestRequestOverlapIsAmbiguousNeverWrong(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.begin(w, 1)
	e.params(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	if r1 == 0 {
		t.Fatal("request 1 not attached")
	}
	e.begin(w, 2) // multiplexed second request
	e.params(w, "site.test", "/b")
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("overlap: worker still carries %d", r)
	}
	if c := e.connect(w); c.Tags["root_id"] == strconv.FormatUint(uint64(r1), 10) {
		t.Fatal("overlap: effect attributed to request 1")
	}
	e.end(w, 1)
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatal("still ambiguous until both ended")
	}
	e.end(w, 2)
	e.request(w, "site.test", "/c")
	if r, _, _ := e.primary(w); r == 0 || r == r1 {
		t.Fatalf("after the interval a fresh request must attach, got %d", r)
	}
	st := e.p.RequestStats()
	if st.Overlaps != 1 || st.AmbiguousRequests != 1 || st.AmbiguousEvents != 1 {
		t.Fatalf("counters overlaps=%d ambReq=%d ambEv=%d", st.Overlaps, st.AmbiguousRequests, st.AmbiguousEvents)
	}
}

// After END (or socket close) and before the next request, effects keep the
// previous root but are labelled request_tail; they are never the next request's.
func TestRequestTailPhase(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	e.end(w, 1)
	c := e.connect(w)
	if c.Tags["root_id"] != strconv.FormatUint(uint64(r1), 10) || c.Tags["phase"] != "request_tail" || c.Tags["learnable"] != "false" {
		t.Fatalf("tail effect: root=%s phase=%s learnable=%s", c.Tags["root_id"], c.Tags["phase"], c.Tags["learnable"])
	}
	// next request
	e.request(w, "site.test", "/b")
	r2, _, _ := e.primary(w)
	e.closeFCGI(w) // socket close also ends it
	c = e.connect(w)
	if c.Tags["root_id"] != strconv.FormatUint(uint64(r2), 10) || c.Tags["phase"] != "request_tail" {
		t.Fatalf("after close: root=%s phase=%s", c.Tags["root_id"], c.Tags["phase"])
	}
	if st := e.p.RequestStats(); st.RequestTail != 2 || st.WithRequestRoot != 0 {
		t.Fatalf("tail=%d with=%d", st.RequestTail, st.WithRequestRoot)
	}
}

// A worker that has not seen a request carries no root and is counted
// unattributed; a request without a host detaches the previous root rather than
// leaving request N-1 on request N.
func TestRequestNoRequestYetAndNoHost(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.p.Requests.OnBegin(requestscope.WorkerRef{}, 0, 0) // harmless no-op ref
	c0 := e.connect(w)                                   // tracked? not until it has produced an fcgi marker
	_ = c0
	e.begin(w, 1) // now tracked, no request yet
	c1 := e.connect(w)
	if c1.Tags["root_id"] != "0" && c1.Tags["root_id"] != "" {
		t.Fatalf("unrooted worker got root %s", c1.Tags["root_id"])
	}
	if st := e.p.RequestStats(); st.UnattributedWorkerEvents != 1 {
		t.Fatalf("unattributed=%d", st.UnattributedWorkerEvents)
	}
	e.params(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	e.end(w, 1)
	e.begin(w, 1)
	pev := e.params(w, "", "") // no identity at all
	if r, _, _ := e.primary(w); r != 0 || r == r1 {
		t.Fatalf("hostless request kept %d (request 1 was %d)", r, r1)
	}
	if pev.Tags["request_state"] != "no_host" && pev.Tags["request_state"] != "params_continuation" {
		t.Fatalf("state=%q", pev.Tags["request_state"])
	}
}

// PID reuse: a new generation under the same pid is never attached through the
// old generation's identity; a conflicting foreign root is left untouched.
func TestRequestPIDReuseAndConflict(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	e.exit(w)
	// same pid, new generation: no request yet -> no root, no inheritance
	delete(e.start, w)
	e.spawn(false, w, 1)
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("reused pid inherited %d (old request %d)", r, r1)
	}
	// conflict: an ssh session root on the node must not be replaced
	e2 := newRQEnv(t, false)
	e2.spawn(false, w, 1)
	ssh, err := e2.p.SourceMinter.MintFromEvent(e2.ctx, func() model.Event {
		ev := model.NewEvent("identity.sshd", model.SeverityInfo)
		ev.PID = w
		ev.Tags["service"], ev.Tags["outcome"], ev.Tags["user"], ev.Tags["src_ip"], ev.Tags["src_port"] = "sshd", "success", "alice", "203.0.113.7", "1"
		return ev
	}())
	if err != nil || ssh == 0 {
		t.Fatalf("mint ssh: %v %d", err, ssh)
	}
	id := proctree.ProcessIdentity{BootID: "boot", PID: w, StartBootNS: e2.start[w], PIDNamespaceID: rqNS}
	if !e2.tree.AttributeSourceProcess(id, rqCG, ssh) {
		t.Fatal("attach ssh")
	}
	e2.request(w, "site.test", "/a")
	if r, _, _ := e2.primary(w); r != ssh {
		t.Fatalf("ssh root was replaced by %d", r)
	}
	if st := e2.p.RequestStats(); st.AttachFailures.Conflict != 1 || st.WrongRequestRejected != 1 {
		t.Fatalf("conflict counters %+v", st.AttachFailures)
	}
}

// A fcgi event without a kernel generation can never attach (pid-only).
func TestRequestNoKernelIdentityNeverAttaches(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	ev := e.newEvent("ebpf", w, "fcgi_request")
	ev.KernelIdentity = nil
	ev.Tags["http_host"] = "site.test"
	e.p.Handle(e.ctx, ev)
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("attached by bare pid: %d", r)
	}
	if e.p.RequestStats().AttachFailures.NoNode != 1 {
		t.Fatal("no_node not counted")
	}
}

// nginx-tier request ids: identical requests on one worker no longer collide.
func TestNginxRequestIDUnique(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		ev := e.newEvent("ebpf.ssl", w, "ssl_read")
		ev.Tags["request_id"] = "nabc123" // decoder hash of (pid|host|request line): identical
		e.p.Handle(e.ctx, ev)
		rid := ev.Tags["request_id"]
		if seen[rid] || rid == "nabc123" {
			t.Fatalf("request id %q not unique", rid)
		}
		seen[rid] = true
	}
}

// The child's own record is processed AFTER the worker moved to request 2 (its
// fork record was lost): OnSpawn copies the worker's current root (request 2),
// the kernel start time proves the child began during request 1, so it is
// corrected to request 1, never left on request 2.
func TestRequestLateSpawnRecordCorrectedToSpawnTimeRequest(t *testing.T) {
	e := newRQEnv(t, false)
	const w, c = 100, 201
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	r1, _, _ := e.primary(w)
	e.now += 1000
	e.start[c] = e.now // child created during request 1
	e.end(w, 1)
	e.request(w, "site.test", "/two")
	r2, _, _ := e.primary(w)
	ev := e.newEvent("ebpf.proc", c, "proc_spawn")
	ev.ParentPID = w
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[w], rqNS
	e.p.Handle(e.ctx, ev)
	got, _, _ := e.primary(c)
	if got != r1 || got == r2 {
		t.Fatalf("late child root=%d want request1=%d (request2=%d)", got, r1, r2)
	}
	if ev.Tags["root_id"] != strconv.FormatUint(uint64(r1), 10) {
		t.Fatalf("the late child's own event carries root_id=%s want %d", ev.Tags["root_id"], r1)
	}
	if e.p.RequestStats().SpawnFixups != 1 {
		t.Fatalf("spawn_fixups=%d", e.p.RequestStats().SpawnFixups)
	}
}
