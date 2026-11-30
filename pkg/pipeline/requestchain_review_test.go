package pipeline

import (
	"strconv"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
)

func (e *rqEnv) ctlTID(pid, tid uint32, kind string, reqID int) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_ctl")
	ev.TID = tid
	ev.Tags["fcgi_ctl"], ev.Tags["fcgi_request_id"] = kind, strconv.Itoa(reqID)
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) paramsTID(pid, tid uint32, host, uri string) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_request")
	ev.TID = tid
	ev.Tags["http_host"], ev.Tags["http_uri"], ev.Tags["http_method"] = host, uri, "GET"
	e.p.Handle(e.ctx, ev)
	return ev
}

func rid(r lineage.LineageID) string { return strconv.FormatUint(uint64(r), 10) }

// Fix 1 (userspace safeguard): a forged BEGIN (different id) inside request 1
// must not blind the worker: the attacker's effects keep request 1's root (as
// tail), and the forged id does not survive into the next request.
func TestRequestForgedBeginDoesNotBlindWorker(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/post")
	r1, _, _ := e.primary(w)
	e.begin(w, 2) // forged: a POST body that looks like BEGIN id 2
	c := e.connect(w)
	if c.Tags["root_id"] != rid(r1) {
		t.Fatalf("forged BEGIN blinded the worker: effect root_id=%q want request 1 (%d)", c.Tags["root_id"], r1)
	}
	if c.Tags["phase"] != "request_tail" || c.Tags["learnable"] != "false" {
		t.Fatalf("a suspect request is demoted to tail and never learnable: phase=%s learnable=%s", c.Tags["phase"], c.Tags["learnable"])
	}
	e.end(w, 1) // the real END
	e.request(w, "site.test", "/next")
	r2, _, _ := e.primary(w)
	if r2 == 0 || r2 == r1 {
		t.Fatalf("the forged id survived into the next request: root %d", r2)
	}
	if st := e.p.RequestStats(); st.BeginSuspectOverlap != 1 {
		t.Fatalf("begin_suspect_overlap=%d", st.BeginSuspectOverlap)
	}
}

// A forged END only demotes the request to tail and is counted.
func TestRequestForgedEndOnlyMovesToTail(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	e.end(w, 9) // matches no outstanding BEGIN
	c := e.connect(w)
	if c.Tags["root_id"] != rid(r1) || c.Tags["phase"] != "request_tail" {
		t.Fatalf("root=%s phase=%s", c.Tags["root_id"], c.Tags["phase"])
	}
	if st := e.p.RequestStats(); st.EndSuspect != 1 {
		t.Fatalf("end_suspect=%d", st.EndSuspect)
	}
}

// Fix 2: two threads (two connections) both using requestId 1 must never get
// one connection's root applied to the other thread's effects.
func TestRequestTwoThreadsSameRequestIDNoWrongRoot(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.ctlTID(w, 101, "begin", 1)
	e.paramsTID(w, 101, "site.test", "/a")
	r1, _, _ := e.primary(w)
	if r1 == 0 {
		t.Fatal("thread 1 request not attached")
	}
	e.ctlTID(w, 102, "begin", 1) // second connection, same requestId
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("worker still carries %d after a second thread's BEGIN", r)
	}
	e.paramsTID(w, 102, "site.test", "/b")
	c := e.connect(w)
	if c.Tags["root_id"] == rid(r1) {
		t.Fatal("thread 2's effect carries thread 1's request root")
	}
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("non-serial worker got root %d", r)
	}
	st := e.p.RequestStats()
	if st.NonSerialWorker != 1 || st.AmbiguousEvents == 0 {
		t.Fatalf("non_serial_worker=%d ambiguous_events=%d", st.NonSerialWorker, st.AmbiguousEvents)
	}
}

// Fix 3: BEGIN (previous request ended) then a LOST PARAMS: effects are
// unrooted, never the tail of request N.
func TestRequestLostParamsIsUnrootedNotTailOfPrevious(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	r1, _, _ := e.primary(w)
	e.end(w, 1)
	e.begin(w, 1) // request 2 opens; its PARAMS record is lost
	c := e.connect(w)
	if c.Tags["root_id"] == rid(r1) || c.Tags["phase"] == "request_tail" {
		t.Fatalf("request 2's effect labelled tail of request 1: root=%s phase=%s", c.Tags["root_id"], c.Tags["phase"])
	}
	if r, _, _ := e.primary(w); r != 0 {
		t.Fatalf("worker still carries %d between BEGIN and PARAMS", r)
	}
	e.begin(w, 1) // the next cycle finds the PARAMS never arrived
	if st := e.p.RequestStats(); st.BeginWithoutParams != 1 || st.UnrootedInRequestScope == 0 {
		t.Fatalf("begin_without_params=%d unrooted=%d", st.BeginWithoutParams, st.UnrootedInRequestScope)
	}
}

// Fix 4: a child created during a ROOTLESS request must not resolve to the
// previous request's root.
func TestRequestChildOfRootlessRequestGetsNoRoot(t *testing.T) {
	e := newRQEnv(t, false)
	const w, c = 100, 202
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	e.end(w, 1)
	e.begin(w, 1)
	e.params(w, "", "/two") // request 2: identity but no host -> rootless
	e.now += 1000
	e.start[c] = e.now // child created during the rootless request 2
	e.end(w, 1)
	e.request(w, "site.test", "/three")
	r3, _, _ := e.primary(w)
	ev := e.newEvent("ebpf.proc", c, "proc_spawn")
	ev.ParentPID = w
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[w], rqNS
	e.p.Handle(e.ctx, ev) // the late record: inherits request 3 at processing time
	got, _, _ := e.primary(c)
	if got != 0 {
		t.Fatalf("child of a rootless request carries root %d (request 3 = %d)", got, r3)
	}
}

// Fix 8b: a no_node params detaches the previous root instead of leaving the
// worker as the tail of request N-1.
func TestRequestNoNodeDetachesPreviousRoot(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	r1, _, _ := e.primary(w)
	e.end(w, 1)
	e.begin(w, 1)
	// PARAMS from a kernel generation the tree does not know (cgroup mismatch).
	ev := e.newEvent("ebpf", w, "fcgi_request")
	ev.CGroupID = rqCG + 1
	ev.Tags["http_host"], ev.Tags["http_uri"] = "site.test", "/two"
	e.p.Handle(e.ctx, ev)
	if ev.Tags["request_state"] != "no_node" {
		t.Fatalf("state %q", ev.Tags["request_state"])
	}
	if c := e.connect(w); c.Tags["root_id"] == rid(r1) {
		t.Fatal("no_node left the worker labelled with request 1's root")
	}
}

// Fix 8c: the unit root survives the BEGIN detach.
func TestRequestUnitRootSurvivesDetach(t *testing.T) {
	e := newRQEnv(t, true)
	const w = 100
	e.spawn(false, w, 1)
	first := e.request(w, "site.test", "/one")
	unit := first.Tags["request_unit_root_id"]
	if unit == "" {
		t.Skip("no unit root minted in this harness")
	}
	e.end(w, 1)
	second := e.request(w, "site.test", "/two")
	if second.Tags["request_unit_root_id"] != unit {
		t.Fatalf("request_unit_root_id lost after detach: %q -> %q", unit, second.Tags["request_unit_root_id"])
	}
}

// Fix 8g: an identity-without-host PARAMS inside an open rooted request is a
// continuation and keeps the good root; a truncated capture is counted.
func TestRequestHostlessParamsContinuationKeepsRoot(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	r1, _, _ := e.primary(w)
	ev := e.newEvent("ebpf", w, "fcgi_request")
	ev.Tags["http_uri"], ev.Tags["params_truncated"] = "/one", "true"
	e.p.Handle(e.ctx, ev)
	if ev.Tags["request_state"] != "params_continuation" {
		t.Fatalf("state %q", ev.Tags["request_state"])
	}
	if r, _, _ := e.primary(w); r != r1 {
		t.Fatalf("hostless continuation detached the good root: %d", r)
	}
	if st := e.p.RequestStats(); st.ParamsTruncated != 1 || st.AttachFailures.NoHost != 0 {
		t.Fatalf("params_truncated=%d no_host=%d", st.ParamsTruncated, st.AttachFailures.NoHost)
	}
}

// Fix 5: request-chain events are not learnable by default, even with the
// record window open and an app id; the switch opts in; request_tail never.
func TestRequestChainNotLearnableByDefault(t *testing.T) {
	for _, learn := range []bool{false, true} {
		e := newRQEnv(t, false)
		e.p.RecordWindow = openWindow(t)
		e.p.LearnRequestChains = learn
		const w = 100
		e.spawn(false, w, 1)
		e.request(w, "site.test", "/one")
		// stampWorkflowChain directly: later learning gates (executable digest,
		// attribution) are independent of the chain's own learnable decision.
		ev := e.newEvent("ebpf.net", w, "net_connect")
		ev.Tags["app_id"] = "shop:site.test"
		e.p.stampWorkflowChain(&ev)
		if ev.Tags["phase"] != "request" {
			t.Fatalf("learn=%v phase=%q root_type=%s", learn, ev.Tags["phase"], ev.Tags["root_type"])
		}
		if got := ev.Tags["learnable"]; got != strconv.FormatBool(learn) {
			t.Fatalf("learn_request_chains=%v: learnable=%q", learn, got)
		}
		warn := e.newEvent("ebpf.net", w, "net_connect")
		warn.Tags["app_id"], warn.Severity = "shop:site.test", model.SeverityWarn
		e.p.stampWorkflowChain(&warn)
		if warn.Tags["learnable"] != "false" {
			t.Fatalf("a warn-or-higher event must not be learnable even when opted in")
		}
		e.end(w, 1)
		tail := e.newEvent("ebpf.net", w, "net_connect")
		tail.Tags["app_id"] = "shop:site.test"
		e.p.stampWorkflowChain(&tail)
		if tail.Tags["learnable"] != "false" || tail.Tags["phase"] != "request_tail" {
			t.Fatalf("request_tail must never be learnable: %v", tail.Tags)
		}
	}
}

// Fix 6: client-controlled PARAMS values are sanitised before they reach tags,
// the route and the minted anchor; the query string never reaches the anchor;
// the method tag the minter reads is the one the pipeline sets.
func TestRequestParamsSanitisedAndQueryNeverInAnchor(t *testing.T) {
	e := newRQEnv(t, false)
	const w = 100
	e.spawn(false, w, 1)
	e.begin(w, 1)
	ev := e.newEvent("ebpf", w, "fcgi_request")
	ev.Tags["http_host"] = "site\x1b[31m.test\x00\n"
	ev.Tags["http_host_claimed"] = "evil\x07.example"
	ev.Tags["http_uri"] = "/a\x1b]0;title\x07/b?token=SECRET&x=\x00" + strings.Repeat("é", 300)
	ev.Tags["http_method"] = "GET"
	e.p.Handle(e.ctx, ev)
	r1, _, _ := e.primary(w)
	if r1 == 0 {
		t.Fatal("not attached")
	}
	for k, v := range ev.Tags {
		if strings.ContainsAny(v, "\x00\x07\x1b\n") {
			t.Fatalf("tag %s carries control characters: %q", k, v)
		}
	}
	if ev.Tags["http_host"] != "site.test" {
		t.Fatalf("host %q", ev.Tags["http_host"])
	}
	o, ok := e.origins.Get(r1)
	if !ok {
		t.Fatal("no origin for the request root")
	}
	if strings.Contains(o.Path, "SECRET") || strings.Contains(o.Path, "?") || strings.ContainsAny(o.Path, "\x00\x07\x1b") {
		t.Fatalf("Origin.Path leaks the query / control characters: %q", o.Path)
	}
	if o.Method != "GET" {
		t.Fatalf("Origin.Method=%q (the minter read the wrong tag)", o.Method)
	}
	c := e.connect(w)
	if route := c.Tags["request_route"]; strings.Contains(route, "SECRET") || len(route) > 128 || !strings.HasPrefix(route, "/a") {
		t.Fatalf("request_route %q", route)
	}
}

// Fix 7: the port set is configurable and shared; stats say when nothing has
// been seen so a zero is never silent.
func TestRequestConfiguredPortsAndInactiveReason(t *testing.T) {
	e := newRQEnv(t, false)
	if st := e.p.RequestStats(); st.Active || st.Reason == "" || len(st.Ports) != 4 {
		t.Fatalf("a daemon that saw nothing must say so: %+v", st)
	}
	e.p.FCGIPorts = []uint16{9100}
	const w = 100
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/a")
	r1, _, _ := e.primary(w)
	e.closeFCGI(w) // src_port 9000: not in the configured set -> not a FastCGI close
	if c := e.connect(w); c.Tags["phase"] == "request_tail" {
		t.Fatalf("close on a non-configured port ended the request (root %s)", c.Tags["root_id"])
	}
	cl := e.newEvent("ebpf.net", w, "net_close")
	cl.Tags["src_port"], cl.Tags["dst_port"], cl.Tags["dst_ip"] = "9100", "40000", "127.0.0.1"
	e.p.Handle(e.ctx, cl)
	if c := e.connect(w); c.Tags["root_id"] != rid(r1) || c.Tags["phase"] != "request_tail" {
		t.Fatalf("close on the configured port must end the request: root=%s phase=%s", c.Tags["root_id"], c.Tags["phase"])
	}
	st := e.p.RequestStats()
	if !st.Active || st.Reason != "" || len(st.Ports) != 1 || st.Ports[0] != 9100 {
		t.Fatalf("%+v", st)
	}
}

// Fix 8e/8f: honest ratios: active vs tail reported separately; a daemonized
// descendant of an old request never counts as success.
func TestRequestRatioActiveVsTailAndOldDescendant(t *testing.T) {
	e := newRQEnv(t, false)
	e.p.Requests.SetOldTailAfter(1) // 1ns: any ended request is "old"
	const w, c = 100, 210
	e.spawn(false, w, 1)
	e.request(w, "site.test", "/one")
	e.connect(w) // active effect
	e.spawn(true, c, w)
	e.end(w, 1)
	e.connect(w) // worker tail
	desc := e.connect(c)
	if desc.Tags["request_phase_hint"] != "tail_old" {
		t.Fatalf("descendant of an old request: hint=%q tags=%v", desc.Tags["request_phase_hint"], desc.Tags["request_scope"])
	}
	st := e.p.RequestStats()
	if st.RequestTailDescOld != 1 || st.RequestTail != 1 {
		t.Fatalf("tail=%d tail_desc_old=%d", st.RequestTail, st.RequestTailDescOld)
	}
	if !st.RequestRootRatioActiveDef || st.RequestRootRatioActive >= st.RequestRootRatioExclPre {
		t.Fatalf("active=%.3f exclpre=%.3f: tail must not be folded into the active ratio", st.RequestRootRatioActive, st.RequestRootRatioExclPre)
	}
}
