package chainkey

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func ev(tags map[string]string) *model.Event {
	e := model.NewEvent("ebpf.proc", model.SeverityInfo)
	for k, v := range tags {
		e.Tags[k] = v
	}
	return &e
}

func withIdentity(e *model.Event, pid uint32, start uint64) *model.Event {
	e.PID = pid
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot1", StartBootNS: start, EventBootNS: start + 10, PIDNamespaceID: 4026531836}
	return e
}

const (
	chainR  = "aaaaaaaaaaaaaaaa"
	chainR2 = "bbbbbbbbbbbbbbbb"
	chainX  = "cccccccccccccccc"
)

func TestOwnChainKinds(t *testing.T) {
	cases := []struct {
		name string
		tags map[string]string
		kind Kind
	}{
		{"request", map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "7"}, KindRequest},
		{"request_tail_stays_request", map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request_tail", "request_id": "7"}, KindRequest},
		{"runtime_request", map[string]string{"chain_id": chainR, "root_type": "runtime_request", "phase": "request", "request_id": "7"}, KindRequest},
		{"ssh_session", map[string]string{"chain_id": chainR, "root_type": "ssh", "phase": "admin"}, KindSession},
		{"sudo_session", map[string]string{"chain_id": chainR, "root_type": "sudo", "phase": "admin"}, KindSession},
		{"job", map[string]string{"chain_id": chainR, "root_type": "cron", "phase": "job", "job_id": "j1"}, KindJob},
		{"unit_root_is_coarse", map[string]string{"chain_id": chainR, "root_type": "systemd", "phase": "startup"}, KindRootCoarse},
		{"web_background_is_coarse", map[string]string{"chain_id": chainR, "root_type": "web", "phase": "background"}, KindRootCoarse},
	}
	for _, c := range cases {
		r, ok := Rooted(ev(c.tags))
		if !ok || r.Kind != c.kind || r.Key != "c:"+chainR || r.ChainID != chainR {
			t.Errorf("%s: got %+v ok=%v, want kind %s key c:%s", c.name, r, ok, c.kind, chainR)
		}
	}
}

func TestTailAndRequestShareKey(t *testing.T) {
	a, _ := Rooted(ev(map[string]string{"chain_id": chainR, "phase": "request", "request_id": "7", "root_type": "web"}))
	b, _ := Rooted(ev(map[string]string{"chain_id": chainR, "phase": "request_tail", "request_id": "7", "root_type": "web"}))
	if a.Key != b.Key {
		t.Fatalf("request_tail must keep the request's key: %s vs %s", a.Key, b.Key)
	}
}

func TestNoChainIsNotRooted(t *testing.T) {
	for _, tags := range []map[string]string{nil, {}, {"root_type": "web", "request_id": "7"}, {"chain_id": ""}} {
		if r, ok := Rooted(ev(tags)); ok || r.Kind != KindNone {
			t.Errorf("tags %v must be unrooted, got %+v", tags, r)
		}
	}
}

func TestInvalidChainRefused(t *testing.T) {
	for _, bad := range []string{"ZZ", "a b", "abc;rm", strings.Repeat("a", 129), "../../x", "AAAA"} {
		if _, ok := Rooted(ev(map[string]string{"chain_id": bad})); ok {
			t.Errorf("chain_id %q must not become key material", bad)
		}
	}
}

func droppedTags(over map[string]string) map[string]string {
	t := map[string]string{
		"chain_id": chainX, "root_type": "systemd", "phase": "startup",
		"dropped_resolution": "full", "dropped_by_chain_id": chainR, "dropped_hop": "1",
		"dropped_op": "exec_open", "dropped_link_event": "true", "dropped_inherited": "false",
		"dropped_by_request_id": "7", "dropped_by_root_type": "web",
	}
	for k, v := range over {
		if v == "" {
			delete(t, k)
		} else {
			t[k] = v
		}
	}
	return t
}

func TestDroppedLinkPrecedence(t *testing.T) {
	r, ok := Rooted(ev(droppedTags(nil)))
	if !ok || r.Kind != KindDroppedChain || r.Key != "c:"+chainR || !r.Linked || !r.Merged || r.OwnChainID != chainX {
		t.Fatalf("dropped link must win over the executor's own chain: %+v", r)
	}
	// the writer's own events and the executor's later events share one key
	w, _ := Rooted(ev(map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "7"}))
	if w.Key != r.Key {
		t.Fatalf("writer key %s != linked executor key %s", w.Key, r.Key)
	}
	// own chain equal to writer's: linked but not a merge
	same, _ := Rooted(ev(droppedTags(map[string]string{"chain_id": chainR})))
	if !same.Linked || same.Merged {
		t.Fatalf("same chain: Linked && !Merged expected, got %+v", same)
	}
}

func TestDroppedLinkRefusals(t *testing.T) {
	refuse := map[string]map[string]string{
		"generation_only":    {"dropped_resolution": "generation_only"},
		"chmod_only":         {"dropped_resolution": "chmod_only"},
		"no_resolution":      {"dropped_resolution": ""},
		"benign_writer":      {"dropped_benign_writer": "true"},
		"empty_writer_chain": {"dropped_by_chain_id": ""},
		"forged_chain_chars": {"dropped_by_chain_id": "../../etc"},
	}
	for name, over := range refuse {
		r, ok := Rooted(ev(droppedTags(over)))
		if r.Linked {
			t.Errorf("%s: must not link, got %+v", name, r)
		}
		// falls to the executor's OWN chain (coarse unit root), never the writer's
		if ok && r.Key != "c:"+chainX {
			t.Errorf("%s: fell to %s, want own chain", name, r.Key)
		}
	}
}

func TestDroppedCoarseWriterLabelled(t *testing.T) {
	r, _ := Rooted(ev(droppedTags(map[string]string{"dropped_by_request_id": "", "dropped_by_root_type": "systemd"})))
	if r.Kind != KindDroppedChainCoarse || !r.Linked {
		t.Fatalf("a unit-level writer chain must be labelled coarse: %+v", r)
	}
	s, _ := Rooted(ev(droppedTags(map[string]string{"dropped_by_request_id": "", "dropped_by_root_type": "ssh"})))
	if s.Kind != KindDroppedChain {
		t.Fatalf("ssh writer is a precise chain: %+v", s)
	}
}

func TestDroppedHop2UsesOrigin(t *testing.T) {
	r, _ := Rooted(ev(droppedTags(map[string]string{"dropped_hop": "2", "dropped_origin_chain_id": chainR2, "dropped_origin_request_id": "9"})))
	if r.Key != "c:"+chainR2 || r.Kind != KindDroppedChain {
		t.Fatalf("hop>=2 must key on the origin dropper's chain: %+v", r)
	}
	// hop 2 without an origin chain tag: the writer chain is used
	r2, _ := Rooted(ev(droppedTags(map[string]string{"dropped_hop": "2"})))
	if r2.Key != "c:"+chainR {
		t.Fatalf("hop 2 with no origin chain must fall back to the writer chain: %+v", r2)
	}
}

func TestFallbacksNeverMergeIntoChains(t *testing.T) {
	// same cgroup + same pid as a rooted event
	rooted := withIdentity(ev(map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "7"}), 100, 5000)
	rooted.CGroupID = 77
	unrooted := withIdentity(ev(nil), 100, 5000)
	unrooted.CGroupID = 77
	a := Of(rooted, Opts{})
	b := Of(unrooted, Opts{})
	if a.Key == b.Key || b.Kind != KindFallbackPID || !strings.HasPrefix(b.Key, "g:") {
		t.Fatalf("unrooted must be fallback_pid in its own namespace: %+v vs %+v", a, b)
	}
	for _, r := range []Result{b, Of(ev(nil), Opts{Tree: "1.2"}), func() Result { e := ev(nil); e.CGroupID = 5; return Of(e, Opts{}) }()} {
		if r.Kind.Rooted() || strings.HasPrefix(r.Key, "c:") {
			t.Fatalf("fallback leaked into the chain namespace: %+v", r)
		}
	}
}

func TestFallbackOrderAndLabels(t *testing.T) {
	e := withIdentity(ev(nil), 10, 1000)
	e.CGroupID = 3
	if r := Of(e, Opts{Tree: "1.2"}); r.Kind != KindFallbackTree || r.Key != "t:3:1.2" {
		t.Fatalf("tree hint first: %+v", r)
	}
	if r := Of(e, Opts{}); r.Kind != KindFallbackPID {
		t.Fatalf("then pid generation: %+v", r)
	}
	e2 := ev(nil)
	e2.PID = 10 // no kernel identity
	e2.CGroupID = 3
	if r := Of(e2, Opts{}); r.Kind != KindFallbackCgroup || r.Key != "cg:3" {
		t.Fatalf("then cgroup: %+v", r)
	}
	nos := ev(nil)
	nos.Sensor = ""
	if r := Of(nos, Opts{}); r.Kind != KindNone || r.Key != "" {
		t.Fatalf("nothing usable -> none: %+v", r)
	}
	// identity-less alert with a sensor: bounded per-sensor bucket, own namespace
	if r := Of(ev(nil), Opts{}); r.Kind != KindFallbackSensor || r.Key != "s:ebpf.proc" || r.Kind.Rooted() {
		t.Fatalf("no identity -> fallback_sensor bucket: %+v", r)
	}
	fim := ev(nil)
	fim.Sensor = "FIM;rm -rf /"
	if r := Of(fim, Opts{}); r.Key != "s:fimrm-rf" {
		t.Fatalf("sensor token must be filtered to [a-z0-9._-]: %s", r.Key)
	}
	// tree hint without a cgroup is not usable (can't scope it)
	e3 := ev(nil)
	e3.Sensor = ""
	if r := Of(e3, Opts{Tree: "1.2"}); r.Kind != KindNone {
		t.Fatalf("tree hint needs a cgroup scope: %+v", r)
	}
}

func TestPIDReuseGeneration(t *testing.T) {
	a := withIdentity(ev(nil), 100, 5000)
	b := withIdentity(ev(nil), 100, 9000) // same pid, new process
	if Of(a, Opts{}).Key == Of(b, Opts{}).Key {
		t.Fatal("pid reuse must produce a different generation key")
	}
	// untrusted identity (not Observed, event before start) yields no generation
	c := withIdentity(ev(nil), 100, 5000)
	c.KernelIdentity.Observed = false
	d := withIdentity(ev(nil), 100, 5000)
	d.KernelIdentity.EventBootNS = 1
	if PIDGeneration(c) != "" || PIDGeneration(d) != "" {
		t.Fatal("unobserved / inconsistent identity must not yield a generation")
	}
}

func TestAttackerStringsNeverKeyMaterial(t *testing.T) {
	base := map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "7"}
	a, _ := Rooted(ev(base))
	evil := map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "7",
		"request_route": "/a;b\n\x00", "http_host": "evil", "x_forwarded_for": "9.9.9.9", "comm": "x", "ingress_ip": "1.2.3.4"}
	b, _ := Rooted(ev(evil))
	if a.Key != b.Key {
		t.Fatal("route/host/XFF/ingress must not change the key")
	}
}

func TestIngressIPAloneNeverMergesChains(t *testing.T) {
	a, _ := Rooted(ev(map[string]string{"chain_id": chainR, "root_type": "web", "phase": "request", "request_id": "1", "ingress_ip": "10.0.0.1", "ingress_conn_level": "true"}))
	b, _ := Rooted(ev(map[string]string{"chain_id": chainR2, "root_type": "web", "phase": "request", "request_id": "2", "ingress_ip": "10.0.0.1", "ingress_conn_level": "true"}))
	if a.Key == b.Key {
		t.Fatal("two chains with one ingress ip must keep distinct keys")
	}
}

func TestCampaignKey(t *testing.T) {
	k, ok := Campaign(ev(map[string]string{"ingress_ip": "203.0.113.5", "ingress_conn_level": "true"}))
	if !ok || k != "ip:203.0.113.5" {
		t.Fatalf("verified ingress -> campaign key, got %q %v", k, ok)
	}
	if _, ok := Campaign(ev(map[string]string{"ingress_ip": "203.0.113.5"})); ok {
		t.Fatal("ingress without conn-level verification must not be a campaign key")
	}
	if _, ok := Campaign(ev(map[string]string{"ingress_ip": "bad;ip", "ingress_conn_level": "true"})); ok {
		t.Fatal("malformed ip refused")
	}
	k2, ok := Campaign(ev(map[string]string{"dropped_resolution": "full", "dropped_op": "exec_open", "dropped_by_ingress_ip": "203.0.113.5"}))
	if !ok || k2 != k {
		t.Fatalf("dropped link carries the writer's ingress campaign: %q", k2)
	}
	if _, ok := Campaign(ev(map[string]string{"dropped_resolution": "generation_only", "dropped_by_ingress_ip": "203.0.113.5"})); ok {
		t.Fatal("unverified dropped link must not give a campaign")
	}
	if _, ok := Campaign(ev(map[string]string{"dropped_resolution": "full", "dropped_benign_writer": "true", "dropped_by_ingress_ip": "203.0.113.5"})); ok {
		t.Fatal("benign writer must not give a campaign")
	}
}

func TestReadOpenTaintNeverLinks(t *testing.T) {
	for _, op := range []string{"read_open", "", "weird"} {
		r, _ := Rooted(ev(droppedTags(map[string]string{"dropped_op": op})))
		if r.Linked || r.Key != "c:"+chainX {
			t.Errorf("op %q must never re-key: %+v", op, r)
		}
		if r.LinkedFrom != chainR {
			t.Errorf("op %q: writer chain must ride as LinkedFrom, got %q", op, r.LinkedFrom)
		}
	}
	for _, op := range []string{"exec_open", "mmap_exec"} {
		if r, _ := Rooted(ev(droppedTags(map[string]string{"dropped_op": op}))); !r.Linked {
			t.Errorf("op %q must link", op)
		}
	}
}

func TestWorkerAndPreciseOwnChainWin(t *testing.T) {
	// a registered request worker is never re-keyed, even on the exec event
	w := droppedTags(map[string]string{"dropped_worker": "true", "chain_id": chainR2, "phase": "request", "request_id": "9", "root_type": "web"})
	if r, _ := Rooted(ev(w)); r.Linked || r.Key != "c:"+chainR2 || r.LinkedFrom != chainR {
		t.Fatalf("worker must keep its own chain: %+v", r)
	}
	// a later (non link-event) event of an executor with a precise own chain keeps it
	later := droppedTags(map[string]string{"dropped_link_event": "", "chain_id": chainR2, "phase": "request", "request_id": "9", "root_type": "web"})
	if r, _ := Rooted(ev(later)); r.Linked || r.Key != "c:"+chainR2 || r.Kind != KindRequest || r.LinkedFrom != chainR {
		t.Fatalf("precise own chain wins (side reference only): %+v", r)
	}
	// the exec/hit event itself of that executor IS the link
	hit := droppedTags(map[string]string{"chain_id": chainR2, "phase": "request", "request_id": "9", "root_type": "web"})
	if r, _ := Rooted(ev(hit)); !r.Linked || r.Key != "c:"+chainR || !r.Merged {
		t.Fatalf("the exec event itself links: %+v", r)
	}
	// session-rooted login shell reading a tracked file: own session chain
	sh := droppedTags(map[string]string{"dropped_op": "read_open", "chain_id": chainR2, "root_type": "ssh", "phase": "admin"})
	if r, _ := Rooted(ev(sh)); r.Linked || r.Kind != KindSession || r.Key != "c:"+chainR2 {
		t.Fatalf("login shell keeps its session chain: %+v", r)
	}
}

func TestInheritedLinkOnlyForUnrooted(t *testing.T) {
	// descendant with no own chain: re-keyed, labelled dropped_inherited
	d := droppedTags(map[string]string{"dropped_inherited": "true", "dropped_link_event": "", "chain_id": ""})
	if r, ok := Rooted(ev(d)); !ok || r.Kind != KindDroppedInherited || r.Key != "c:"+chainR || !r.Inherited || !r.Kind.Rooted() {
		t.Fatalf("unrooted descendant must link as dropped_inherited: %+v", r)
	}
	// descendant with a root_coarse own chain (unit root): also re-keyed
	c := droppedTags(map[string]string{"dropped_inherited": "true", "dropped_link_event": ""})
	if r, _ := Rooted(ev(c)); r.Kind != KindDroppedInherited || r.Key != "c:"+chainR {
		t.Fatalf("coarse descendant links: %+v", r)
	}
	// descendant with a precise own chain (admin session): keeps it, side reference
	p := droppedTags(map[string]string{"dropped_inherited": "true", "dropped_link_event": "", "chain_id": chainR2, "root_type": "ssh", "phase": "admin"})
	if r, _ := Rooted(ev(p)); r.Linked || r.Kind != KindSession || r.LinkedFrom != chainR || r.Key != "c:"+chainR2 {
		t.Fatalf("precise descendant keeps own chain: %+v", r)
	}
	// an inherited record never counts as the link event even if mislabelled
	m := droppedTags(map[string]string{"dropped_inherited": "true", "chain_id": chainR2, "root_type": "ssh", "phase": "admin"})
	if r, _ := Rooted(ev(m)); r.Linked {
		t.Fatalf("inherited taint on a precise chain must not re-key: %+v", r)
	}
}

func TestJobNeedsJobID(t *testing.T) {
	if r, _ := Rooted(ev(map[string]string{"chain_id": chainR, "root_type": "cron", "phase": "job"})); r.Kind != KindRootCoarse {
		t.Fatalf("phase=job without job_id must be root_coarse: %+v", r)
	}
	if r, _ := Rooted(ev(map[string]string{"chain_id": chainR, "root_type": "cron", "phase": "job", "job_id": "j"})); r.Kind != KindJob {
		t.Fatalf("job with job_id: %+v", r)
	}
}

func TestCampaignSourcesAndSafety(t *testing.T) {
	// a read-open taint (or a worker) never feeds a dropped campaign
	for _, over := range []map[string]string{{"dropped_op": "read_open"}, {"dropped_worker": "true"}} {
		if k, ok := Campaign(ev(droppedTags(over))); ok {
			t.Errorf("%v must not give a campaign, got %q", over, k)
		}
	}
	// shared dropped origin: hop>=2 uses the ORIGIN chain, no IP involved
	k, ok := Campaign(ev(droppedTags(map[string]string{"dropped_hop": "2", "dropped_origin_chain_id": chainR2})))
	if !ok || k != "orig:"+chainR2 {
		t.Fatalf("shared dropped origin campaign: %q %v", k, ok)
	}
	k1, _ := Campaign(ev(droppedTags(nil)))
	if k1 != "orig:"+chainR {
		t.Fatalf("hop1 executors share their writer's campaign: %q", k1)
	}
	// ssh session: origin IP + audit session; two logins never share a key
	a, ok := Campaign(ev(map[string]string{"chain_id": chainR, "root_type": "ssh", "session_origin_ip": "198.51.100.7", "session_audit_id": "1000.42"}))
	b, _ := Campaign(ev(map[string]string{"chain_id": chainR, "root_type": "ssh", "session_origin_ip": "198.51.100.7", "session_audit_id": "1000.43"}))
	if !ok || a != "ses:198.51.100.7:1000.42" || a == b {
		t.Fatalf("session campaign keys: %q %q", a, b)
	}
	if _, ok := Campaign(ev(map[string]string{"root_type": "ssh", "session_origin_ip": "198.51.100.7"})); ok {
		t.Fatal("session without an audit session id must not be a campaign")
	}
	if _, ok := Campaign(ev(map[string]string{"root_type": "web", "session_origin_ip": "198.51.100.7", "session_audit_id": "1"})); ok {
		t.Fatal("only ssh/sudo/pam roots use the session campaign")
	}
}
