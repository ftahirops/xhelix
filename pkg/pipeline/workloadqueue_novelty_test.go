package pipeline

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
)

const (
	nvSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	nvBin = "/usr/bin/curl"
)

func nvPolicy(t *testing.T) cagepolicy.Policy {
	t.Helper()
	p := cagepolicy.Policy{
		Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, Unit: "workload:web",
		Exec:   []cagepolicy.ExecAllow{{Path: nvBin, SHA256: nvSHA}},
		Egress: []cagepolicy.EgressAllow{{IP: "10.0.0.5", Port: 443, Proto: "tcp"}},
	}
	p.Hash = p.ComputeHash()
	return p
}

func nvExec() model.Event {
	return model.Event{Sensor: "ebpf.proc", Image: nvBin, Tags: map[string]string{"kind": "proc_spawn", "exe_sha256": nvSHA}}
}

func nvConnect() model.Event {
	return model.Event{Sensor: "ebpf.net", Tags: map[string]string{"kind": "net_connect", "outbound": "true",
		"dst_ip": "10.0.0.5", "dst_port": "443", "protocol": "tcp"}}
}

func nvFilter(t *testing.T, every uint64) (*NoveltyFilter, *uint64) {
	t.Helper()
	alerts := new(uint64)
	f := &NoveltyFilter{
		Workload:      func(ev model.Event) string { return ev.Tags["wl"] },
		Alerts:        func() uint64 { return *alerts },
		ExemplarEvery: every,
	}
	if err := f.SetPolicy("web", nvPolicy(t)); err != nil {
		t.Fatal(err)
	}
	return f, alerts
}

func withWL(ev model.Event, wl string) model.Event {
	ev.Tags = cloneTags(ev.Tags)
	ev.Tags["wl"] = wl
	return ev
}

func cloneTags(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestNoveltyExactMatchSkippedWithExemplar(t *testing.T) {
	f, _ := nvFilter(t, 4)
	skipped, stored := 0, 0
	for i := 0; i < 12; i++ {
		if f.Skip(withWL(nvExec(), "web"), 0) {
			skipped++
		} else {
			stored++
		}
	}
	// 1-in-4 exemplar: events 1, 5, 9 stored.
	if stored != 3 || skipped != 9 {
		t.Fatalf("stored %d skipped %d, want 3/9", stored, skipped)
	}
	for _, c := range f.Stats() {
		if c.Entry == "exec "+nvBin+" "+nvSHA && (c.Skipped != 9 || c.Exemplars != 3) {
			t.Fatalf("counters %+v", c)
		}
	}
	// the egress tuple is a separate entry with its own counters
	if f.Skip(withWL(nvConnect(), "web"), 0) {
		t.Fatal("first event of an entry must be stored as exemplar")
	}
	if !f.Skip(withWL(nvConnect(), "web"), 0) {
		t.Fatal("second exact egress event should be skipped")
	}
}

// Every mutation of a compared or gating field must be STORED.
func TestNoveltyAnyDifferenceIsStored(t *testing.T) {
	f, alerts := nvFilter(t, 1000)
	// prime the exemplars so the next exact matches would be skipped
	f.Skip(withWL(nvExec(), "web"), 0)
	f.Skip(withWL(nvConnect(), "web"), 0)
	if !f.Skip(withWL(nvExec(), "web"), 0) || !f.Skip(withWL(nvConnect(), "web"), 0) {
		t.Fatal("control: exact events must be skipped")
	}
	mut := map[string]func(model.Event) model.Event{
		"exec path":      func(e model.Event) model.Event { e.Image = nvBin + "x"; return e },
		"exec path case": func(e model.Event) model.Event { e.Image = "/usr/bin/CURL"; return e },
		"exec sha":       func(e model.Event) model.Event { e.Tags["exe_sha256"] = nvSHA[:63] + "b"; return e },
		"exec no sha":    func(e model.Event) model.Event { delete(e.Tags, "exe_sha256"); return e },
		"exec sensor":    func(e model.Event) model.Event { e.Sensor = "ebpf.file"; return e },
		"exec kind":      func(e model.Event) model.Event { e.Tags["kind"] = "proc_exit"; return e },
		"severity":       func(e model.Event) model.Event { e.Severity = model.SeverityNotice; return e },
		"verdict":        func(e model.Event) model.Event { e.Verdict = model.VerdictSuspicious; return e },
		"rule":           func(e model.Event) model.Event { e.Rule = "r1"; return e },
		"other workload": func(e model.Event) model.Event { e.Tags["wl"] = "other"; return e },
		"no workload":    func(e model.Event) model.Event { e.Tags["wl"] = ""; return e },
		"alert raised":   func(e model.Event) model.Event { *alerts++; return e },
		"unknown sensor": func(e model.Event) model.Event { e.Sensor = "fim"; return e },
		"empty image":    func(e model.Event) model.Event { e.Image = ""; return e },
		"sha upper":      func(e model.Event) model.Event { e.Tags["exe_sha256"] = "A" + nvSHA[1:]; return e },
		"path traversal": func(e model.Event) model.Event { e.Image = "/usr/bin/../bin/curl"; return e },
		"trailing slash": func(e model.Event) model.Event { e.Image = nvBin + "/"; return e },
		"leading space":  func(e model.Event) model.Event { e.Image = " " + nvBin; return e },
	}
	for name, m := range mut {
		before := *alerts
		ev := m(withWL(nvExec(), "web"))
		mark := before // m may bump alerts after the mark was taken
		if f.Skip(ev, mark) {
			t.Errorf("exec mutation %q was skipped; it must be stored", name)
		}
	}
	cmut := map[string]func(model.Event) model.Event{
		"ip":           func(e model.Event) model.Event { e.Tags["dst_ip"] = "10.0.0.6"; return e },
		"port":         func(e model.Event) model.Event { e.Tags["dst_port"] = "444"; return e },
		"port 0443":    func(e model.Event) model.Event { e.Tags["dst_port"] = "0443"; return e },
		"proto":        func(e model.Event) model.Event { e.Tags["protocol"] = "udp"; return e },
		"no proto":     func(e model.Event) model.Event { delete(e.Tags, "protocol"); return e },
		"inbound":      func(e model.Event) model.Event { delete(e.Tags, "outbound"); return e },
		"kind accept":  func(e model.Event) model.Event { e.Tags["kind"] = "net_accept"; return e },
		"v4-mapped ip": func(e model.Event) model.Event { e.Tags["dst_ip"] = "::ffff:10.0.0.5"; return e },
		"sensor":       func(e model.Event) model.Event { e.Sensor = "ebpf.dns"; return e },
	}
	for name, m := range cmut {
		ev := m(withWL(nvConnect(), "web"))
		if f.Skip(ev, *alerts) {
			t.Errorf("egress mutation %q was skipped; it must be stored", name)
		}
	}
}

func TestNoveltyUnarmedOrBadPolicyStoresEverything(t *testing.T) {
	f := &NoveltyFilter{Workload: func(model.Event) string { return "web" }}
	for i := 0; i < 5; i++ {
		if f.Skip(nvExec(), 0) {
			t.Fatal("no policy loaded: nothing may be skipped")
		}
	}
	bad := nvPolicy(t)
	bad.Exec[0].SHA256 = "b" + nvSHA[1:] // hash no longer matches
	if err := f.SetPolicy("web", bad); err == nil {
		t.Fatal("a policy that does not verify must be refused")
	}
	for i := 0; i < 5; i++ {
		if f.Skip(nvExec(), 0) {
			t.Fatal("refused policy: nothing may be skipped")
		}
	}
	// a good one, then disarm
	if err := f.SetPolicy("web", nvPolicy(t)); err != nil {
		t.Fatal(err)
	}
	f.Skip(nvExec(), 0)
	if !f.Skip(nvExec(), 0) {
		t.Fatal("control")
	}
	f.Clear("web")
	if f.Skip(nvExec(), 0) {
		t.Fatal("cleared workload: nothing may be skipped")
	}
}

func TestNoveltyDeniedWinsOverAllowed(t *testing.T) {
	p := nvPolicy(t)
	p.NotAllowed = []cagepolicy.Denied{{Key: "exec:" + nvSHA + "|" + nvBin}, {Key: "egress:10.0.0.5|443"}}
	p.Hash = p.ComputeHash()
	f := &NoveltyFilter{Workload: func(model.Event) string { return "web" }, ExemplarEvery: 1000}
	if err := f.SetPolicy("web", p); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if f.Skip(nvExec(), 0) || f.Skip(nvConnect(), 0) {
			t.Fatal("denied entry must never be skipped")
		}
	}
}

func TestNoveltyUnsupportedKindsAlwaysStored(t *testing.T) {
	f, _ := nvFilter(t, 1000)
	for _, ev := range []model.Event{
		{Sensor: "ebpf.file", Tags: map[string]string{"kind": "file_open", "path": "/etc/passwd", "wl": "web"}},
		{Sensor: "ebpf.net", Tags: map[string]string{"kind": "net_bind", "wl": "web", "dst_port": "80"}},
	} {
		for i := 0; i < 3; i++ {
			if f.Skip(ev, 0) {
				t.Fatalf("%s/%s must always be stored", ev.Sensor, ev.Tags["kind"])
			}
		}
	}
}
