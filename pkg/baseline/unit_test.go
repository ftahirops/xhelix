package baseline

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const (
	testSHA  = "1111111111111111111111111111111111111111111111111111111111111111"
	testSHA2 = "2222222222222222222222222222222222222222222222222222222222222222"
)

func svcObs(unit string) UnitObservation {
	return UnitObservation{CGroupClass: "system", Unit: unit, CGroupPath: "/system.slice/" + unit, ExeSHA256: testSHA, ShaSource: "exec_bound", ExePath: "/usr/sbin/nginx"}
}

func unitEv(at time.Time, sensor, kind string, tags map[string]string) model.Event {
	e := model.NewEvent(sensor, model.SeverityInfo)
	e.Time, e.PID, e.UID, e.Comm = at, 4242, 33, "nginx"
	e.Tags["kind"] = kind
	for k, v := range tags {
		e.Tags[k] = v
	}
	return e
}

func newUnitAgg() *Aggregator { return NewAggregator(Config{UnitLearning: true, KeepHours: 1}) }

func onlyWindow(t *testing.T, ws []*Window) *Window {
	t.Helper()
	if len(ws) != 1 {
		t.Fatalf("want 1 window, got %d", len(ws))
	}
	return ws[0]
}

func TestUnitFromCgroupDerivesOnlyServiceUnits(t *testing.T) {
	cases := []struct {
		class, unit, path, want, skip string
	}{
		{"system", "nginx.service", "/system.slice/nginx.service", "nginx.service", ""},
		{"system", "getty@tty1.service", "/system.slice/system-getty.slice/getty@tty1.service", "getty@.service", ""}, // instance -> template
		{"user", "app.service", "/user.slice/user-1000.slice/user@1000.service/app.slice/app.service", "", UnitSkipUserSession},
		{"system", "session-3.scope", "/system.slice/session-3.scope", "", UnitSkipNotService},
		{"container", "", "/system.slice/docker-abc.scope", "", UnitSkipContainer},
		{"system", "", "/init.scope", "", UnitSkipNotSystemSlice},
		{"kernel", "", "", "", UnitSkipKernel},
		{"unknown", "", "", "", UnitSkipNoCgroup},
		{"system", "xhelix.service", "/system.slice/xhelix.service", "", UnitSkipSelf},
		{"system", "run-r1234.service", "/system.slice/run-r1234.service", "", UnitSkipNotService},
		{"system", "evil.service", "/system.slice/nginx.service", "nginx.service", ""}, // classifier unit ignored; path decides
	}
	for _, c := range cases {
		got, skip := UnitFromCgroup(c.class, c.path)
		if got != c.want || skip != c.skip {
			t.Errorf("%s %s: got (%q,%q) want (%q,%q)", c.class, c.path, got, skip, c.want, c.skip)
		}
	}
	s := UnitSubject("nginx.service", testSHA)
	if AuthenticatedSubject(s) {
		t.Fatal("unit subject must never pass the signed-intent gate")
	}
	if !IsUnitSubject(s) || s.IdentitySource != "systemd_unit" || s.Fidelity != "process_observed" || s.Version != testSHA {
		t.Fatalf("bad unit subject %+v", s)
	}
}

func TestObserveUnitSkipsAndCounts(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	ev := unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "93.184.216.34", "dst_port": "443"})
	user := svcObs("x.service")
	user.CGroupClass = "user"
	a.ObserveUnit(ev, user)
	noSHA := svcObs("nginx.service")
	noSHA.ExeSHA256 = ""
	a.ObserveUnit(ev, noSHA)
	scope := svcObs("session-1.scope")
	a.ObserveUnit(ev, scope)
	// Tags can never select a unit.
	forged := ev
	forged.Tags = map[string]string{"kind": "net_connect", "cgroup_unit": "nginx.service", "cgroup_class": "system"}
	a.ObserveUnit(forged, UnitObservation{CGroupClass: "unknown"})
	// The legacy entry points are inert on a unit aggregator.
	a.Observe(ev)
	st := a.Stats()
	if st.OpenWindows != 0 {
		t.Fatalf("skipped events opened windows: %+v", st)
	}
	if st.UnitSkipped[UnitSkipUserSession] != 1 || st.UnitSkipped[UnitSkipNoDigest] != 1 || st.UnitSkipped[UnitSkipNotService] != 1 || st.UnitSkipped[UnitSkipNoCgroup] != 1 {
		t.Fatalf("skip counts %+v", st.UnitSkipped)
	}
	a.ObserveUnit(ev, svcObs("nginx.service"))
	if a.Stats().OpenWindows != 1 {
		t.Fatal("service event not admitted")
	}
	if a.Stats().UnitNoDigest["nginx.service"] != 1 {
		t.Fatalf("per-unit no-digest not visible: %v", a.Stats().UnitNoDigest)
	}
	// Pipeline attribution evictions are a loss counter.
	hour := at.Truncate(time.Hour)
	b := newUnitAgg()
	b.RecordLossSample(sample(hour.Add(-time.Second)))
	b.ObserveUnit(ev, svcObs("nginx.service"))
	b.NoteUnitAttributionLoss(1)
	b.RecordLossSample(sample(hour.Add(2 * time.Hour)))
	if w := onlyWindow(t, b.FlushReady(hour.Add(3*time.Hour))); WindowComplete(w) || !hasReason(w, "telemetry_loss:"+AttributionLossCounter) {
		t.Fatalf("attribution eviction not marked: %v", w.IncompleteReasons)
	}
}

func TestUnitNetFeatures(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("nginx.service")
	// syscall connect (sport 0) then kernel tcp_connect with DNS name.
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432"}), o)
	withName := o
	withName.DNSName = "DB.Internal."
	withName.FlowKnown = true
	a.ObserveUnit(unitEv(at.Add(time.Minute), "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "src_port": "40000"}), withName)
	// outbound bytes on a known outbound flow, with SNI attached later.
	out := o
	out.FlowKnown, out.SNI = true, "db.internal"
	a.ObserveUnit(unitEv(at.Add(2*time.Minute), "ebpf.net", "net_bytes", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "src_port": "40000", "bytes": "1200", "dir": "out", "protocol": "tcp"}), out)
	a.ObserveUnit(unitEv(at.Add(2*time.Minute), "ebpf.net", "net_bytes", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "src_port": "40000", "bytes": "300", "dir": "in", "protocol": "tcp"}), out)
	// inbound accepts: public /24 bucket, private, loopback.
	for _, peer := range []string{"203.0.113.7", "203.0.113.200", "198.51.100.9", "192.168.1.20", "127.0.0.1"} {
		a.ObserveUnit(unitEv(at.Add(3*time.Minute), "ebpf.net", "net_accept", map[string]string{"dst_ip": peer, "dst_port": "51000", "src_port": "443", "direction": "inbound"}), o)
	}
	// bytes on an accepted socket must NOT become an outbound destination.
	in := o
	in.FlowKnown, in.FlowInbound = true, true
	a.ObserveUnit(unitEv(at.Add(4*time.Minute), "ebpf.net", "net_bytes", map[string]string{"dst_ip": "203.0.113.7", "dst_port": "51000", "src_port": "443", "bytes": "5000", "dir": "out"}), in)
	// bytes with unknown origin are never guessed.
	a.ObserveUnit(unitEv(at.Add(4*time.Minute), "ebpf.net", "net_bytes", map[string]string{"dst_ip": "8.8.8.8", "dst_port": "53", "bytes": "77", "dir": "out"}), o)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "443", "protocol": "tcp"}), o)

	w := onlyWindow(t, a.FlushAll())
	if len(w.NetOut) != 2 {
		t.Fatalf("outbound destinations %v", w.NetOut)
	}
	d := w.NetOut["10.0.0.5|5432|tcp"]
	if d == nil || d.Proto != "tcp" || d.Transport != "tcp" || d.Connects != 1 || d.ConnectSyscalls != 0 || d.BytesOut != 1200 || d.BytesIn != 300 {
		t.Fatalf("dest %+v", d)
	}
	// The bare connect() syscall names no transport: it is its own record,
	// never folded into TCP.
	if u := w.NetOut["10.0.0.5|5432|unknown"]; u == nil || u.ConnectSyscalls != 1 || u.Proto != "" || u.BytesOut != 0 {
		t.Fatalf("unknown-transport record %+v", u)
	}
	if strings.Join(d.Names, ",") != "db.internal" || strings.Join(d.SNIs, ",") != "db.internal" || NameMatch(d.Names, d.SNIs) != "match" {
		t.Fatalf("names %v snis %v", d.Names, d.SNIs)
	}
	if w.NetIn["tcp:443|public|203.0.113.0/24"] == nil || w.NetIn["tcp:443|public|203.0.113.0/24"].Accepts != 2 || w.NetIn["tcp:443|public|203.0.113.0/24"].BytesOut != 5000 {
		t.Fatalf("public bucket %+v", w.NetIn)
	}
	if w.NetIn["tcp:443|private|192.168.1.0/24"] == nil || w.NetIn["tcp:443|loopback|loopback"] == nil || len(w.NetIn) != 4 {
		t.Fatalf("buckets %+v", w.NetIn)
	}
	for k := range w.NetIn {
		if strings.Contains(k, "203.0.113.7") {
			t.Fatal("raw public peer IP stored")
		}
	}
	if w.UnattributedFlowBytes != 77 || w.ListenPorts["tcp:443"] != 1 || w.Endpoints["10.0.0.0/16:5432"] != 2 {
		t.Fatalf("unattributed=%d listen=%v endpoints=%v", w.UnattributedFlowBytes, w.ListenPorts, w.Endpoints)
	}
	if NameMatch([]string{"a.example"}, []string{"b.example"}) != "mismatch" || NameMatch(nil, []string{"x"}) != "unknown" {
		t.Fatal("name match")
	}
}

func TestUnitExecFileSecretDBFeatures(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("php-fpm.service")
	exec := o
	exec.ExeSHA256, exec.ParentSHA256, exec.ParentComm = testSHA2, testSHA, "php-fpm"
	for i := 0; i < 3; i++ {
		e := unitEv(at, "ebpf.proc", "proc_spawn", map[string]string{"argv": fmt.Sprintf("/usr/bin/convert /tmp/upload-%d.png -resize 80x%d /var/www/cache/%d.jpg", i, 60+i, i)})
		e.Image = "/usr/bin/convert"
		a.ObserveUnit(e, exec)
	}
	// File opens by asset class + exact sensitive paths.
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/etc/php/8.2/fpm/php.ini", "flags": "0x0"}), withClass(o, "config"))
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/var/www/html/index.php", "flags": "0x0"}), withClass(o, "code_root"))
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/tmp/sess_1", "flags": "0x241"}), withClass(o, "temp"))
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/etc/cron.d/evil", "flags": "0x241"}), withClass(o, "persistence_surface"))
	sec := withClass(o, "secret_file")
	sec.SecretClass = "secret_file"
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/etc/shadow", "flags": "0x0"}), sec)
	a.ObserveUnit(unitEv(at, "ebpf", "db_query", map[string]string{"db_engine": "mysql", "db_verb": "SELECT", "db_object": "wp_posts"}), o)

	ws := a.FlushAll()
	var child, parent *Window
	for _, w := range ws {
		if w.Subject.Version == testSHA2 {
			child = w
		} else {
			parent = w
		}
	}
	if child == nil || parent == nil {
		t.Fatalf("profiles %d", len(ws))
	}
	x := child.Execs[testSHA2+"|/usr/bin/convert"]
	if x == nil || x.Count != 3 || x.ParentSHAs[0] != testSHA || x.ParentComms[0] != "php-fpm" {
		t.Fatalf("exec %+v", x)
	}
	if len(x.Shapes) != 1 || x.Shapes["/usr/bin/convert <tmp> -resize <arg> /var/www/cache/<n>.jpg"] != 3 {
		t.Fatalf("shapes %v", x.Shapes)
	}
	want := map[string]uint64{"read:config": 1, "read:code_root": 1, "write:temp": 1, "write:persistence_surface": 1, "read:secret_file": 1}
	for k, v := range want {
		if parent.FileAccess[k] != v {
			t.Fatalf("file access %v", parent.FileAccess)
		}
	}
	if parent.SensitiveFiles["/etc/cron.d/evil"] == nil || parent.SensitiveFiles["/etc/cron.d/evil"].Writes != 1 || parent.SensitiveFiles["/etc/php/8.2/fpm/php.ini"].Class != "config" || parent.SensitiveFiles["/etc/shadow"].Reads != 1 {
		t.Fatalf("sensitive %v", parent.SensitiveFiles)
	}
	if _, ok := parent.SensitiveFiles["/var/www/html/index.php"]; ok {
		t.Fatal("non-sensitive class stored an exact path")
	}
	if parent.SecretAccess["secret_file|/etc/shadow"] != 1 || parent.DBOps["mysql|SELECT|wp_posts"] != 1 {
		t.Fatalf("secret %v db %v", parent.SecretAccess, parent.DBOps)
	}
	if parent.UIDs[33] == 0 || parent.Syscalls["ebpf.file:file_open"] != 5 {
		t.Fatalf("uids %v families %v", parent.UIDs, parent.Syscalls)
	}
}

func withClass(o UnitObservation, c string) UnitObservation { o.AssetClass = c; return o }

func TestNormalizeArgv(t *testing.T) {
	cases := map[string]string{
		"/usr/bin/curl -s http://10.1.2.3:8080/x":                            "/usr/bin/curl -s <arg>",
		"sh -c 'echo hello world' --id 3f2504e0-4f89-11d3-9a0c-0305e82c3301": "sh -c <str> --id <uuid>",
		"/usr/bin/git cat-file blob deadbeef0123456789abcdef":                "/usr/bin/git <arg> <arg> <hex>",
		"worker --tmp=/var/tmp/job.42 --port 9000":                           "worker --tmp=<tmp> --port <n>",
		"python3 \"unterminated arg":                                         "python<n> <str>",
		"":                                                                   "",
	}
	for in, want := range cases {
		if got := NormalizeArgv(in); got != want {
			t.Errorf("NormalizeArgv(%q) = %q want %q", in, got, want)
		}
	}
	long := NormalizeArgv(strings.Repeat("arg ", 40))
	if !strings.HasSuffix(long, "<+24>") || len(long) > unitMaxShapeBytes {
		t.Fatalf("bounded shape %q", long)
	}
	if !FileOpenIsWrite("0x241") || FileOpenIsWrite("0x0") || !FileOpenIsWrite("0x2") || FileOpenIsWrite("0x80000") {
		t.Fatal("open flag classification")
	}
	if c, b := PeerBucket(net.ParseIP("100.64.1.2")); c != "private" || b != "100.64.1.0/24" {
		t.Fatalf("cgnat %s %s", c, b)
	}
	if c, b := PeerBucket(net.ParseIP("2001:db8:1:2::5")); c != "public" || b != "2001:db8:1::/48" {
		t.Fatalf("v6 %s %s", c, b)
	}
}

func TestUnitBoundsAndOverflow(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("crawler.service")
	for i := 0; i < unitMaxNetOut+10; i++ {
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": fmt.Sprintf("10.%d.%d.1", i/200, i%200), "dst_port": "443", "src_port": "1"}), o)
	}
	for i := 0; i < unitMaxNetIn+50; i++ {
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_accept", map[string]string{"dst_ip": fmt.Sprintf("198.%d.%d.9", 18+i/250, i%250), "dst_port": "1", "src_port": "80"}), o)
	}
	w := onlyWindow(t, a.FlushAll())
	if len(w.NetOut) != unitMaxNetOut || w.DroppedFeatures["net_out"] != 10 || !w.Incomplete || !hasReason(w, "overflow:net_out") {
		t.Fatalf("net_out overflow: len=%d dropped=%v incomplete=%v reasons=%v", len(w.NetOut), w.DroppedFeatures, w.Incomplete, w.IncompleteReasons)
	}
	roll := w.NetIn["tcp:80|public|*"]
	var total uint64
	for _, s := range w.NetIn {
		total += s.Accepts
	}
	if roll == nil || roll.Accepts != 50 || total != unitMaxNetIn+50 || hasReason(w, "overflow:net_in") || w.DroppedFeatures["net_in_bucket"] != 50 {
		t.Fatalf("net_in rollup %+v total=%d reasons=%v", roll, total, w.IncompleteReasons)
	}
	if WindowComplete(w) {
		t.Fatal("overflowed window counted as evidence")
	}
	// Memory budget: a tiny budget degrades to visible loss, never growth.
	b := NewAggregator(Config{UnitLearning: true, MaxBytes: 4096})
	for i := 0; i < 100; i++ {
		b.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": fmt.Sprintf("10.0.%d.1", i), "dst_port": "443"}), o)
	}
	if st := b.Stats(); st.MemoryBytes > 4096 || st.DroppedFeatures == 0 {
		t.Fatalf("budget not enforced: %+v", st)
	}
}

func hasReason(w *Window, r string) bool {
	for _, x := range w.IncompleteReasons {
		if x == r {
			return true
		}
	}
	return false
}

func sample(at time.Time, kv ...any) LossSample {
	s := LossSample{At: at, Counters: map[string]uint64{}}
	for i := 0; i+1 < len(kv); i += 2 {
		s.Counters[kv[0+i].(string)] = uint64(kv[i+1].(int))
	}
	return s
}

func TestUnitCleanWindowLossMarking(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	o := svcObs("nginx.service")
	ev := unitEv(hour.Add(20*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"})

	run := func(samples ...LossSample) *Window {
		a := newUnitAgg()
		for i, s := range samples {
			if i == 1 {
				a.ObserveUnit(ev, o)
			}
			a.RecordLossSample(s)
		}
		if len(samples) < 2 {
			a.ObserveUnit(ev, o)
		}
		return onlyWindow(t, a.FlushReady(hour.Add(3*time.Hour)))
	}
	// Clean: sample before the hour, sample after, no counter moved.
	w := run(sample(hour.Add(-30*time.Second), "sensor:ebpf", 5), sample(hour.Add(30*time.Minute), "sensor:ebpf", 5), sample(hour.Add(2*time.Hour+time.Minute), "sensor:ebpf", 5))
	if !WindowComplete(w) || w.Validity == nil || !w.Validity.LossCheckFrom.Before(hour) || w.Validity.LossCheckTo.Before(hour.Add(time.Hour)) {
		t.Fatalf("clean window not complete: %+v %v", w.Validity, w.IncompleteReasons)
	}
	// Loss during the window marks it incomplete with the counter delta.
	w = run(sample(hour.Add(-30*time.Second), "sensor:ebpf", 5, "sensor:ebpf:fork_rate_limited", 0), sample(hour.Add(30*time.Minute), "sensor:ebpf", 5), sample(hour.Add(2*time.Hour), "sensor:ebpf", 9, "sensor:ebpf:fork_rate_limited", 2))
	if WindowComplete(w) || !hasReason(w, "telemetry_loss:sensor:ebpf") || !hasReason(w, "telemetry_loss:sensor:ebpf:fork_rate_limited") || w.Validity.LossDelta["sensor:ebpf"] != 4 {
		t.Fatalf("loss not marked: %v %+v", w.IncompleteReasons, w.Validity)
	}
	// Loss that happened BEFORE the first event of the hour still counts.
	w = run(sample(hour.Add(-30*time.Second), "x", 0), sample(hour.Add(10*time.Minute), "x", 3), sample(hour.Add(2*time.Hour), "x", 3))
	if WindowComplete(w) || !hasReason(w, "telemetry_loss:x") {
		t.Fatalf("early-hour loss missed: %v", w.IncompleteReasons)
	}
	// Daemon started mid-hour: no pre-hour sample, cannot prove coverage.
	w = run(sample(hour.Add(15*time.Minute), "x", 0), sample(hour.Add(2*time.Hour), "x", 0))
	if WindowComplete(w) || !hasReason(w, "loss_baseline_unavailable") {
		t.Fatalf("mid-hour start counted: %v", w.IncompleteReasons)
	}
	// No loss sampling at all is never complete.
	w = run()
	if WindowComplete(w) || !hasReason(w, "loss_baseline_unavailable") {
		t.Fatalf("unsampled counted: %v", w.IncompleteReasons)
	}
	// Counter reset (restarted source) and degraded accounting.
	w = run(sample(hour.Add(-time.Second), "x", 9), sample(hour.Add(time.Minute), "x", 9), sample(hour.Add(2*time.Hour), "x", 1))
	if WindowComplete(w) || !hasReason(w, "loss_counter_reset:x") {
		t.Fatalf("reset: %v", w.IncompleteReasons)
	}
	deg := sample(hour.Add(40*time.Minute), "x", 0)
	deg.Degraded = []string{"sensor:ebpf:kernel_loss_unknown"}
	w = run(sample(hour.Add(-time.Second), "x", 0), deg, sample(hour.Add(2*time.Hour), "x", 0))
	if WindowComplete(w) || !hasReason(w, "loss_accounting_degraded:sensor:ebpf:kernel_loss_unknown") {
		t.Fatalf("degraded: %v", w.IncompleteReasons)
	}
	// Aggregator's own dropped events are a loss counter.
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, MaxWindows: 1})
	a.RecordLossSample(sample(hour.Add(-time.Second)))
	a.ObserveUnit(ev, o)
	other := o
	other.ExeSHA256 = testSHA2
	a.ObserveUnit(ev, other) // window capacity exhausted -> dropped event, tainting this unit-hour
	a.RecordLossSample(sample(hour.Add(2 * time.Hour)))
	w = onlyWindow(t, a.FlushReady(hour.Add(3*time.Hour)))
	if WindowComplete(w) || !hasReason(w, "unit_events_unattributed:window_capacity") {
		t.Fatalf("self drop: %v", w.IncompleteReasons)
	}
	// Shutdown flush of a still-open hour is incomplete.
	b := newUnitAgg()
	now := time.Now().UTC()
	b.RecordLossSample(sample(now.Truncate(time.Hour).Add(-time.Second)))
	b.ObserveUnit(unitEv(now, "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), o)
	if w := onlyWindow(t, b.FlushAll()); WindowComplete(w) || !hasReason(w, "flushed_before_window_end") {
		t.Fatalf("shutdown flush: %v", w.IncompleteReasons)
	}
}

func readyWindows(start time.Time, days []int, complete bool) []*Window {
	var out []*Window
	for _, d := range days {
		w := &Window{Binary: "nginx.service", Subject: UnitSubject("nginx.service", testSHA), Hour: start.AddDate(0, 0, d).Truncate(time.Hour), Validity: &WindowValidity{Version: 1, Complete: complete}}
		if !complete {
			w.Incomplete = true
			w.IncompleteReasons = []string{"telemetry_loss:sensor:ebpf"}
		}
		out = append(out, w)
	}
	return out
}

func noIncidents(*Subject) ([]string, error) { return nil, nil }

func TestUnitReadinessRule(t *testing.T) {
	start := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	p := UnitReadinessPolicy{}
	// 6 days elapsed, 6 complete active days -> not ready (duration).
	r := ReadinessFromWindows("nginx.service", testSHA, readyWindows(start, []int{0, 1, 2, 3, 4, 5}, true), start.AddDate(0, 0, 6), 14, p, noIncidents)
	if r.Ready || r.ActiveDays != 6 || !strings.Contains(strings.Join(r.Blockers, ";"), "learning duration") {
		t.Fatalf("6 days: %+v", r)
	}
	// 7 days elapsed, 4 active days -> not ready.
	r = ReadinessFromWindows("nginx.service", testSHA, readyWindows(start, []int{0, 2, 4, 6}, true), start.AddDate(0, 0, 7).Add(time.Hour), 14, p, noIncidents)
	if r.Ready || r.ActiveDays != 4 || !strings.Contains(strings.Join(r.Blockers, ";"), "complete active days 4 < 5") {
		t.Fatalf("7d/4: %+v", r)
	}
	// 7 days, 5 complete active days -> ready.
	ws := readyWindows(start, []int{0, 1, 3, 5, 6}, true)
	r = ReadinessFromWindows("nginx.service", testSHA, ws, start.AddDate(0, 0, 7).Add(time.Hour), 14, p, noIncidents)
	if !r.Ready || r.ActiveDays != 5 || len(r.Blockers) != 0 || r.CompleteWindows != 5 {
		t.Fatalf("7d/5: %+v", r)
	}
	// Incomplete windows on extra days never count.
	mixed := append(readyWindows(start, []int{0, 1, 3, 5}, true), readyWindows(start, []int{2, 4, 6}, false)...)
	r = ReadinessFromWindows("nginx.service", testSHA, mixed, start.AddDate(0, 0, 8), 14, p, noIncidents)
	if r.Ready || r.ActiveDays != 4 || r.ObservedDays != 7 || r.IncompleteWindows != 3 || r.IncompleteReasons["telemetry_loss:sensor:ebpf"] != 3 {
		t.Fatalf("incomplete counted: %+v", r)
	}
	// Excluded (risk verdict) windows never count.
	ex := readyWindows(start, []int{0, 1, 2, 3, 4}, true)
	ex[4].LearningExcluded, ex[4].LearningExclusionReason = true, "suspicious behavior verdict"
	r = ReadinessFromWindows("nginx.service", testSHA, ex, start.AddDate(0, 0, 8), 14, p, noIncidents)
	if r.Ready || r.ExcludedWindows != 1 || r.ActiveDays != 4 {
		t.Fatalf("excluded counted: %+v", r)
	}
	// Open learning incident blocks; unavailable incident state blocks.
	r = ReadinessFromWindows("nginx.service", testSHA, ws, start.AddDate(0, 0, 8), 14, p, func(*Subject) ([]string, error) { return []string{"INC1"}, nil })
	if r.Ready || len(r.OpenIncidents) != 1 || !strings.Contains(strings.Join(r.Blockers, ";"), "open learning incident INC1") {
		t.Fatalf("incident: %+v", r)
	}
	if r = ReadinessFromWindows("nginx.service", testSHA, ws, start.AddDate(0, 0, 8), 14, p, nil); r.Ready {
		t.Fatal("missing incident state treated as clean")
	}
}

func TestScorerOpenIncidentsScopeUnits(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	if ids, err := s.OpenLearningIncidentIDs(UnitSubject("nginx.service", testSHA)); err != nil || len(ids) != 0 {
		t.Fatalf("%v %v", ids, err)
	}
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Application: "nginx.service"}, "test", "suspected poisoning", "ev1")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := s.OpenLearningIncidentIDs(UnitSubject("nginx.service", testSHA2))
	if err != nil || len(ids) != 1 || ids[0] != r.ID {
		t.Fatalf("unit incident not matched: %v %v", ids, err)
	}
	if ids, _ := s.OpenLearningIncidentIDs(UnitSubject("sshd.service", testSHA)); len(ids) != 0 {
		t.Fatalf("incident leaked to other unit: %v", ids)
	}
	if err := s.UnitLearningAllowed(UnitSubject("nginx.service", testSHA), time.Now()); err == nil {
		t.Fatal("subject gate ignored incident")
	}
}

// A window persisted before L1 (no unit fields) must still decode and must
// be ignored by unit history readers.
func TestUnitBackwardCompatOldWindowFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "legacy_window_v0.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var w Window
	if err := json.Unmarshal([]byte(strings.SplitN(string(raw), "\n", 2)[0]), &w); err != nil {
		t.Fatal(err)
	}
	if w.Binary != "/usr/sbin/nginx" || w.Endpoints["93.184.0.0/16:443"] != 3 || w.NetOut != nil || w.Validity != nil {
		t.Fatalf("legacy decode %+v", w)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "2026-11-28.jsonl"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	errs, err := WalkUnitHistory(dir, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC), 14, func(*Window) { n++ })
	if err != nil || len(errs) != 0 || n != 0 {
		t.Fatalf("legacy windows leaked into unit history: n=%d errs=%v err=%v", n, errs, err)
	}
	// The legacy scorer still loads the same history.
	s := NewScorer(ScorerConfig{BaselineDir: dir, LookbackDays: 30})
	if got, err := s.LoadBaseline(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)); err != nil || got != 1 {
		t.Fatalf("legacy load %d %v", got, err)
	}
}

func TestUnitStoreDayCapAndDossier(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	hour := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	a := newUnitAgg()
	o := svcObs("nginx.service")
	o.DNSName, o.FlowKnown = "api.example.com", true
	for day := 0; day < 8; day++ {
		h := hour.AddDate(0, 0, day)
		a.RecordLossSample(sample(h.Add(-time.Second), "sensor:ebpf", 1))
		a.ObserveUnit(unitEv(h.Add(5*time.Minute), "ebpf.net", "net_connect", map[string]string{"dst_ip": "93.184.216.34", "dst_port": "443", "src_port": "40000"}), o)
		a.ObserveUnit(unitEv(h.Add(6*time.Minute), "ebpf.net", "net_accept", map[string]string{"dst_ip": "203.0.113.5", "dst_port": "50000", "src_port": "443"}), o)
		loss := 1
		if day == 3 {
			loss = 2 // telemetry loss on day 3
		}
		a.RecordLossSample(sample(h.Add(2*time.Hour), "sensor:ebpf", loss))
		st.WriteSync(a.FlushReady(h.Add(3 * time.Hour)))
		a.RecordLossSample(sample(h.Add(3*time.Hour), "sensor:ebpf", 1)) // counter re-based for the next day
	}
	st.Stop()
	d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: hour.AddDate(0, 0, 8), Incidents: noIncidents, Reputation: func(q string) *ReputationNote {
		if q == "93.184.216.34" {
			return &ReputationNote{Query: q, Strength: "none", Ranked: true}
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Profiles) != 1 || d.Assurance != UnitAssuranceLabel {
		t.Fatalf("dossier %+v", d)
	}
	p := d.Profiles[0]
	// Only day 3's window saw loss; it is retained but not evidence.
	if p.Readiness.Windows != 8 || p.Readiness.CompleteWindows != 7 || p.Readiness.IncompleteWindows != 1 || p.Readiness.IncompleteReasons["telemetry_loss:sensor:ebpf"] != 1 {
		t.Fatalf("readiness %+v", p.Readiness)
	}
	if p.Readiness.ActiveDays != 7 || !p.Readiness.Ready {
		t.Fatalf("readiness %+v", p.Readiness)
	}
	if len(p.Outbound) != 1 || p.Outbound[0].Connects != 8 || p.Outbound[0].Names[0] != "api.example.com" || p.Outbound[0].ActiveDays != p.Readiness.ActiveDays || len(p.Outbound[0].Reputation) != 1 {
		t.Fatalf("outbound %+v", p.Outbound[0])
	}
	if len(p.Inbound) != 1 || p.Inbound[0].Bucket != "203.0.113.0/24" || p.Inbound[0].Accepts != 8 {
		t.Fatalf("inbound %+v", p.Inbound)
	}
	if p.HourWindows[10] != 8 || p.HourOfDay[10] != 16 || len(p.Incomplete) == 0 {
		t.Fatalf("hours %v %v incomplete %v", p.HourWindows, p.HourOfDay, p.Incomplete)
	}
	rep, err := BuildUnitsReport(DossierOptions{Dir: dir, Now: hour.AddDate(0, 0, 8), Incidents: noIncidents})
	if err != nil || len(rep.Units) != 1 || rep.Units[0].ReadyProfiles != 1 {
		t.Fatalf("units %+v %v", rep, err)
	}

	// Day cap: windows beyond the budget are dropped and counted.
	capDir := t.TempDir()
	cs, err := NewStore(capDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs.SetMaxDayBytes(1500)
	w := &Window{Binary: "x.service", Subject: UnitSubject("x.service", testSHA), Hour: hour}
	cs.WriteSync([]*Window{w, w, w, w, w})
	cs.Stop()
	if s := cs.Stats(); s.DayCapped == 0 || s.Written == 0 || s.Written+s.DayCapped != 5 {
		t.Fatalf("day cap %+v", s)
	}
}

// TestUnitSaturatedWindowSize documents the worst-case on-disk size of one
// window with every critical map at its cap (used for the disk estimate).
func TestUnitSaturatedWindowSize(t *testing.T) {
	a := NewAggregator(Config{UnitLearning: true, MaxBytes: 256 << 20})
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("busy.service")
	o.FlowKnown, o.DNSName, o.SNI = true, "some-long-service-name.region.example-cloud.com", "some-long-service-name.region.example-cloud.com"
	for i := 0; i < unitMaxNetOut; i++ {
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": fmt.Sprintf("10.%d.%d.1", i/200, i%200), "dst_port": "443", "src_port": "1"}), o)
	}
	for i := 0; i < unitMaxNetIn; i++ {
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_accept", map[string]string{"dst_ip": fmt.Sprintf("198.%d.%d.9", 18+i/250, i%250), "src_port": "443"}), o)
	}
	for i := 0; i < unitMaxExecs; i++ {
		ex := o
		ex.ExeSHA256 = fmt.Sprintf("%064x", i+10)
		ex.ParentSHA256 = testSHA
		for s := 0; s < unitMaxShapesPerExec; s++ {
			e := unitEv(at, "ebpf.proc", "proc_spawn", map[string]string{"argv": fmt.Sprintf("/usr/lib/tool%d/bin/helper-%c --mode alpha%c --config /etc/tool/conf.d/site.conf --verbose", i, 'a'+s, 'a'+s)})
			e.Image = fmt.Sprintf("/usr/lib/tool/bin/helper-%d", i)
			a.ObserveUnit(e, ex)
		}
	}
	for i := 0; i < unitMaxSensitiveFiles; i++ {
		a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": fmt.Sprintf("/etc/tool/conf.d/site-%03d.conf", i), "flags": "0x0"}), withClass(o, "config"))
	}
	var size, largest int
	ws := a.FlushAll()
	for _, w := range ws {
		b, _ := json.Marshal(w)
		size += len(b)
		if len(b) > largest {
			largest = len(b)
		}
	}
	t.Logf("saturated unit-hour JSON: %d bytes across %d profiles; largest single profile-hour window %d bytes", size, len(ws), largest)
	// A typical web-service hour: 6 destinations, 3 inbound buckets, a few
	// file classes and config paths.
	b := newUnitAgg()
	for i := 0; i < 6; i++ {
		b.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": fmt.Sprintf("10.0.0.%d", i), "dst_port": "443", "src_port": "1"}), o)
	}
	for i := 0; i < 3; i++ {
		b.ObserveUnit(unitEv(at, "ebpf.net", "net_accept", map[string]string{"dst_ip": fmt.Sprintf("198.18.%d.9", i), "src_port": "443"}), o)
	}
	for i := 0; i < 4; i++ {
		b.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": fmt.Sprintf("/etc/nginx/conf.d/%d.conf", i), "flags": "0x0"}), withClass(o, "config"))
	}
	typical, _ := json.Marshal(onlyWindow(t, b.FlushAll()))
	t.Logf("typical profile-hour window: %d bytes", len(typical))
	if size > 2<<20 {
		t.Fatalf("saturated window larger than expected: %d", size)
	}
}

func TestUnitAdmissionExclusionsKeepObservation(t *testing.T) {
	gateErr := fmt.Errorf("learning excluded by incident INC9")
	a := NewAggregator(Config{UnitLearning: true, SubjectGate: func(s *Subject, _ time.Time) error {
		if s.Application == "nginx.service" {
			return gateErr
		}
		return nil
	}})
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	ev := unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "443", "src_port": "1"})
	a.ObserveUnit(ev, svcObs("nginx.service"))
	risky := svcObs("cron.service")
	risky.RiskExclusion = "suspicious behavior verdict"
	a.ObserveUnit(ev, risky)
	ws := a.FlushAll()
	if len(ws) != 2 {
		t.Fatalf("windows %d", len(ws))
	}
	for _, w := range ws {
		if !w.LearningExcluded || len(w.NetOut) != 1 || WindowComplete(w) {
			t.Fatalf("exclusion must keep observation but never count: %+v", w)
		}
		want := map[string]string{"nginx.service": gateErr.Error(), "cron.service": "suspicious behavior verdict"}[w.Subject.Application]
		if w.LearningExclusionReason != want {
			t.Fatalf("reason %q want %q", w.LearningExclusionReason, want)
		}
	}
}
