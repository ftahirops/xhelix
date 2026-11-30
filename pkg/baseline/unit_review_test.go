package baseline

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Review fixes for Phase L1 (unit learning). Each test fails on the
// pre-fix code.

func unitObsFor(unit, sha string) UnitObservation {
	o := svcObs(unit)
	o.ExeSHA256 = sha
	return o
}

// cleanSamples brackets hour with an untouched loss counter.
func cleanAgg(cfg Config, hour time.Time) *Aggregator {
	cfg.UnitLearning = true
	if cfg.KeepHours == 0 {
		cfg.KeepHours = 2
	}
	a := NewAggregator(cfg)
	a.RecordLossSample(sample(hour.Add(-time.Second), "sensor:ebpf", 1))
	return a
}

func closeAndFlush(t *testing.T, a *Aggregator, hour time.Time) map[string]*Window {
	t.Helper()
	a.RecordLossSample(sample(hour.Add(2*time.Hour+10*time.Minute), "sensor:ebpf", 1))
	out := map[string]*Window{}
	for _, w := range a.FlushReady(hour.Add(3 * time.Hour)) {
		out[w.Binary+"|"+w.Subject.Version] = w
	}
	return out
}

// Fix 1: a service unit's event without a verified digest is a loss signal
// for THAT unit only.
func TestUnitNoDigestTaintsOnlyItsUnit(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	a := cleanAgg(Config{}, hour)
	ev := unitEv(hour.Add(10*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"})
	a.ObserveUnit(ev, unitObsFor("a.service", testSHA))
	a.ObserveUnit(ev, unitObsFor("b.service", testSHA))
	nodigest := unitObsFor("a.service", "")
	a.ObserveUnit(unitEv(hour.Add(20*time.Minute), "ebpf.file", "file_open", map[string]string{"path": "/etc/shadow"}), nodigest)
	ws := closeAndFlush(t, a, hour)
	wa, wb := ws["a.service|"+testSHA], ws["b.service|"+testSHA]
	if wa == nil || wb == nil {
		t.Fatalf("windows %v", ws)
	}
	if WindowComplete(wa) || !hasReason(wa, "unit_events_unattributed:"+UnitSkipNoDigest) {
		t.Fatalf("unit with unlearnable event counted complete: %v", wa.IncompleteReasons)
	}
	if !WindowComplete(wb) {
		t.Fatalf("other unit poisoned: %v", wb.IncompleteReasons)
	}
}

// Fix 1: an event whose unit cannot be determined is a global loss; one
// whose kernel cgroup id was seen for a unit taints that unit.
func TestUnitUnattributedEventsAreLoss(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ev := unitEv(hour.Add(10*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"})
	ev.CGroupID = 77

	// cgroup unreadable, cgroup id unknown -> every unit window incomplete.
	a := cleanAgg(Config{}, hour)
	a.ObserveUnit(ev, unitObsFor("a.service", testSHA))
	evB := ev
	evB.CGroupID = 88
	a.ObserveUnit(evB, unitObsFor("b.service", testSHA))
	lost := ev
	lost.CGroupID = 99
	a.ObserveUnit(lost, UnitObservation{CGroupClass: "unknown", ExeSHA256: testSHA})
	for k, w := range closeAndFlush(t, a, hour) {
		if WindowComplete(w) || !hasReason(w, "telemetry_loss:"+UnattributedLossCounter) {
			t.Fatalf("%s: unattributed unit event not a loss: %v", k, w.IncompleteReasons)
		}
	}

	// Exited process (cgroup no longer readable) in a.service's cgroup.
	a = cleanAgg(Config{}, hour)
	a.ObserveUnit(ev, unitObsFor("a.service", testSHA))
	a.ObserveUnit(evB, unitObsFor("b.service", testSHA))
	gone := ev
	gone.Time = hour.Add(30 * time.Minute)
	a.ObserveUnit(gone, UnitObservation{CGroupClass: "kernel"})
	ws := closeAndFlush(t, a, hour)
	if w := ws["a.service|"+testSHA]; WindowComplete(w) || !hasReason(w, "unit_events_unattributed:"+UnitSkipKernel) {
		t.Fatalf("exited unit process not tainting its unit: %v", w.IncompleteReasons)
	}
	if w := ws["b.service|"+testSHA]; !WindowComplete(w) {
		t.Fatalf("other unit poisoned: %v", w.IncompleteReasons)
	}
	// A host-level record (no pid, no cgroup) is not unit activity.
	a = cleanAgg(Config{}, hour)
	a.ObserveUnit(ev, unitObsFor("a.service", testSHA))
	host := ev
	host.PID, host.CGroupID = 0, 0
	a.ObserveUnit(host, UnitObservation{})
	if w := closeAndFlush(t, a, hour)["a.service|"+testSHA]; !WindowComplete(w) {
		t.Fatalf("host-level event poisoned unit: %v", w.IncompleteReasons)
	}
}

// Fix 1: ignore list never matches process-controlled comm/image.
func TestUnitIgnoreMatchesOnlyBoundPathOrUnit(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ev := unitEv(hour.Add(10*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"})
	ev.Comm, ev.Image = "sshd", "sshd"
	a := NewAggregator(Config{UnitLearning: true, IgnoreBinaries: map[string]bool{"sshd": true}})
	a.ObserveUnit(ev, unitObsFor("web.service", testSHA))
	if st := a.Stats(); st.UnitSkipped[UnitSkipIgnored] != 0 || st.UnitObserved != 1 {
		t.Fatalf("comm/image selected the ignore list: %+v", st.UnitSkipped)
	}
	b := NewAggregator(Config{UnitLearning: true, IgnoreBinaries: map[string]bool{"/usr/sbin/nginx": true, "db.service": true}})
	b.ObserveUnit(ev, unitObsFor("web.service", testSHA)) // ExePath /usr/sbin/nginx, digest-bound
	b.ObserveUnit(ev, unitObsFor("db.service", testSHA))
	if st := b.Stats(); st.UnitSkipped[UnitSkipIgnored] != 2 {
		t.Fatalf("bound path / unit ignore not applied: %+v", st.UnitSkipped)
	}
}

// Fix 2: argv shapes never store secrets.
func TestNormalizeArgvRedactsSecrets(t *testing.T) {
	cases := map[string]string{
		"mysql -uroot -pSecretWord wordpress":            "mysql -uroot -p<arg> <arg>",
		"mysqladmin --password hunter2 status":           "mysqladmin --password <arg> <arg>",
		"app --token=abcdefghij --verbose":               "app --token=<arg> --verbose",
		"curl https://user:pass@example.com/x":           "curl <arg>",
		`curl -H "Authorization: Bearer x" https://h/x`:  "curl -H <str> <arg>",
		"curl -H Authorization: Bearer sekrit https://h": "curl -H <arg> <arg> <arg> <arg>",
		"redis-cli -aMyRedisPass ping":                   "redis-cli -a<arg> <arg>",
		"nginx -c /etc/nginx/nginx.conf":                 "nginx -c /etc/nginx/nginx.conf",
		"app --key-file /etc/ssl/private/app.key":        "app --key-file <arg>",
		"java -Dpassword=x -jar /opt/app/app.jar":        "java -D<arg> -jar /opt/app/app.jar",
		"find /var/www/html -path x -print":              "find /var/www/html -path <arg> -print",
		"https://u:p@h/run --x":                          "https://<redacted>@h/run --x",
		"app --session abc /home/alice/notes.txt":        "app --session <arg> <arg>",
	}
	for in, want := range cases {
		got := NormalizeArgv(in)
		if got != want {
			t.Errorf("NormalizeArgv(%q) = %q want %q", in, got, want)
		}
		for _, secret := range []string{"SecretWord", "hunter2", "abcdefghij", "user:pass", "sekrit", "Bearer", "MyRedisPass", "alice", "u:p@"} {
			if strings.Contains(got, secret) {
				t.Errorf("NormalizeArgv(%q) leaked %q: %q", in, secret, got)
			}
		}
	}
}

// Fix 3: the unit is the FIRST non-.slice segment under /system.slice.
func TestUnitFromCgroupFirstServiceSegment(t *testing.T) {
	cases := []struct{ path, want, skip string }{
		{"/system.slice/docker.service/nginx.service", "docker.service", ""},
		{"/system.slice/app.slice/web.service", "web.service", ""},
		{"/system.slice/a.slice/b.slice/web.service/sub/x.service", "web.service", ""},
		{"/system.slice/app.slice/", "", UnitSkipInvalidUnit},
		{"/system.slice/foo.scope/bar.service", "", UnitSkipNotService},
		{"/system.slice/app.slice", "", UnitSkipNotService},
		{"/system.slice/worker@3.service", "worker@.service", ""},
	}
	for _, c := range cases {
		got, skip := UnitFromCgroup("system", c.path)
		if got != c.want || skip != c.skip {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", c.path, got, skip, c.want, c.skip)
		}
	}
}

// Fix 4: control characters are rejected at insert.
func TestUnitFeatureKeysRejectControlChars(t *testing.T) {
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	a := newUnitAgg()
	o := svcObs("web.service")
	o.FlowKnown, o.DNSName, o.SNI = true, "evil\x1b[2Jcom", "ok.example.com\x9b"
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "93.184.216.34", "dst_port": "443", "src_port": "1"}), o)
	sens := withClass(svcObs("web.service"), "secret_file")
	sens.SecretClass = "secret_file"
	a.ObserveUnit(unitEv(at, "ebpf.file", "file_open", map[string]string{"path": "/etc/\x1b]0;pwn\x07", "flags": "0x0"}), sens)
	a.ObserveUnit(unitEv(at, "ebpf", "db_query", map[string]string{"db_engine": "mysql", "db_verb": "SELECT", "db_object": "t\x1b[31m"}), svcObs("web.service"))
	ex := svcObs("web.service")
	ex.ParentComm = "x\x1b[1m"
	e := unitEv(at, "ebpf.proc", "proc_spawn", map[string]string{"argv": "/usr/bin/x --a\x1b[0m"})
	e.Image = "/usr/bin/x"
	a.ObserveUnit(e, ex)
	w := onlyWindow(t, a.FlushAll())
	for _, d := range w.NetOut {
		if len(d.Names) != 0 || len(d.SNIs) != 0 {
			t.Fatalf("control-char names stored: %v %v", d.Names, d.SNIs)
		}
	}
	if len(w.SensitiveFiles) != 0 || len(w.SecretAccess) != 0 || len(w.DBOps) != 0 {
		t.Fatalf("control-char keys stored: %v %v %v", w.SensitiveFiles, w.SecretAccess, w.DBOps)
	}
	x := w.Execs[testSHA+"|/usr/bin/x"]
	if x == nil || x.ParentComms[0] != "<invalid>" {
		t.Fatalf("exec %+v", x)
	}
	for s := range x.Shapes {
		if !cleanKey(s) {
			t.Fatalf("control-char shape %q", s)
		}
	}
	if !hasReason(w, "overflow:sensitive_files") || !hasReason(w, "overflow:secret_access") {
		t.Fatalf("dropped critical keys must mark incomplete: %v", w.IncompleteReasons)
	}
}

// Fix 6: the closing loss sample must be past hourEnd + grace.
func TestUnitCloseSampleNeedsGrace(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	a := cleanAgg(Config{}, hour)
	a.ObserveUnit(unitEv(hour.Add(59*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), svcObs("web.service"))
	a.RecordLossSample(sample(hour.Add(time.Hour+time.Second), "sensor:ebpf", 1))
	w := onlyWindow(t, a.FlushReady(hour.Add(time.Hour+time.Second+3*time.Hour)))
	if WindowComplete(w) || !hasReason(w, "loss_window_end_unverified") {
		t.Fatalf("window closed at the boundary counted complete: %v", w.IncompleteReasons)
	}
}

// Fix 6: a late event for an already flushed (profile, hour) cannot add a
// second "complete" window; readers merge duplicate hour records.
func TestUnitReopenedWindowNotDuplicated(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	o := svcObs("web.service")
	a := cleanAgg(Config{}, hour)
	a.ObserveUnit(unitEv(hour.Add(10*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), o)
	first := closeAndFlush(t, a, hour)["web.service|"+testSHA]
	if !WindowComplete(first) {
		t.Fatalf("first %v", first.IncompleteReasons)
	}
	a.ObserveUnit(unitEv(hour.Add(50*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "81"}), o)
	a.RecordLossSample(sample(hour.Add(5*time.Hour), "sensor:ebpf", 1))
	late := onlyWindow(t, a.FlushReady(hour.Add(6*time.Hour)))
	if WindowComplete(late) || !hasReason(late, "reopened_after_flush") {
		t.Fatalf("re-opened window counted complete: %v", late.IncompleteReasons)
	}
	// Two records for one hour (even both "complete") are one window, not
	// complete evidence.
	dup := *first
	r := ReadinessFromWindows("web.service", testSHA, []*Window{first, &dup}, hour.Add(24*time.Hour), 14, UnitReadinessPolicy{}, noIncidents)
	if r.Windows != 1 || r.CompleteWindows != 0 || r.IncompleteReasons["duplicate_window_records"] != 1 {
		t.Fatalf("duplicate hour records double-counted: %+v", r)
	}
}

// Fix 7: incidents overlapping the hour are re-checked at finalize.
func TestUnitFinalizeRechecksIncidentOverHour(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	var ranges [][2]time.Time
	a := cleanAgg(Config{
		SubjectGate: func(*Subject, time.Time) error { return nil }, // event admitted before the incident opened
		SubjectRangeGate: func(s *Subject, from, to time.Time) error {
			ranges = append(ranges, [2]time.Time{from, to})
			return errors.New("learning excluded by incident inc-1")
		},
	}, hour)
	a.ObserveUnit(unitEv(hour.Add(5*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), svcObs("web.service"))
	w := closeAndFlush(t, a, hour)["web.service|"+testSHA]
	if WindowComplete(w) || !w.LearningExcluded || !strings.Contains(w.LearningExclusionReason, "inc-1") {
		t.Fatalf("incident later in the hour not applied: %+v", w)
	}
	if len(ranges) != 1 || !ranges[0][0].Equal(hour) || !ranges[0][1].Equal(hour.Add(time.Hour)) {
		t.Fatalf("range gate not called over the hour: %v", ranges)
	}
}

func TestScorerUnitRangeGateSeesIncidentInHour(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	subj := UnitSubject("nginx.service", testSHA)
	now := time.Now().UTC()
	if err := s.UnitLearningAllowedRange(subj, now.Add(-time.Hour), now); err != nil {
		t.Fatalf("no incident: %v", err)
	}
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Application: "nginx.service"}, "test", "poisoning", "ev1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnitLearningAllowedRange(subj, now.Add(-time.Hour), now); err == nil {
		t.Fatal("open incident not seen by range gate")
	}
	if err := s.UnitLearningAllowedRange(UnitSubject("sshd.service", testSHA), now.Add(-time.Hour), now); err != nil {
		t.Fatalf("incident leaked: %v", err)
	}
}

// Fix 7: the per-event subject gate is cached per (subject, second).
func TestUnitSubjectGateCachedPerSecond(t *testing.T) {
	calls := 0
	a := NewAggregator(Config{UnitLearning: true, SubjectGate: func(*Subject, time.Time) error { calls++; return nil }})
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		a.ObserveUnit(unitEv(at.Add(time.Duration(i)*time.Millisecond), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), svcObs("web.service"))
	}
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), unitObsFor("web.service", testSHA2))
	a.ObserveUnit(unitEv(at.Add(time.Second), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"}), svcObs("web.service"))
	if calls != 3 {
		t.Fatalf("subject gate called %d times, want 3 (one per subject-second)", calls)
	}
}

// Fix 8: per-unit profile cap; capacity exhaustion is accounted per unit.
func TestUnitProfileCapAndPerUnitCapacity(t *testing.T) {
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ev := unitEv(hour.Add(10*time.Minute), "ebpf.net", "net_bind", map[string]string{"dst_port": "80"})
	a := cleanAgg(Config{}, hour)
	a.ObserveUnit(ev, unitObsFor("quiet.service", testSHA))
	for i := 0; i < unitMaxProfilesPerUnit+3; i++ {
		a.ObserveUnit(ev, unitObsFor("noisy.service", fmt.Sprintf("%064x", i+1)))
	}
	if st := a.Stats(); st.UnitProfileOverflow["noisy.service"] != 3 {
		t.Fatalf("profile overflow %+v", st.UnitProfileOverflow)
	}
	ws := closeAndFlush(t, a, hour)
	noisy := 0
	for k, w := range ws {
		if strings.HasPrefix(k, "noisy.service|") {
			noisy++
			if WindowComplete(w) || !hasReason(w, "unit_events_unattributed:profile_cap") {
				t.Fatalf("noisy window complete despite dropped profiles: %v", w.IncompleteReasons)
			}
		}
	}
	if noisy != unitMaxProfilesPerUnit || !WindowComplete(ws["quiet.service|"+testSHA]) {
		t.Fatalf("noisy=%d quiet=%v", noisy, ws["quiet.service|"+testSHA].IncompleteReasons)
	}

	// MaxWindows exhausted by one unit: the other unit's windows stay clean.
	b := cleanAgg(Config{MaxWindows: 2}, hour)
	b.ObserveUnit(ev, unitObsFor("quiet.service", testSHA))
	for i := 0; i < 4; i++ {
		b.ObserveUnit(ev, unitObsFor("noisy.service", fmt.Sprintf("%064x", i+1)))
	}
	ws = closeAndFlush(t, b, hour)
	if w := ws["quiet.service|"+testSHA]; w == nil || !WindowComplete(w) {
		t.Fatalf("quiet unit poisoned by another unit's capacity drop: %+v", w)
	}
	if w := ws["noisy.service|"+fmt.Sprintf("%064x", 1)]; w == nil || WindowComplete(w) || !hasReason(w, "unit_events_unattributed:window_capacity") {
		t.Fatalf("noisy unit not tainted: %+v", w)
	}
}

func TestUnitTemplateCollapse(t *testing.T) {
	for in, want := range map[string]string{"getty@tty1.service": "getty@.service", "getty@.service": "getty@.service", "nginx.service": "nginx.service", "a@b@c.service": "a@.service"} {
		if got := UnitTemplate(in); got != want {
			t.Errorf("UnitTemplate(%q)=%q want %q", in, got, want)
		}
	}
}
