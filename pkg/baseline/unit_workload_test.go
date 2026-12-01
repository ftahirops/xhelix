package baseline

import (
	"strings"
	"testing"
	"time"
)

// testResolver stands in for pkg/cageworkload.Registry.ResolveCgroup with
// workloads project1, project2 and node2 registered.
func testResolver(path string) (string, bool) {
	for _, n := range []string{"project1", "project2", "node2"} {
		slice := "/xhelix.slice/xhelix-" + n + ".slice"
		if path == slice || strings.HasPrefix(path, slice+"/") {
			return n, true
		}
	}
	return "", false
}

func TestIsWorkloadKey(t *testing.T) {
	for _, ok := range []string{"workload:a", "workload:project1", "workload:node_2", "workload:" + strings.Repeat("a", 48)} {
		if !IsWorkloadKey(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	// A unit key (always *.service) is never a workload key, and vice versa.
	for _, bad := range []string{"", "workload:", "workload:app-one", "workload:App", "workload:a.service", "workload:a/b", "workload:a\n",
		"workload:_a", "workload:" + strings.Repeat("a", 49), "nginx.service", "workload:x.service", "Workload:a", " workload:a", "xworkload:a"} {
		if IsWorkloadKey(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if WorkloadKey("project1") != "workload:project1" {
		t.Fatal(WorkloadKey("project1"))
	}
}

func TestUnitFromCgroupWithResolvesWorkloadsByPathOnly(t *testing.T) {
	cases := []struct{ class, path, want, skip string }{
		// Registered workloads: the path decides, whatever the class says.
		{"system", "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service", "workload:project1", ""},
		{"system", "/xhelix.slice/xhelix-project2.slice/php-fpm@project2.service", "workload:project2", ""}, // same template, different key
		{"system", "/xhelix.slice/xhelix-node2.slice/run-r4e44dba0d52a.scope", "workload:node2", ""},        // launcher scope
		{"system", "/xhelix.slice/xhelix-project1.slice", "workload:project1", ""},
		{"user", "/xhelix.slice/xhelix-project1.slice/user-data.service", "workload:project1", ""},          // "/user-" confuses the classifier
		{"container", "/xhelix.slice/xhelix-project1.slice/docker-0123abcd.scope", "workload:project1", ""}, // container below the slice
		{"unknown", "/xhelix.slice/xhelix-project1.slice/a.service/b/c", "workload:project1", ""},
		// Under the cage root but not a registered workload: never learned.
		{"system", "/xhelix.slice/xhelix-ghost.slice/app.service", "", UnitSkipCageRootUnregistered},
		{"system", "/xhelix.slice/app.service", "", UnitSkipCageRootUnregistered},
		{"system", "/xhelix.slice/xhelix-project1.slicex/app.service", "", UnitSkipCageRootUnregistered},
		// Everything else is unchanged.
		{"system", "/system.slice/nginx.service", "nginx.service", ""},
		{"system", "/system.slice/system-getty.slice/getty@tty1.service", "getty@.service", ""},
		{"system", "/system.slice/xhelix.slice/xhelix-project1.slice/app.service", "app.service", ""}, // cage root not at the top: an ordinary unit
		{"user", "/user.slice/user-1000.slice/session-1.scope", "", UnitSkipUserSession},
		{"container", "/system.slice/docker-abc.scope", "", UnitSkipContainer},
		{"kernel", "", "", UnitSkipKernel},
	}
	for _, c := range cases {
		got, skip := UnitFromCgroupWith(testResolver, c.class, c.path)
		if got != c.want || skip != c.skip {
			t.Errorf("(%s) %s: got (%q,%q) want (%q,%q)", c.class, c.path, got, skip, c.want, c.skip)
		}
	}
	// Without a resolver the cage root is skipped, never learned as a unit.
	if got, skip := UnitFromCgroupWith(nil, "system", "/xhelix.slice/xhelix-project1.slice/app.service"); got != "" || skip != UnitSkipCageRootUnregistered {
		t.Errorf("nil resolver: (%q,%q)", got, skip)
	}
	// A resolver returning a malformed name cannot mint a key.
	bad := func(string) (string, bool) { return "evil/../x", true }
	if got, skip := UnitFromCgroupWith(bad, "system", "/xhelix.slice/xhelix-x.slice/a.service"); got != "" || skip != UnitSkipCageRootUnregistered {
		t.Errorf("malformed resolver name: (%q,%q)", got, skip)
	}
	// The resolver is never consulted outside the cage root.
	called := false
	spy := func(string) (string, bool) { called = true; return "project1", true }
	if got, _ := UnitFromCgroupWith(spy, "system", "/system.slice/nginx.service"); got != "nginx.service" || called {
		t.Errorf("resolver consulted outside the cage root: got %q called=%v", got, called)
	}
}

// Two instances of ONE template unit, each in its own workload slice, are
// learned as two separate profiles (design fact F5); an unregistered instance
// of the same template still collapses to the template as before.
func TestObserveUnitFilesWorkloadsUnderTheirOwnKey(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver})
	obs := func(path string) UnitObservation {
		return UnitObservation{CGroupClass: "system", CGroupPath: path, ExeSHA256: testSHA, ShaSource: "exec_bound", ExePath: "/usr/sbin/php-fpm"}
	}
	ev := unitEv(at, "ebpf.spawn", "proc_spawn", nil)
	a.ObserveUnit(ev, obs("/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service"))
	a.ObserveUnit(ev, obs("/xhelix.slice/xhelix-project2.slice/php-fpm@project2.service"))
	a.ObserveUnit(ev, obs("/system.slice/system-php\\x2dfpm.slice/php-fpm@other.service"))
	a.ObserveUnit(ev, obs("/xhelix.slice/xhelix-ghost.slice/php-fpm@ghost.service"))
	seen := map[string]bool{}
	for _, w := range a.FlushAll() {
		if w.Subject != nil {
			seen[w.Subject.Application] = true
		}
	}
	for _, want := range []string{"workload:project1", "workload:project2", "php-fpm@.service"} {
		if !seen[want] {
			t.Errorf("no window for %q; windows: %v", want, seen)
		}
	}
	if len(seen) != 3 {
		t.Errorf("want exactly 3 subjects, got %v", seen)
	}
	if n := a.Stats().UnitSkipped[UnitSkipCageRootUnregistered]; n != 1 {
		t.Errorf("unregistered cage-root event skipped %d times, want 1", n)
	}
}

// A CRITICAL item on a workload key must open its learning incident, and the
// persisted incident must validate on reload (review finding: both checks
// required a ".service" name, so a workload kept learning during an incident).
func TestCriticalItemIncidentOnWorkloadKey(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	const key = "workload:project1"
	ev := CriticalItemEvidenceID(key, "beacon_unknown_or_bare_ip")
	r1, err := s.RestrictCriticalItem(key, ev, time.Now())
	if err != nil {
		t.Fatalf("critical item on a workload key refused: %v", err)
	}
	if ids, err := s.OpenLearningIncidentIDs(UnitSubject(key, testSHA)); err != nil || len(ids) != 1 || ids[0] != r1.ID {
		t.Fatalf("open incidents for the workload: %v %v", ids, err)
	}
	s2 := NewScorer(ScorerConfig{BaselineDir: s.cfg.BaselineDir})
	if ids, err := s2.OpenLearningIncidentIDs(UnitSubject(key, testSHA)); err != nil || len(ids) != 1 {
		t.Fatalf("reload: %v %v", ids, err)
	}
	for _, other := range []string{"workload:project2", "project1.service", "php-fpm@.service"} {
		if ids, _ := s2.OpenLearningIncidentIDs(UnitSubject(other, testSHA)); len(ids) != 0 {
			t.Errorf("incident leaked to %s", other)
		}
	}
	for _, bad := range []string{"workload:app-one", "workload:", "project1", "workload:a/b"} {
		if _, err := s.RestrictCriticalItem(bad, CriticalItemEvidenceID(bad, "beacon_unknown_or_bare_ip"), time.Now()); err == nil {
			t.Errorf("malformed identity %q accepted", bad)
		}
	}
}
