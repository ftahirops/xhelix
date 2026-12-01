package shadowgate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func wlResolver(path string) (string, bool) {
	const slice = "/xhelix.slice/xhelix-project1.slice"
	if path == slice || strings.HasPrefix(path, slice+"/") {
		return "project1", true
	}
	return "", false
}

// The gate must file a registered workload's events under the same key unit
// learning uses, and must not drop them on the classifier's class.
func TestShadowResolvesWorkloadCgroups(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir(), MachineID: tMachine, WorkloadResolver: wlResolver})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ class, path, want string }{
		{"system", "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service", "workload:project1"},
		{"user", "/xhelix.slice/xhelix-project1.slice/user-data.service", "workload:project1"},
		{"container", "/xhelix.slice/xhelix-project1.slice/docker-0123abcd.scope", "workload:project1"},
		{"system", "/xhelix.slice/xhelix-ghost.slice/app.service", ""},
		{"system", "/system.slice/nginx.service", "nginx.service"},
		{"system", "/system.slice/system-php.slice/php-fpm@project1.service", "php-fpm@.service"},
	}
	for _, c := range cases {
		if got := s.unitOf(c.class, c.path); got != c.want {
			t.Errorf("unitOf(%s, %s) = %q, want %q", c.class, c.path, got, c.want)
		}
		// cached answer is the same
		if got := s.unitOf(c.class, c.path); got != c.want {
			t.Errorf("cached unitOf(%s, %s) = %q, want %q", c.class, c.path, got, c.want)
		}
	}
	judged := []baseline.UnitObservation{
		{CGroupClass: "system", CGroupPath: "/system.slice/nginx.service"},
		{CGroupClass: "user", CGroupPath: "/xhelix.slice/xhelix-project1.slice/user-data.service"},
		{CGroupClass: "container", CGroupPath: "/xhelix.slice/xhelix-project1.slice/docker-0123abcd.scope"},
	}
	for _, o := range judged {
		if !judgedClass(o) {
			t.Errorf("events of %+v would not be judged", o)
		}
	}
	notJudged := []baseline.UnitObservation{
		{CGroupClass: "user", CGroupPath: "/user.slice/user-1000.slice/session-1.scope"},
		{CGroupClass: "container", CGroupPath: "/system.slice/docker-abc.scope"},
		{CGroupClass: "kernel", CGroupPath: ""},
	}
	for _, o := range notJudged {
		if judgedClass(o) {
			t.Errorf("events of %+v would be judged", o)
		}
	}
	// Without a resolver the workload cgroup maps to no unit at all.
	plain, err := New(Config{Dir: t.TempDir(), MachineID: tMachine})
	if err != nil {
		t.Fatal(err)
	}
	if got := plain.unitOf("system", "/xhelix.slice/xhelix-project1.slice/app.service"); got != "" {
		t.Errorf("no resolver: unitOf = %q, want none", got)
	}
}

// End to end through the event path: a running shadow for a workload key must
// COUNT an event that the classifier labelled "user" but that lies in the
// workload's slice, and must not count another identity's events. (Review
// finding: the earlier test only called the helpers, so reverting the filter
// or dropping the resolver did not fail it.)
func TestShadowJudgesWorkloadEventsThroughEventPath(t *testing.T) {
	const key = "workload:project1"
	h := newHarness(t, func(p *cagepolicy.Policy) { p.Unit = key })
	svc, err := New(Config{Dir: t.TempDir(), MachineID: tMachine, Clock: h.clk, Loss: h.loss.get, Signer: h.signer,
		WorkloadResolver: wlResolver,
		Policy: func(unit, sha string, v int) (cagepolicy.Policy, error) {
			if unit != h.pol.Unit || sha != h.pol.SHA256 || v != h.pol.PolicyVersion {
				return cagepolicy.Policy{}, fmt.Errorf("no such policy")
			}
			return h.pol, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	svc.Resume()
	if _, _, err := svc.Start(key, tSHA, 1); err != nil {
		t.Fatalf("start shadow for a workload key: %v", err)
	}
	events := func() uint64 {
		st, err := svc.Status(key, tSHA, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if st.Open == nil {
			return 0
		}
		return st.Open.Events
	}
	now := h.clk.Wall()
	obs := func(class, path string) baseline.UnitObservation {
		return baseline.UnitObservation{CGroupClass: class, CGroupPath: path, ExeSHA256: tSHA, ExePath: "/usr/bin/worker", ShaSource: "exec_bound"}
	}
	// Not this workload: a system unit, another slice, an unregistered slice.
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("system", "/system.slice/worker.service"))
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("system", "/xhelix.slice/xhelix-ghost.slice/a.service"))
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("user", "/user.slice/user-1000.slice/session-1.scope"))
	if n := events(); n != 0 {
		t.Fatalf("events of other identities were counted for the workload: %d", n)
	}
	// This workload, as the classifier would label three of its cgroups.
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("system", "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service"))
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("user", "/xhelix.slice/xhelix-project1.slice/user-data.service"))
	svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs("container", "/xhelix.slice/xhelix-project1.slice/docker-0123abcd.scope"))
	if n := events(); n != 3 {
		t.Fatalf("workload events counted = %d, want 3 (system, user and container class under the slice)", n)
	}
}

// A workload shadow must not count an hour in which the workload's unit was
// seen running OUTSIDE its cage slice (it is alive but not judged), nor any
// hour while its workload is not in the registry. A clean hour afterwards
// counts again. (Review finding: such hours closed "complete".)
func TestShadowHolesWhenWorkloadIsNotObserved(t *testing.T) {
	const key = "workload:project1"
	registered := true
	h := newHarness(t, func(p *cagepolicy.Policy) { p.Unit = key })
	svc, err := New(Config{Dir: t.TempDir(), MachineID: tMachine, Clock: h.clk, Loss: h.loss.get, Signer: h.signer,
		WorkloadResolver: wlResolver,
		StrayWorkload: func(path string) (string, bool) {
			return "project1", strings.HasPrefix(path, "/system.slice/") && strings.HasSuffix(path, "/php-fpm@project1.service")
		},
		WorkloadRegistered: func(name string) bool { return registered && name == "project1" },
		Policy: func(unit, sha string, v int) (cagepolicy.Policy, error) {
			if unit != h.pol.Unit || sha != h.pol.SHA256 || v != h.pol.PolicyVersion {
				return cagepolicy.Policy{}, fmt.Errorf("no such policy")
			}
			return h.pol, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	svc.Resume()
	h.svc = svc
	if _, _, err := svc.Start(key, tSHA, 1); err != nil {
		t.Fatal(err)
	}
	obs := func(path string) baseline.UnitObservation {
		return baseline.UnitObservation{CGroupClass: "system", CGroupPath: path, ExeSHA256: tSHA, ExePath: "/usr/bin/worker", ShaSource: "exec_bound"}
	}
	const inSlice = "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service"
	const outside = "/system.slice/system-php.slice/php-fpm@project1.service"
	inside := func(now time.Time) { svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), obs(inSlice)) }
	// hour 0 is the partial start hour; hours 1-2 clean; hour 3 the unit is
	// seen outside its slice (from its very first second); hours 4-6 clean.
	start := h.clk.Wall().Truncate(time.Hour)
	h.run(7*time.Hour+10*time.Minute, func(now time.Time) {
		switch hour := int(now.Sub(start) / time.Hour); hour {
		case 3:
			inside(now)
			svc.ObserveUnitEvent(connectEv(now, "203.0.113.9", 443, true), obs(outside))
		default:
			inside(now)
		}
	})
	st, err := svc.Status(key, tSHA, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]WindowBrief{}
	for _, w := range st.Windows {
		got[int(w.Hour.Sub(start)/time.Hour)] = w
	}
	has := func(w WindowBrief, reason string) bool {
		for _, r := range w.Reasons {
			if r == reason {
				return true
			}
		}
		return false
	}
	for _, hour := range []int{1, 2, 4, 5, 6} {
		if w, ok := got[hour]; !ok || w.State != StateComplete {
			t.Errorf("clean hour %d: state=%q reasons=%v (present=%v), want complete", hour, w.State, w.Reasons, ok)
		}
	}
	if w := got[3]; w.State != StateIncomplete || !has(w, "workload_outside_slice") {
		t.Errorf("hour 3 (unit outside its slice): state=%q reasons=%v, want incomplete + workload_outside_slice", w.State, w.Reasons)
	}
	if has(got[2], "workload_outside_slice") || has(got[4], "workload_outside_slice") {
		t.Errorf("the hole leaked into a neighbouring hour: h2=%v h4=%v", got[2].Reasons, got[4].Reasons)
	}

	// The registry is fixed for a daemon run: once the workload is not in it,
	// no hour of this shadow can count.
	registered = false
	h.run(2*time.Hour, inside)
	st, err = svc.Status(key, tSHA, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	last := st.Windows[len(st.Windows)-1]
	if last.State != StateIncomplete || !has(last, "workload_not_registered") {
		t.Errorf("unregistered workload: last closed window state=%q reasons=%v, want incomplete + workload_not_registered", last.State, last.Reasons)
	}
}

// A unit-key shadow is unaffected by the workload hooks.
func TestShadowUnitKeyUnaffectedByWorkloadHooks(t *testing.T) {
	h := newHarness(t, nil)
	svc, err := New(Config{Dir: t.TempDir(), MachineID: tMachine, Clock: h.clk, Loss: h.loss.get, Signer: h.signer,
		WorkloadResolver:   wlResolver,
		StrayWorkload:      func(string) (string, bool) { return "project1", true }, // every path "strays"
		WorkloadRegistered: func(string) bool { return false },
		Policy:             func(unit, sha string, v int) (cagepolicy.Policy, error) { return h.pol, nil }})
	if err != nil {
		t.Fatal(err)
	}
	svc.Resume()
	h.svc = svc
	h.start()
	start := h.clk.Wall().Truncate(time.Hour)
	h.run(3*time.Hour+10*time.Minute, h.goodTraffic)
	st, err := svc.Status(tUnit, tSHA, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	complete := 0
	for _, w := range st.Windows {
		if w.Hour.After(start) && w.State == StateComplete {
			complete++
		}
		for _, r := range w.Reasons {
			if strings.HasPrefix(r, "workload_") {
				t.Errorf("unit-key window %s got a workload hole: %v", w.Hour, w.Reasons)
			}
		}
	}
	if complete < 2 {
		t.Errorf("unit-key shadow has %d complete windows, want at least 2: %+v", complete, st.Windows)
	}
}
