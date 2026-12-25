package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/model"
)

// Tests must never read the host's /etc/xhelix/workloads.d.
func init() {
	cageWorkloadDir = filepath.Join(os.TempDir(), "xhelix-test-no-workload-registry")
}

// reloadCageWorkloads points the daemon's one-shot registry load at dir.
func reloadCageWorkloads(t *testing.T, dir string) {
	t.Helper()
	oldDir := cageWorkloadDir
	cageWorkloadDir, cageWorkloadOnce, cageWorkloadReg = dir, sync.Once{}, nil
	t.Cleanup(func() { cageWorkloadDir, cageWorkloadOnce, cageWorkloadReg = oldDir, sync.Once{}, nil })
}

// The daemon wiring: unit learning and the shadow gate are built with a
// resolver backed by the SAME loaded registry, and a registry that cannot be
// loaded resolves nothing (cage-root events are then skipped, never filed
// under another identity).
func TestCageWorkloadWiring(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"}); err != nil {
		t.Fatal(err)
	}
	reloadCageWorkloads(t, dir)
	const path = "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service"
	first, second := cageWorkloadResolver(slog.Default()), cageWorkloadResolver(nil)
	for i, r := range []baseline.WorkloadResolver{first, second} {
		if name, ok := r(path); !ok || name != "project1" {
			t.Fatalf("resolver %d: %q %v", i, name, ok)
		}
		if got, skip := baseline.UnitFromCgroupWith(r, "system", path); got != "workload:project1" || skip != "" {
			t.Fatalf("resolver %d through baseline: (%q,%q)", i, got, skip)
		}
	}
	// The shadow gate's observation-hole hooks use the same snapshot.
	stray, isReg := cageStrayResolver(nil), cageWorkloadRegistered(nil)
	if name, ok := stray("/system.slice/system-php.slice/php-fpm@project1.service"); !ok || name != "project1" {
		t.Fatalf("stray unit outside its slice not reported: %q %v", name, ok)
	}
	if _, ok := stray(path); ok {
		t.Fatal("a unit inside its slice reported as a stray")
	}
	if !isReg("project1") || isReg("ghost") {
		t.Fatal("registry membership wrong")
	}
	if cageWorkloadRegistry(nil) != cageWorkloadRegistry(nil) || cageWorkloadRegistry(nil).Len() != 1 {
		t.Fatal("consumers do not share one registry snapshot")
	}
	// A registry added AFTER the load is not picked up (documented: restart).
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "late", Kind: cageworkload.KindSystemd, Unit: "late.service"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := first("/xhelix.slice/xhelix-late.slice/late.service"); ok {
		t.Fatal("registry changed under a running daemon")
	}

	// Unloadable registry: nothing resolves, cage-root paths are skipped.
	broken := filepath.Join(t.TempDir(), "workloads.d")
	if err := os.Mkdir(broken, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, "x.yaml"), []byte("workloads: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reloadCageWorkloads(t, broken)
	r := cageWorkloadResolver(nil)
	if _, ok := r(path); ok {
		t.Fatal("broken registry resolved a workload")
	}
	if got, skip := baseline.UnitFromCgroupWith(r, "system", path); got != "" || skip != baseline.UnitSkipCageRootUnregistered {
		t.Fatalf("broken registry: (%q,%q)", got, skip)
	}
}

// newUnitLearning must hand the aggregator the registry resolver: an event in
// a registered workload's slice becomes a learning window under the workload
// key, while the same template's unregistered instance stays the template.
// (Review finding: removing the resolver from the constructor failed no test.)
func TestUnitLearningUsesCageWorkloadResolver(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"}); err != nil {
		t.Fatal(err)
	}
	reloadCageWorkloads(t, dir)
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, t.TempDir(), nil, nil, nil, slog.Default())
	if err != nil || ul == nil {
		t.Fatalf("newUnitLearning: %v", err)
	}
	at := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)
	ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	ev.Time, ev.PID, ev.Comm = at, 4242, "php-fpm"
	ev.Tags["kind"] = "proc_spawn"
	obs := func(class, path string) baseline.UnitObservation {
		return baseline.UnitObservation{CGroupClass: class, CGroupPath: path, ExeSHA256: cwSHA, ShaSource: "exec_bound", ExePath: "/usr/sbin/php-fpm"}
	}
	agg := ul.aggregator()
	agg.ObserveUnit(ev, obs("system", "/xhelix.slice/xhelix-project1.slice/php-fpm@project1.service"))
	agg.ObserveUnit(ev, obs("user", "/xhelix.slice/xhelix-project1.slice/user-data.service"))
	agg.ObserveUnit(ev, obs("system", "/system.slice/system-php.slice/php-fpm@other.service"))
	seen := map[string]bool{}
	for _, w := range agg.FlushAll() {
		if w.Subject != nil {
			seen[w.Subject.Application] = true
		}
	}
	if !seen["workload:project1"] || !seen["php-fpm@.service"] || len(seen) != 2 {
		t.Fatalf("learning subjects = %v, want workload:project1 and php-fpm@.service", seen)
	}
}

const cwSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The daemon APIs accept a workload key as is, and keep normalising unit names.
func TestNormalizeUnitArgAcceptsWorkloadKeys(t *testing.T) {
	ok := map[string]string{
		"workload:project1":         "workload:project1",
		"  workload:node_2  ":       "workload:node_2",
		"nginx":                     "nginx.service",
		"nginx.service":             "nginx.service",
		"getty@tty1.service":        "getty@.service",
		"workload:project1.service": "workload:project1.service", // a real unit of that name, not a workload
	}
	for in, want := range ok {
		got, err := normalizeUnitArg(in, cwSHA)
		if err != nil || got != want {
			t.Errorf("normalizeUnitArg(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	// (Surrounding whitespace is trimmed first, as for unit names.)
	for _, bad := range []string{"workload:app/one", "workload:a b", "", "a/b.service", "workload:a\nb", "workload:a\x00"} {
		got, err := normalizeUnitArg(bad, cwSHA)
		if err == nil {
			t.Errorf("normalizeUnitArg(%q) accepted as %q", bad, got)
		} else if !strings.Contains(err.Error(), "workload:<name>") {
			t.Errorf("error for %q does not mention the workload form: %v", bad, err)
		}
	}
	// "workload:app-one" is not a workload key ('-' is not allowed in names),
	// so it is treated as the unit workload:app-one.service.
	if got, err := normalizeUnitArg("workload:app-one", cwSHA); err != nil || got != "workload:app-one.service" {
		t.Errorf("dash name: %q %v", got, err)
	}
	if _, err := normalizeUnitArg("workload:project1", strings.Repeat("z", 64)); err == nil {
		t.Error("bad sha accepted with a workload key")
	}
}

func TestEBPFScopeSlices(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	for _, w := range []cageworkload.Workload{
		{Name: "project1", Kind: cageworkload.KindSystemd, Unit: "php-fpm@project1.service"},
		{Name: "node2", Kind: cageworkload.KindLauncher, User: "node2"},
	} {
		if err := cageworkload.Add(dir, w); err != nil {
			t.Fatal(err)
		}
	}
	reloadCageWorkloads(t, dir)
	for _, host := range []string{"", "host"} {
		if f, err := ebpfScopeSlices(host, nil); err != nil || f != nil {
			t.Fatalf("scope %q: func set=%v err=%v; want host-wide (nil)", host, f != nil, err)
		}
	}
	f, err := ebpfScopeSlices("workloads", nil)
	if err != nil || f == nil {
		t.Fatalf("workloads scope: %v", err)
	}
	got := strings.Join(f(), ",")
	if got != "/sys/fs/cgroup/xhelix.slice/xhelix-node2.slice,/sys/fs/cgroup/xhelix.slice/xhelix-project1.slice" {
		t.Fatalf("scope slices = %s", got)
	}
	// A typo must not fall back to host-wide collection.
	for _, bad := range []string{"workload", "Workloads", "all", "none"} {
		if f, err := ebpfScopeSlices(bad, nil); err == nil {
			t.Errorf("scope %q accepted (func set=%v)", bad, f != nil)
		}
	}
	// Scoped with nothing registered: a non-nil function returning nothing,
	// so the sensor collects nothing (never the whole host).
	reloadCageWorkloads(t, filepath.Join(t.TempDir(), "empty"))
	f, err = ebpfScopeSlices("workloads", nil)
	if err != nil || f == nil || len(f()) != 0 {
		t.Fatalf("empty registry: func set=%v err=%v", f != nil, err)
	}
}

func TestSliceWorkloadByID(t *testing.T) {
	root := t.TempDir()
	reg, err := cageworkload.New([]cageworkload.Workload{
		{Name: "app1", Kind: cageworkload.KindSystemd, Unit: "app1.service"},
		{Name: "app2", Kind: cageworkload.KindSystemd, Unit: "app2.service"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint64{}
	for _, w := range reg.All() {
		dir := root + w.SlicePath()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		ids[w.Name] = st.Ino
	}
	for name, id := range ids {
		if got, ok := sliceWorkloadByID(reg, root, id); !ok || got != name {
			t.Errorf("id %d resolved to %q,%v want %q", id, got, ok, name)
		}
	}
	var rootSt syscall.Stat_t
	_ = syscall.Stat(root, &rootSt)
	for _, id := range []uint64{0, rootSt.Ino, 1 << 62} {
		if got, ok := sliceWorkloadByID(reg, root, id); ok {
			t.Errorf("id %d resolved to %q", id, got)
		}
	}
	// A slice that no longer exists resolves to nothing.
	if err := os.Remove(root + "/xhelix.slice/xhelix-app2.slice"); err != nil {
		t.Fatal(err)
	}
	if got, ok := sliceWorkloadByID(reg, root, ids["app2"]); ok {
		t.Errorf("removed slice still resolves to %q", got)
	}
}

func TestPickActiveSHA(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	st := func(unit, sha string, active bool) cagepolicy.ActiveState {
		return cagepolicy.ActiveState{Unit: unit, SHA256: sha, Active: active}
	}
	if got, err := pickActiveSHA("workload:app1", []cagepolicy.ActiveState{st("workload:app1", a, true), st("workload:app2", b, true), st("workload:app1", b, false)}); err != nil || got != a {
		t.Fatalf("one active policy: %q %v", got, err)
	}
	for label, states := range map[string][]cagepolicy.ActiveState{
		"none":             nil,
		"only other unit":  {st("workload:app2", a, true)},
		"only deactivated": {st("workload:app1", a, false)},
		"several":          {st("workload:app1", a, true), st("workload:app1", b, true)},
	} {
		if got, err := pickActiveSHA("workload:app1", states); err == nil {
			t.Errorf("%s: picked %q", label, got)
		}
	}
}

func TestWorkloadByCgroupID(t *testing.T) {
	reg, err := cageworkload.New([]cageworkload.Workload{{Name: "app7", Kind: cageworkload.KindSystemd, Unit: "app7.service"}})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	svc := root + "/xhelix.slice/xhelix-app7.slice/app7.service"
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	other := root + "/system.slice/other.service"
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	ino := func(p string) uint64 {
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	for _, p := range []string{root + "/xhelix.slice/xhelix-app7.slice", svc} {
		if n, ok := workloadByCgroupID(reg, root, ino(p)); !ok || n != "app7" {
			t.Errorf("%s: %q %v", p, n, ok)
		}
	}
	if n, ok := workloadByCgroupID(reg, root, ino(other)); ok {
		t.Errorf("a cgroup outside every cage resolved to %q", n)
	}
	if _, ok := workloadByCgroupID(reg, root, 0); ok {
		t.Error("id 0 must not resolve")
	}
}
