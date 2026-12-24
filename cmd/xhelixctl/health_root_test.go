package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
)

func TestHealthFailsOnRootProcInArmedSlice(t *testing.T) {
	armed := cagearm.Status{Workload: "a", State: cagearm.StateArmed, Record: &cagearm.Record{}}
	scan := func(procs map[string][]cagearm.RootProc, errs map[string]error) func(string) ([]cagearm.RootProc, error) {
		return func(w string) ([]cagearm.RootProc, error) { return procs[w], errs[w] }
	}
	t.Run("clean slice passes", func(t *testing.T) {
		e := newHealthEnv(t)
		e.cages = []cagearm.Status{armed}
		o := e.opts()
		o.RootScan = scan(nil, nil)
		if bad := failed(runHealthChecks(o)); len(bad) != 0 {
			t.Fatalf("failed: %v", bad)
		}
	})
	t.Run("root process fails and is named", func(t *testing.T) {
		e := newHealthEnv(t)
		e.cages = []cagearm.Status{armed}
		o := e.opts()
		o.RootScan = scan(map[string][]cagearm.RootProc{"a": {{PID: 4242, Comm: "sleep", UIDs: "0 0 0 0"}}}, nil)
		d, ok := failed(runHealthChecks(o))["cage_root_a"]
		if !ok || !strings.Contains(d, "pid 4242") || !strings.Contains(d, "sleep") {
			t.Fatalf("a root process in an armed slice was not reported with pid and comm: %q", d)
		}
	})
	t.Run("scan error fails closed", func(t *testing.T) {
		e := newHealthEnv(t)
		e.cages = []cagearm.Status{armed}
		o := e.opts()
		o.RootScan = scan(nil, map[string]error{"a": errors.New("boom")})
		if _, ok := failed(runHealthChecks(o))["cage_root_a"]; !ok {
			t.Fatal("an unreadable slice passed")
		}
	})
	t.Run("uncaged workloads are not scanned", func(t *testing.T) {
		e := newHealthEnv(t)
		e.cages = []cagearm.Status{{Workload: "u", State: cagearm.StateUnarmed}}
		o := e.opts()
		o.RootScan = func(string) ([]cagearm.RootProc, error) { t.Fatal("scanned an uncaged workload"); return nil, nil }
		runHealthChecks(o)
	})
}

func TestScanSliceForRoot(t *testing.T) {
	cg, proc := t.TempDir(), t.TempDir()
	slice := filepath.Join(cg, "xhelix.slice", "xhelix-a.slice", "a.service")
	if err := os.MkdirAll(slice, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cg, "xhelix.slice", "xhelix-a.slice", "cgroup.procs"), nil, 0o644)
	_ = os.WriteFile(filepath.Join(slice, "cgroup.procs"), []byte("77\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(proc, "77"), 0o755)
	_ = os.WriteFile(filepath.Join(proc, "77", "status"), []byte("Name:\tsh\nUid:\t0\t0\t0\t0\n"), 0o644)
	got, err := scanSliceForRoot(cg, proc, "a")
	if err != nil || len(got) != 1 || got[0].PID != 77 || got[0].Comm != "sh" {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if got, err := scanSliceForRoot(cg, proc, "gone"); err != nil || got != nil {
		t.Fatalf("an absent slice: %+v %v", got, err)
	}
}
