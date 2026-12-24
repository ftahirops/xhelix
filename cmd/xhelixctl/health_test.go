package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedeny"
)

type healthEnv struct {
	run, state string
	now        time.Time
	free       uint64
	cages      []cagearm.Status
	apiErr     error
}

func newHealthEnv(t *testing.T) *healthEnv {
	e := &healthEnv{run: t.TempDir(), state: t.TempDir(), now: time.Unix(2_000_000, 0), free: 50 << 30}
	if err := os.WriteFile(filepath.Join(e.run, "xhelix.heartbeat"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.beat(e.now)
	return e
}

func (e *healthEnv) beat(at time.Time) {
	_ = os.Chtimes(filepath.Join(e.run, "xhelix.heartbeat"), at, at)
}

func (e *healthEnv) opts() healthOpts {
	return healthOpts{RunDir: e.run, StateDir: e.state, StartGrace: 90 * time.Second, MaxHeartbeatAge: 60 * time.Second, MinFreeBytes: 2 << 30,
		MaxHotBytes: 3 << 30, MaxArchiveBytes: 1280 << 20, Now: func() time.Time { return e.now },
		FreeOf:   func(string) (uint64, error) { return e.free, nil },
		CageList: func() ([]cagearm.Status, error) { return e.cages, e.apiErr }}
}

func failed(fs []healthFinding) map[string]string {
	out := map[string]string{}
	for _, f := range fs {
		if !f.OK {
			out[f.Name] = f.Detail
		}
	}
	return out
}

func TestHealthyHostPasses(t *testing.T) {
	e := newHealthEnv(t)
	e.cages = []cagearm.Status{{Workload: "a", State: cagearm.StateArmed}, {Workload: "b", State: cagearm.StateUnarmed}}
	if bad := failed(runHealthChecks(e.opts())); len(bad) != 0 {
		t.Fatalf("a healthy host failed: %v", bad)
	}
}

// Sustained cage denials are a warning, never a failure; old or few denials
// and an unreadable ledger are not a failure either (but unreadable is shown).
func TestHealthWarnsOnSustainedCageDenialsWithoutFailing(t *testing.T) {
	e := newHealthEnv(t)
	e.cages = []cagearm.Status{{Workload: "app1", State: cagearm.StateArmed}}
	o := e.opts()
	o.DenialWindow = 10 * time.Minute
	st := cagedeny.Status{Workloads: map[string]*cagedeny.WorkloadStatus{
		"app1": {Workload: "app1", Denied: 500, Tuples: 12, LastDenial: e.now.Add(-time.Minute)},
		"old":  {Workload: "old", Denied: 500, LastDenial: e.now.Add(-time.Hour)},
		"few":  {Workload: "few", Denied: 3, LastDenial: e.now},
	}}
	var derr error
	o.Denials = func() (cagedeny.Status, error) { return st, derr }
	fs := runHealthChecks(o)
	if bad := failed(fs); len(bad) != 0 {
		t.Fatalf("denials must not fail health: %v", bad)
	}
	warned := map[string]bool{}
	for _, f := range fs {
		if f.Warn {
			warned[f.Name] = true
		}
	}
	if len(warned) != 1 || !warned["cage_denials_app1"] {
		t.Fatalf("want exactly app1 warned, got %v", warned)
	}
	derr = errors.New("method not found")
	for _, f := range runHealthChecks(o) {
		if f.Name == "cage_denials" && (!f.Warn || !f.OK) {
			t.Fatalf("an unreadable ledger must be visible as a warning: %+v", f)
		}
	}
}

// Each failure mode that went unnoticed on vps1 must be caught.
func TestHealthCatchesWhatWentUnnoticed(t *testing.T) {
	t.Run("daemon stopped: no heartbeat file", func(t *testing.T) {
		e := newHealthEnv(t)
		_ = os.Remove(filepath.Join(e.run, "xhelix.heartbeat"))
		if _, ok := failed(runHealthChecks(e.opts()))["heartbeat"]; !ok {
			t.Fatal("a stopped daemon was not reported")
		}
	})
	t.Run("daemon hung: old heartbeat", func(t *testing.T) {
		e := newHealthEnv(t)
		e.beat(e.now.Add(-5 * time.Minute))
		if d, ok := failed(runHealthChecks(e.opts()))["heartbeat"]; !ok || !strings.Contains(d, "hung or stopped") {
			t.Fatalf("hung daemon: %q", d)
		}
	})
	t.Run("API never started (the 18-day stale-socket case)", func(t *testing.T) {
		e := newHealthEnv(t)
		e.apiErr = errors.New("dial unix /run/xhelix/xhelix.sock: connect: connection refused")
		if _, ok := failed(runHealthChecks(e.opts()))["api"]; !ok {
			t.Fatal("a daemon with no API passed")
		}
	})
	t.Run("disk almost full", func(t *testing.T) {
		e := newHealthEnv(t)
		e.free = 500 << 20
		if _, ok := failed(runHealthChecks(e.opts()))["disk_free"]; !ok {
			t.Fatal("low disk was not reported")
		}
	})
	t.Run("store over its cap", func(t *testing.T) {
		e := newHealthEnv(t)
		if err := os.WriteFile(filepath.Join(e.state, "hot.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(filepath.Join(e.state, "hot.db"), 4<<30); err != nil {
			t.Fatal(err)
		}
		if _, ok := failed(runHealthChecks(e.opts()))["hot_store_size"]; !ok {
			t.Fatal("a 4 GiB hot store passed a 3 GiB limit")
		}
	})
	t.Run("archive over its cap", func(t *testing.T) {
		e := newHealthEnv(t)
		cold := filepath.Join(e.state, "cold")
		if err := os.MkdirAll(cold, 0o750); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(cold, "ev-1.jsonl.gz")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Truncate(f, 2<<30)
		if _, ok := failed(runHealthChecks(e.opts()))["archive_size"]; !ok {
			t.Fatal("an oversized archive passed")
		}
	})
	t.Run("old SQLite cold.db left behind", func(t *testing.T) {
		e := newHealthEnv(t)
		if err := os.WriteFile(filepath.Join(e.state, "cold.db"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := failed(runHealthChecks(e.opts()))["legacy_cold_db"]; !ok {
			t.Fatal("a leftover cold.db was not reported")
		}
	})
	t.Run("a caged workload whose cage is not in force", func(t *testing.T) {
		e := newHealthEnv(t)
		e.cages = []cagearm.Status{{Workload: "app1", State: cagearm.StateBroken, Reason: "armed in an earlier boot"}}
		if d, ok := failed(runHealthChecks(e.opts()))["cage_app1"]; !ok || !strings.Contains(d, "earlier boot") {
			t.Fatalf("broken cage: %q", d)
		}
	})
}

// The first heartbeat appears ~30 s after a start (measured on the test VM);
// a restart must not raise a false alarm, a daemon that never writes one must.
func TestHealthStartGrace(t *testing.T) {
	e := newHealthEnv(t)
	hb := filepath.Join(e.run, "xhelix.heartbeat")
	pid := filepath.Join(e.run, "xhelix.pid")
	_ = os.Remove(hb)
	if err := os.WriteFile(pid, []byte("123"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(pid, e.now.Add(-20*time.Second), e.now.Add(-20*time.Second))
	if bad := failed(runHealthChecks(e.opts())); len(bad) != 0 {
		t.Fatalf("a daemon started 20 s ago with no heartbeat yet must pass: %v", bad)
	}
	_ = os.Chtimes(pid, e.now.Add(-5*time.Minute), e.now.Add(-5*time.Minute))
	if _, ok := failed(runHealthChecks(e.opts()))["heartbeat"]; !ok {
		t.Fatal("a daemon running for 5 minutes that never wrote a heartbeat passed")
	}
	// a stale heartbeat just after a restart (the old file is still there) is also a start
	if err := os.WriteFile(hb, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(hb, e.now.Add(-10*time.Minute), e.now.Add(-10*time.Minute))
	_ = os.Chtimes(pid, e.now.Add(-10*time.Second), e.now.Add(-10*time.Second))
	if bad := failed(runHealthChecks(e.opts())); len(bad) != 0 {
		t.Fatalf("a stale heartbeat 10 s after a restart must pass: %v", bad)
	}
}

// A workload enrolled after the daemon started is invisible to it; health must say so.
func TestHealthCatchesRegistryDrift(t *testing.T) {
	set := func(names ...string) func() ([]string, error) {
		return func() ([]string, error) { return names, nil }
	}
	check := func(loaded, disk func() ([]string, error)) (bool, string) {
		e := newHealthEnv(t)
		o := e.opts()
		o.LoadedWorkloads, o.DiskWorkloads = loaded, disk
		for _, f := range runHealthChecks(o) {
			if f.Name == "registry" {
				return f.OK, f.Detail
			}
		}
		return false, "no registry finding"
	}
	if ok, d := check(set("app1", "app2"), set("app2", "app1")); !ok {
		t.Fatalf("in-sync registries failed: %s", d)
	}
	if ok, d := check(set("app2"), set("app1", "app2")); ok || !strings.Contains(d, "not loaded by the running daemon: app1") || !strings.Contains(d, "restart xhelix") {
		t.Fatalf("a workload enrolled after start: ok=%v %q", ok, d)
	}
	if ok, d := check(set("app1", "ghost"), set("app1")); ok || !strings.Contains(d, "no longer registered: ghost") {
		t.Fatalf("a workload removed after start: ok=%v %q", ok, d)
	}
	if ok, _ := check(func() ([]string, error) { return nil, errors.New("api down") }, set("app1")); ok {
		t.Fatal("an unreadable daemon list passed")
	}
	if ok, _ := check(set("app1"), func() ([]string, error) { return nil, errors.New("bad registry") }); ok {
		t.Fatal("an unreadable registry directory passed")
	}
}

func TestHealthCatchesArchiveWriteFailures(t *testing.T) {
	check := func(msg string, ago time.Duration, err error) (bool, string) {
		e := newHealthEnv(t)
		o := e.opts()
		o.ArchiveErrorWindow = 10 * time.Minute
		o.ArchiveError = func() (string, time.Time, error) { return msg, e.now.Add(-ago), err }
		for _, f := range runHealthChecks(o) {
			if f.Name == "archive_write" {
				return f.OK, f.Detail
			}
		}
		return false, "no archive_write finding"
	}
	if ok, d := check("", 0, nil); !ok {
		t.Fatalf("an archive that never failed: %s", d)
	}
	if ok, d := check("disk full", time.Minute, nil); ok || !strings.Contains(d, "disk full") {
		t.Fatalf("a failure one minute ago must fail health and say why: ok=%v %q", ok, d)
	}
	if ok, d := check("disk full", time.Hour, nil); !ok {
		t.Fatalf("a failure an hour ago must not fail health forever: %q", d)
	}
	if ok, _ := check("", 0, errors.New("api")); ok {
		t.Fatal("an unreadable archive state passed")
	}
}

func TestHealthCatchesAChainGrowingPastItsCap(t *testing.T) {
	e := newHealthEnv(t)
	chainDir := filepath.Join(e.state, "chain")
	if err := os.MkdirAll(chainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	o := e.opts()
	o.ChainDir, o.MaxChainBytes = chainDir, 1<<20
	find := func() (bool, string) {
		for _, f := range runHealthChecks(o) {
			if f.Name == "chain_size" {
				return f.OK, f.Detail
			}
		}
		return false, "no chain_size finding"
	}
	if ok, d := find(); !ok {
		t.Fatalf("an empty chain directory failed: %s", d)
	}
	f := filepath.Join(chainDir, "000001.bin")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(f, 3<<20); err != nil {
		t.Fatal(err)
	}
	if ok, d := find(); ok || !strings.Contains(d, "pruning is failing") {
		t.Fatalf("a chain 3x over its cap passed: ok=%v %q", ok, d)
	}
}

func TestHealthCommandExitStatus(t *testing.T) {
	cmd := newHealthCmd()
	cmd.SetArgs([]string{"--sock", filepath.Join(t.TempDir(), "none.sock"), "--run-dir", t.TempDir(), "--state-dir", t.TempDir()})
	var out strings.Builder
	cmd.SetOut(&out)
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "unhealthy") || !strings.Contains(out.String(), "FAIL heartbeat") || !strings.Contains(out.String(), "FAIL api") {
		t.Fatalf("a missing daemon must fail with named checks: err=%v\n%s", err, out.String())
	}
}
