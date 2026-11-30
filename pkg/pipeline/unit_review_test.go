package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
)

// Fix 5: a process-exit record must not re-classify (and re-cache) the pid
// it just Forgot, and a later event with a different kernel cgroup id (PID
// reuse) must not be attributed to the stale unit.
func TestExitDoesNotRecacheAndCgroupIDRevalidates(t *testing.T) {
	content := "0::/system.slice/nginx.service\n"
	reads := 0
	cg := cgroupclass.NewWithReader(0, func(string) ([]byte, error) { reads++; return []byte(content), nil })
	p := &Pipeline{CGroupClassifier: cg, ProcTree: proctree.New(0), Emit: func(model.Alert) {}}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.CGroupID = 4242, 50
	ev.Tags["kind"] = "net_bind"
	p.Handle(context.Background(), ev)
	if ev2 := p.unitObservation(ev); ev2.Unit != "nginx.service" {
		t.Fatalf("obs %+v", ev2)
	}
	exit := model.NewEvent("ebpf.exit", model.SeverityInfo)
	exit.PID, exit.TID, exit.CGroupID = 4242, 4242, 50
	content = "" // /proc entry gone
	before := reads
	p.Handle(context.Background(), exit)
	if cg.Len() != 0 || reads != before {
		t.Fatalf("exit re-classified the forgotten pid: len=%d reads=%d->%d", cg.Len(), before, reads)
	}
	// PID reused by a session process in another cgroup.
	content = "0::/system.slice/nginx.service\n"
	cg.ClassifyCgroup(4242, 50) // stale entry from before reuse
	content = "0::/user.slice/user-1000.slice/session-9.scope\n"
	reused := ev
	reused.CGroupID = 61
	if obs := p.unitObservation(reused); obs.CGroupClass != "user" || obs.Unit == "nginx.service" {
		t.Fatalf("reused pid attributed to stale unit: %+v", obs)
	}
}

func selfStart(t *testing.T) uint64 {
	t.Helper()
	start, _ := proctree.ProcStartBootNS(uint32(os.Getpid()))
	if start == 0 {
		t.Skip("/proc/self/stat start time unavailable")
	}
	return start
}

func selfCgroupID(t *testing.T) uint64 {
	t.Helper()
	id, ok := procCgroupID(uint32(os.Getpid()))
	if !ok {
		t.Skip("cgroup v2 unavailable")
	}
	return id
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Fix 9: a process already running when the daemon starts gets a verified
// digest bootstrapped through /proc/<pid>/exe, only when start time and
// cgroup match the kernel identity, marked proc_bootstrap.
func TestBootstrapDigestForPreexistingProcess(t *testing.T) {
	start, cgid := selfStart(t), selfCgroupID(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := fileSHA(t, "/proc/self/exe")
	newP := func() *Pipeline {
		cache, err := imagecache.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cache.Close() })
		return &Pipeline{ImageCache: cache}
	}
	mk := func(startNS, cg uint64) model.Event {
		ev := model.NewEvent("ebpf.net", model.SeverityInfo)
		setProcessIdentity(&ev, uint32(os.Getpid()), startNS, start+uint64(time.Hour), cg)
		ev.Tags["kind"] = "net_connect"
		return ev
	}
	p := newP()
	ev := mk(start, cgid)
	p.enrichExecutableIdentity(context.Background(), &ev)
	if ev.Tags["exe_sha256"] != want || ev.Tags["exe_digest_source"] != imagecache.SourceProcBootstrap || ev.Tags["learnable"] == "false" {
		t.Fatalf("not bootstrapped: %#v", ev.Tags)
	}
	if got := ev.Tags["exe_bound_path"]; got != strings.TrimSuffix(mustReadlink(t), " (deleted)") || exe == "" {
		t.Fatalf("bound path %q", got)
	}
	obs := p.unitObservation(ev)
	if obs.ShaSource != "proc_bootstrap" || obs.ExeSHA256 != want {
		t.Fatalf("unit obs %+v", obs)
	}
	// Start time off by more than one tick: a reused pid, never bound.
	p = newP()
	bad := mk(start+uint64(time.Second), cgid)
	p.enrichExecutableIdentity(context.Background(), &bad)
	if bad.Tags["exe_sha256"] != "" {
		t.Fatalf("bootstrapped with mismatched start time: %#v", bad.Tags)
	}
	// Cgroup mismatch: never bound.
	p = newP()
	bad = mk(start, cgid+1)
	p.enrichExecutableIdentity(context.Background(), &bad)
	if bad.Tags["exe_sha256"] != "" {
		t.Fatalf("bootstrapped with mismatched cgroup: %#v", bad.Tags)
	}
}

func mustReadlink(t *testing.T) string {
	l, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Fix 10: an exec'd binary swapped on disk before the exec record is
// processed is hashed from the running image, not the new file at the path.
func TestExecDigestSurvivesPathSwap(t *testing.T) {
	src, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not found")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "svc")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot exec from temp dir: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	pid := uint32(cmd.Process.Pid)
	var start uint64
	for i := 0; i < 100; i++ {
		if l, _ := os.Readlink("/proc/" + itoa(pid) + "/exe"); strings.HasPrefix(l, path) {
			start, _ = proctree.ProcStartBootNS(pid)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if start == 0 {
		t.Skip("child exec not observed")
	}
	want := fileSHA(t, path)
	// Attacker replaces the file at the exec path before processing.
	evil := filepath.Join(dir, "evil")
	if err := os.WriteFile(evil, []byte("attacker payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(evil, path); err != nil {
		t.Fatal(err)
	}
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	setProcessIdentity(&ev, pid, start, start+1000, 7)
	ev.Tags["path"] = path
	(&Pipeline{ImageCache: cache}).enrichExecutableIdentity(context.Background(), &ev)
	if got := ev.Tags["exe_sha256"]; got != want {
		t.Fatalf("exec digest %q, want running image %q (swapped file hashed?)", got, want)
	}
}

func itoa(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// Fix 9: a fork-only child of a parent that predates the daemon inherits the
// parent's bootstrapped digest even if the parent never had its own event.
func TestForkChildOfPreexistingParentInheritsBootstrap(t *testing.T) {
	start, cgid := selfStart(t), selfCgroupID(t)
	cache, err := imagecache.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	p := &Pipeline{ImageCache: cache}
	fork := model.NewEvent("ebpf.fork", model.SeverityInfo)
	fork.Tags["kind"] = "proc_fork"
	setProcessIdentity(&fork, 4000000, start+uint64(time.Hour), start+uint64(time.Hour)+10, cgid)
	fork.ParentPID = uint32(os.Getpid())
	fork.KernelIdentity.ParentStartBootNS, fork.KernelIdentity.ParentCGroupID = start, cgid
	obs := p.unitObservation(fork)
	if obs.ExeSHA256 != fileSHA(t, "/proc/self/exe") || obs.ShaSource != "fork_inherited" {
		t.Fatalf("fork child of pre-existing parent not attributed: %+v", obs)
	}
}
