//go:build linux

package proctree

import (
	"fmt"
	"os"
	"testing"
)

func TestParseProcStatPPIDAndExited(t *testing.T) {
	// comm may contain spaces and ')' ; fields are counted after the LAST ')'.
	line := "1234 (we ird) name) S 77 1234 1234 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 5000 1 2 3"
	ppid, comm, ok := parseProcStatPPID(line)
	if !ok || ppid != 77 || comm != "we ird) name" {
		t.Fatalf("ppid=%d comm=%q ok=%v", ppid, comm, ok)
	}
	if procStatExited(line) {
		t.Fatal("sleeping task reported exited")
	}
	if !procStatExited("1 (x) Z 1 1 1 0 -1") || !procStatExited("1 (x) X 1 1 1 0 -1") {
		t.Fatal("zombie/dead not reported exited")
	}
	if _, _, ok := parseProcStatPPID("garbage"); ok {
		t.Fatal("garbage parsed")
	}
}

// The real /proc view: self is live, its parent matches getppid, its start time
// is inside the tick window used by the verifier, and a bogus pid is absent.
func TestOSProcSourceSnapshotSelf(t *testing.T) {
	src := newOSProcSource()
	snap, ok := src.Snapshot(uint32(os.Getpid()))
	if !ok {
		t.Fatal("self not readable")
	}
	if int(snap.PPID) != os.Getppid() || snap.StartNS == 0 || snap.TickNS == 0 || snap.PIDNS == 0 {
		t.Fatalf("snapshot %+v", snap)
	}
	if start, tickNS := ProcStartBootNS(uint32(os.Getpid())); start != snap.StartNS || tickNS != snap.TickNS {
		t.Fatalf("start disagrees with ProcStartBootNS")
	}
	if _, ok := src.Snapshot(0x7ffffff0); ok {
		t.Fatal("bogus pid snapshotted")
	}
	found := false
	pids, err := src.PIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pids {
		if int(p) == os.Getpid() {
			found = true
		}
	}
	if !found {
		t.Fatal("self missing from PIDs")
	}
}

// BootstrapFromProc + Reconcile against the real /proc: self ends up in the
// graph with a verified (never legacy) parent edge or an explicit unknown.
func TestReconcileRealProcSelfNeverWrong(t *testing.T) {
	g := New(0)
	g.BootstrapFromProc()
	for i := 0; i < 5; i++ {
		g.Reconcile(ReconcileConfig{MaxPIDs: 4096})
	}
	for _, e := range g.Edges() {
		if int(e.PID) == os.Getpid() && e.HasParent && int(e.Parent.PID) != os.Getppid() {
			t.Fatalf("self attached to wrong parent %+v (getppid %d)", e, os.Getppid())
		}
		if e.HasParent && e.Provenance == ProvLegacy {
			// Only a process that has since exited (test-runner churn) may
			// still carry its bootstrap edge: it is reaped on a later pass.
			if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", e.PID)); err == nil && !procStatExited(string(b)) {
				if start, _ := ProcStartBootNS(e.PID); start == e.LegacyStartBootNS {
					t.Fatalf("legacy edge survived reconcile for a live process: %+v", e)
				}
			}
		}
	}
}

const zombieStat = "4242 (leader) Z 1 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 2 0 5000 1 2 3"

func fakeProcRoot(t *testing.T, pid string, stat string, tasks ...string) string {
	t.Helper()
	root := t.TempDir()
	dir := root + "/" + pid
	if err := os.MkdirAll(dir+"/task", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/stat", []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tid := range tasks {
		if err := os.MkdirAll(dir+"/task/"+tid, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// A thread-group leader in state Z with other live threads (pthread_exit in the
// main thread) is a LIVE process and must not be probed as gone / reaped.
func TestProbeZombieLeaderWithLiveThreadsIsAlive(t *testing.T) {
	root := fakeProcRoot(t, "4242", zombieStat, "4242", "4243")
	src := osProcSource{root: root}
	if pr := src.Probe(4242); pr.State != ProbeAlive || pr.StartNS == 0 {
		t.Fatalf("zombie leader with live thread: %+v", pr)
	}
	if _, ok := src.Snapshot(4242); !ok {
		t.Fatal("snapshot of live zombie leader failed")
	}
	// Reconcile must keep its node.
	g := New(10)
	g.OnSpawn(Node{PID: 4242, Comm: "leader"})
	g.SetProcSource(src)
	if res := g.Reconcile(staleCfg()); res.Reaped != 0 || g.Count() != 1 {
		t.Fatalf("zombie leader with live threads reaped: %+v", res)
	}
	// Last thread gone: now it is exited.
	if err := os.Remove(root + "/4242/task/4243"); err != nil {
		t.Fatal(err)
	}
	if pr := src.Probe(4242); pr.State != ProbeGone {
		t.Fatalf("lone zombie not gone: %+v", pr)
	}
	if res := g.Reconcile(staleCfg()); res.Reaped != 1 {
		t.Fatalf("lone zombie not reaped: %+v", res)
	}
}

func TestProbeGoneVsUnknown(t *testing.T) {
	root := fakeProcRoot(t, "4242", "4242 (x) S 1 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 5000 1 2 3", "4242")
	src := osProcSource{root: root}
	if pr := src.Probe(4242); pr.State != ProbeAlive {
		t.Fatalf("live: %+v", pr)
	}
	if pr := src.Probe(999); pr.State != ProbeGone {
		t.Fatalf("ENOENT must be gone: %+v", pr)
	}
	// stat is a directory: read fails with EISDIR, which proves nothing.
	if err := os.MkdirAll(root+"/777/stat", 0o755); err != nil {
		t.Fatal(err)
	}
	if pr := src.Probe(777); pr.State != ProbeUnknown {
		t.Fatalf("read error must be unknown: %+v", pr)
	}
	// Unparsable stat is unknown, not gone.
	if err := os.WriteFile(root+"/4242/stat", []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if pr := src.Probe(4242); pr.State != ProbeUnknown {
		t.Fatalf("garbage: %+v", pr)
	}
}

func TestPIDsReportsReadError(t *testing.T) {
	if _, err := (osProcSource{root: "/nonexistent-proc-root"}).PIDs(); err == nil {
		t.Fatal("ReadDir failure swallowed")
	}
}
