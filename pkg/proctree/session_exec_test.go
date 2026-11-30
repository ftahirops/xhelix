package proctree

import "testing"

func TestExecImageOfProcess(t *testing.T) {
	g := New(0)
	master := generation("boot", 100, 1000, 7)
	worker := generation("boot", 101, 2000, 7)
	copied := generation("boot", 200, 3000, 7)
	if !g.OnSpawn(Node{PID: 100, Identity: master, CGroupID: 9, ExecImage: "/usr/sbin/nginx", UID: 0}) {
		t.Fatal("master")
	}
	// a fork-only worker: no exec record of its own, runs the master's image
	if !g.OnSpawn(Node{PID: 101, PPID: 100, Identity: worker, CGroupID: 9, UID: 33, ClaimedParent: master}) {
		t.Fatal("worker")
	}
	// a binary copied to /tmp and exec'd: its OWN exec record names /tmp/nginx
	if !g.OnSpawn(Node{PID: 200, Identity: copied, CGroupID: 9, ExecImage: "/tmp/nginx", UID: 33}) {
		t.Fatal("copied")
	}
	if got := g.ExecImageOfProcess(master); got.Image != "/usr/sbin/nginx" || got.Source != "exec_record" {
		t.Fatalf("master: %+v", got)
	}
	if got := g.ExecImageOfProcess(worker); got.Image != "/usr/sbin/nginx" || got.UID != 33 || got.Source != "inherited_exec_record" {
		t.Fatalf("fork-only worker: %+v", got)
	}
	if got := g.ExecImageOfProcess(copied); got.Image != "/tmp/nginx" {
		t.Fatalf("copied binary must report its own path, got %+v", got)
	}
	if got := g.ExecImageOfProcess(generation("boot", 999, 5, 7)); got.Image != "" {
		t.Fatalf("unknown process must have no image: %+v", got)
	}
	if got := g.ExecImageOfProcess(ProcessIdentity{}); got.Image != "" {
		t.Fatalf("invalid identity: %+v", got)
	}
	// a pid-only bootstrap node is accepted only when its /proc start time matches
	boot := Node{PID: 300, Image: "/usr/sbin/nginx", Synthetic: true, BootstrapStartBootNS: 5000, BootstrapStartTickNS: 10_000_000}
	if !g.OnSpawn(boot) {
		t.Fatal("bootstrap")
	}
	if got := g.ExecImageOfProcess(generation("boot", 300, 5000, 7)); got.Image != "/usr/sbin/nginx" || got.Source != "bootstrap_proc_exe" {
		t.Fatalf("bootstrap: %+v", got)
	}
	if got := g.ExecImageOfProcess(generation("boot", 300, 999_000_000_000, 7)); got.Image != "" {
		t.Fatalf("PID reuse (start time mismatch) must not inherit the bootstrap image: %+v", got)
	}
}
