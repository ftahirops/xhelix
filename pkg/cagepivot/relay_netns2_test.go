package cagepivot

import (
	"os"
	"path/filepath"
	"testing"
)

// The residual hole: a workload that makes its own network namespace must not
// get its connect judged against ANOTHER namespace's table. Pid 150 (netns
// 222) is gone when the drain runs; the only live same-workload pid is 100 in
// netns 111, whose table has no listener on 6000. That must stay UNKNOWN
// (deferred), not be freed as "no listener".
func TestRelayFallbackPidMustShareNetns(t *testing.T) {
	f := newFakeProc(t)
	f.proc(100, "app", cagedCG, 1001)
	f.proc(150, "app", cagedCG, 1001)
	f.proc(200, "relay", uncagedCG, 0)
	f.netns(100, 111)
	f.netns(150, 222)
	f.table(100, listenRow(5432, 5001))
	f.table(150, listenRow(6000, 8001))
	f.fd(200, 3, 8001)
	r, run := heldRelay(t, f)
	r.CagedConnect("app1", 100, lo, 5432, t0) // notes pid 100 for the workload
	r.CagedConnect("app1", 150, lo, 6000, t0)
	if err := os.RemoveAll(filepath.Join(f.root, "150")); err != nil {
		t.Fatal(err)
	}
	run()
	if st := r.Stats(); st.Unknown == 0 {
		t.Fatalf("a table from another network namespace was used to judge the connect: %+v", st)
	}
	r.mu.Lock()
	_, freed := r.cache[relayKey{"app1", 6000, "net:[222]"}]
	r.mu.Unlock()
	if freed {
		t.Fatal("the connect in netns 222 was freed as 'no listener' from netns 111's table")
	}
	if (relayKey{"app1", 6000, "net:[111]"}) == (relayKey{"app1", 6000, "net:[222]"}) {
		t.Fatal("relayKey must include the namespace")
	}
}
