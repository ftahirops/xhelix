package cagepivot

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func heldRelay(t *testing.T, f *fakeProc) (*Relay, func()) {
	r := NewRelay(RelayConfig{Root: f.root, Polls: []time.Duration{time.Nanosecond}, Allowed: func(string, Dest) bool { return false }}, inCage, func(RelayFinding) {})
	var drain func()
	r.Go = func(fn func()) {
		if drain == nil {
			drain = fn
			return
		}
		fn()
	}
	r.Sleep = func(time.Duration) {}
	return r, func() { drain() }
}

// (a) The first job's pid has exited: its /proc table cannot be read. That is
// UNKNOWN, not "nothing listens": the relay connect later in the same batch
// must still be looked up (here via another live pid of the same workload).
func TestRelayDeadFirstPidDoesNotFailOpen(t *testing.T) {
	_, f, _ := relayEnv(t, nil)
	f.proc(999, "app", cagedCG, 1001) // alive when its connect is seen...
	f.netns(999, 111)
	f.netns(100, 111)
	r2, run := heldRelay(t, f)
	r2.CagedConnect("app1", 999, lo, 9999, t0)                         // first job
	r2.CagedConnect("app1", 100, lo, 5432, t0)                         // the real relay port
	if err := os.RemoveAll(filepath.Join(f.root, "999")); err != nil { // ...gone when the drain runs
		t.Fatal(err)
	}
	run()
	if l := r2.CagedConnect("app1", 100, lo, 5432, t0); l == nil || l.PID != 200 {
		t.Fatalf("relay connect in the same batch was lost: %+v stats %+v", l, r2.Stats())
	}
}

// With no readable table at all the job is deferred and counted, never
// settled as "no listener".
func TestRelayUnreadableTableIsDeferredNotFree(t *testing.T) {
	f := newFakeProc(t)
	r2, run := heldRelay(t, f)
	r2.CagedConnect("app1", 999, lo, 5432, t0)
	run()
	st := r2.Stats()
	if st.Unknown == 0 || (st.Deferred == 0 && st.DroppedLookups == 0) {
		t.Fatalf("an unreadable table must defer and count the job: %+v", st)
	}
	r2.mu.Lock()
	_, cached := r2.cache[relayKey{"app1", 5432, ""}]
	r2.mu.Unlock()
	if cached {
		t.Fatal("an unreadable table must not be cached as 'no listener'")
	}
}

func (f *fakeProc) table(pid int, rows ...string) {
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	body := hdr
	for i, r := range rows {
		body += fmt.Sprintf("%4d: %s\n", i, r)
	}
	f.write(fmt.Sprintf("%d/net/tcp", pid), body)
	f.write(fmt.Sprintf("%d/net/tcp6", pid), hdr)
}

func (f *fakeProc) netns(pid int, id int) {
	d := filepath.Join(f.root, fmt.Sprint(pid), "ns")
	if err := os.MkdirAll(d, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(fmt.Sprintf("net:[%d]", id), filepath.Join(d, "net")); err != nil {
		f.t.Fatal(err)
	}
}

func listenRow(port uint16, inode uint64) string {
	return fmt.Sprintf("%s %s 0A 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0000000000000000 100 0 0 10 0",
		hex4(lo, port), hex4(netip.MustParseAddr("0.0.0.0"), 0), inode)
}

// (b) A workload in another network namespace is judged against ITS table,
// not the first job's.
func TestRelayJudgesEachNetnsOwnTable(t *testing.T) {
	f := newFakeProc(t)
	f.proc(100, "app", cagedCG, 1001) // host netns 111: nothing on 6000
	f.proc(150, "app", cagedCG, 1001) // container netns 222: a relay on 6000
	f.proc(200, "relay", uncagedCG, 0)
	f.netns(100, 111)
	f.netns(150, 222)
	f.table(100, listenRow(5432, 5001))
	f.table(150, listenRow(6000, 8001))
	f.fd(200, 3, 8001)
	r, run := heldRelay(t, f)
	r.CagedConnect("app1", 100, lo, 5432, t0) // first job: host table
	r.CagedConnect("app1", 150, lo, 6000, t0) // second job: the container's table
	run()
	if l := r.CagedConnect("app1", 150, lo, 6000, t0); l == nil || l.PID != 200 {
		t.Fatalf("the container's loopback relay was judged against the wrong table: %+v", l)
	}
}
