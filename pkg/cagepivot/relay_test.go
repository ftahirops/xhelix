package cagepivot

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProc builds a /proc-shaped tree: <root>/<pid>/{cgroup,comm,status,fd/N,net/tcp,net/tcp6,task/<pid>/children}.
type fakeProc struct {
	t    *testing.T
	root string
	// one shared socket table (every process is in the same netns)
	rows []string
}

func newFakeProc(t *testing.T) *fakeProc { return &fakeProc{t: t, root: t.TempDir()} }

func (f *fakeProc) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) proc(pid int, comm, cgroup string, uid uint32) {
	f.write(fmt.Sprintf("%d/comm", pid), comm+"\n")
	f.write(fmt.Sprintf("%d/cgroup", pid), "0::"+cgroup+"\n")
	f.write(fmt.Sprintf("%d/status", pid), fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid))
	if err := os.MkdirAll(filepath.Join(f.root, fmt.Sprint(pid), "fd"), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) fd(pid, n int, inode uint64) {
	d := filepath.Join(f.root, fmt.Sprint(pid), "fd")
	if err := os.MkdirAll(d, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(d, fmt.Sprint(n))); err != nil {
		f.t.Fatal(err)
	}
}

func hex4(ip netip.Addr, port uint16) string {
	b := ip.As4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], port)
}

// row appends one /proc/net/tcp line.
func (f *fakeProc) row(local netip.Addr, lport uint16, remote netip.Addr, rport uint16, state int, inode uint64) {
	f.rows = append(f.rows, fmt.Sprintf("%4d: %s %s %02X 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0000000000000000 100 0 0 10 0",
		len(f.rows), hex4(local, lport), hex4(remote, rport), state, inode))
	f.flush()
}

func (f *fakeProc) flush() {
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	body := hdr + strings.Join(f.rows, "\n") + "\n"
	entries, _ := os.ReadDir(f.root)
	for _, e := range entries {
		if e.IsDir() {
			f.write(e.Name()+"/net/tcp", body)
			f.write(e.Name()+"/net/tcp6", hdr)
		}
	}
}

func (f *fakeProc) children(pid int, kids ...int) {
	var s []string
	for _, k := range kids {
		s = append(s, fmt.Sprint(k))
	}
	f.write(fmt.Sprintf("%d/task/%d/children", pid, pid), strings.Join(s, " "))
}

const (
	cagedCG   = "/xhelix.slice/xhelix-app1.slice/app1.service"
	uncagedCG = "/system.slice/relay.service"
)

func inCage(cg string) (string, bool) {
	if strings.HasPrefix(cg, "/xhelix.slice/xhelix-app1.slice") {
		return "app1", true
	}
	return "", false
}

var (
	lo     = netip.MustParseAddr("127.0.0.1")
	denied = netip.MustParseAddr("203.0.113.9")
	okDst  = netip.MustParseAddr("198.51.100.7")
)

type collector struct {
	mu sync.Mutex
	f  []RelayFinding
}

func (c *collector) emit(f RelayFinding) { c.mu.Lock(); c.f = append(c.f, f); c.mu.Unlock() }

// relayEnv: pid 100 is the caged app, pid 200 an uncaged relay LISTENing on
// 127.0.0.1:5432, pid 300 an uncaged process listening on :8080.
func relayEnv(t *testing.T, onSleep func(i int, f *fakeProc)) (*Relay, *fakeProc, *collector) {
	f := newFakeProc(t)
	f.proc(100, "app", cagedCG, 1001)
	f.proc(200, "socat", uncagedCG, 0)
	f.row(lo, 5432, netip.MustParseAddr("0.0.0.0"), 0, 0x0A, 5001)
	f.fd(200, 3, 5001)
	// the caged app's own connection to the relay, and the relay's accepted end
	f.row(lo, 40000, lo, 5432, 0x01, 6001)
	f.fd(100, 4, 6001)
	f.row(lo, 5432, lo, 40000, 0x01, 6002)
	f.fd(200, 5, 6002)
	c := &collector{}
	i := 0
	r := NewRelay(RelayConfig{Root: f.root, Allowed: func(w string, d Dest) bool { return d.IP == okDst && d.Port == 443 }}, inCage, c.emit)
	r.Go = func(fn func()) { fn() }
	r.Sleep = func(time.Duration) {
		if onSleep != nil {
			onSleep(i, f)
		}
		i++
	}
	return r, f, c
}

// The caged workload connects to a loopback listener that is not caged: the
// listener is identified (pid, comm, uid).
func TestRelayIdentifiesUncagedListener(t *testing.T) {
	r, _, _ := relayEnv(t, nil)
	l := r.CagedConnect("app1", 100, lo, 5432, t0)
	if l == nil {
		t.Fatal("an uncaged listener on a loopback port must be reported")
	}
	if l.PID != 200 || l.Comm != "socat" || l.UID != 0 {
		t.Fatalf("wrong listener: %+v", l)
	}
}

// A listener that is itself in a cage (the same or another workload) is not a
// pivot: nothing is reported.
func TestRelayCagedListenerIsNotReported(t *testing.T) {
	r, f, _ := relayEnv(t, nil)
	f.proc(200, "socat", cagedCG, 1001) // move the listener into the cage
	if l := r.CagedConnect("app1", 100, lo, 5432, t0); l != nil {
		t.Fatalf("a caged listener must not be reported: %+v", l)
	}
}

// The relay then opens a NEW outbound connection to a destination the cage
// does not allow, inside the window: a finding naming both ends.
func TestRelayPairDetected(t *testing.T) {
	r, f, c := relayEnv(t, func(i int, f *fakeProc) {
		if i == 1 { // second poll: the relay dials out
			f.row(netip.MustParseAddr("10.0.0.5"), 51000, denied, 443, 0x01, 7001)
			f.fd(200, 6, 7001)
		}
	})
	_ = f
	if r.CagedConnect("app1", 100, lo, 5432, t0) == nil {
		t.Fatal("listener not found")
	}
	if len(c.f) != 1 {
		t.Fatalf("want one relay finding, got %d: %+v", len(c.f), c.f)
	}
	g := c.f[0]
	if g.Workload != "app1" || g.ListenerPID != 200 || g.Remote.Addr() != denied || g.Remote.Port() != 443 || g.LocalPort != 5432 {
		t.Fatalf("bad finding: %+v", g)
	}
}

// A connection the relay already had before the caged connect is not "new",
// and an allowed destination is not a pivot.
func TestRelayNoFindingForPreexistingOrAllowed(t *testing.T) {
	r, f, c := relayEnv(t, func(i int, f *fakeProc) {
		if i == 1 {
			f.row(netip.MustParseAddr("10.0.0.5"), 51001, okDst, 443, 0x01, 7002)
			f.fd(200, 7, 7002)
		}
	})
	// the relay already holds a connection to the denied IP (pool / keepalive)
	f.row(netip.MustParseAddr("10.0.0.5"), 51000, denied, 443, 0x01, 5500)
	f.fd(200, 6, 5500)
	if r.CagedConnect("app1", 100, lo, 5432, t0) == nil {
		t.Fatal("listener not found")
	}
	if len(c.f) != 0 {
		t.Fatalf("pre-existing or allowed connections must not fire: %+v", c.f)
	}
}

// A fork-per-connection relay (socat fork): the dialing process is a child of
// the listener, not the listener itself.
func TestRelayChildOfListener(t *testing.T) {
	r, f, c := relayEnv(t, func(i int, f *fakeProc) {
		if i == 1 {
			f.proc(201, "socat", uncagedCG, 0)
			f.children(200, 201)
			f.row(netip.MustParseAddr("10.0.0.5"), 51002, denied, 8443, 0x01, 7003)
			f.fd(201, 3, 7003)
		}
	})
	_ = f
	r.CagedConnect("app1", 100, lo, 5432, t0)
	if len(c.f) != 1 || c.f[0].ListenerPID != 200 || c.f[0].DialerPID != 201 {
		t.Fatalf("a forked handler's dial must be attributed to the listener: %+v", c.f)
	}
}

// A listener that makes no outbound connection (a database) yields no
// finding, only the identification: no false positive for web app -> db.
func TestRelayQuietListenerNoFinding(t *testing.T) {
	r, _, c := relayEnv(t, nil)
	if r.CagedConnect("app1", 100, lo, 5432, t0) == nil {
		t.Fatal("listener not found")
	}
	if len(c.f) != 0 {
		t.Fatalf("a quiet listener produced findings: %+v", c.f)
	}
}

// Repeated connects to the same port inside the cache window cost one lookup.
func TestRelayLookupIsCached(t *testing.T) {
	r, _, _ := relayEnv(t, nil)
	r.CagedConnect("app1", 100, lo, 5432, t0)
	n := r.lookups
	for i := 0; i < 50; i++ {
		r.CagedConnect("app1", 100, lo, 5432, t0.Add(time.Duration(i)*100*time.Millisecond))
	}
	if r.lookups != n {
		t.Fatalf("expected cached lookups, %d -> %d", n, r.lookups)
	}
}
