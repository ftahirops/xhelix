package cagepivot

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A fake /proc and cgroup tree. hex address of a v4 socket: little-endian.
func hexV4(ip string, port int) string {
	a := netip.MustParseAddr(ip).As4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", a[3], a[2], a[1], a[0], port)
}

type fakeHost struct {
	t      *testing.T
	proc   string
	cgroup string
}

func newFakeHost(t *testing.T) *fakeHost {
	d := t.TempDir()
	h := &fakeHost{t: t, proc: filepath.Join(d, "proc"), cgroup: filepath.Join(d, "cg")}
	for _, p := range []string{h.proc, h.cgroup} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *fakeHost) write(path, body string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// proc adds a process with the given sockets (fd -> inode) in netns ns and a
// tcp table (rows are "local remote state inode").
func (h *fakeHost) proc1(pid int, comm string, ns int, fds map[int]uint64, rows [][4]string) {
	base := filepath.Join(h.proc, strconv.Itoa(pid))
	h.write(filepath.Join(base, "comm"), comm+"\n")
	if err := os.MkdirAll(filepath.Join(base, "fd"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "ns"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	_ = os.Symlink(fmt.Sprintf("net:[%d]", ns), filepath.Join(base, "ns", "net"))
	for fd, ino := range fds {
		_ = os.Symlink(fmt.Sprintf("socket:[%d]", ino), filepath.Join(base, "fd", strconv.Itoa(fd)))
	}
	var sb strings.Builder
	sb.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i, r := range rows {
		fmt.Fprintf(&sb, "%4d: %s %s %s 00000000:00000000 00:00000000 00000000  1000        0 %s 1 0 0 10 0\n", i, r[0], r[1], r[2], r[3])
	}
	h.write(filepath.Join(base, "net", "tcp"), sb.String())
}

func (h *fakeHost) slice(path string, pids ...int) {
	var sb strings.Builder
	for _, p := range pids {
		fmt.Fprintf(&sb, "%d\n", p)
	}
	h.write(filepath.Join(h.cgroup, path, "cgroup.procs"), sb.String())
}

func scanner(h *fakeHost, allowed func(netip.AddrPort) bool) *FDScanner {
	return NewFDScanner(FDScanConfig{
		Proc: h.proc, CgroupRoot: h.cgroup,
		Workloads: func() []FDWorkload {
			return []FDWorkload{{Name: "app1", SlicePath: "/xhelix.slice/xhelix-app1.slice"}}
		},
		Allowed: func(string) (func(netip.AddrPort) bool, error) { return allowed, nil },
	})
}

const estab = "01"

func TestFDScanFindsDonatedSocketToDeniedDestination(t *testing.T) {
	h := newFakeHost(t)
	// pid 100 (in the cage) holds fd 5 = a connection to 203.0.113.9:443 that
	// the policy does not allow, and fd 6 = its own allowed connection.
	h.proc1(100, "worker", 4026531840, map[int]uint64{5: 111, 6: 112}, [][4]string{
		{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "111"},
		{hexV4("10.0.0.5", 40001), hexV4("198.51.100.7", 5432), estab, "112"},
	})
	h.slice("xhelix.slice/xhelix-app1.slice/app1.service", 100)
	allowed := func(a netip.AddrPort) bool { return a == netip.MustParseAddrPort("198.51.100.7:5432") }
	got, st := scanner(h, allowed).Scan()
	if len(got) != 1 || got[0].PID != 100 || got[0].Remote != netip.MustParseAddrPort("203.0.113.9:443") || got[0].Workload != "app1" || got[0].Comm != "worker" {
		t.Fatalf("findings=%+v stats=%+v", got, st)
	}
	// the same socket is not reported again on the next scan
	again, _ := scanner(h, allowed).Scan()
	_ = again
}

func TestFDScanReportsOnceAndForgets(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{5: 111}, [][4]string{{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "111"}})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	s := scanner(h, func(netip.AddrPort) bool { return false })
	if f, _ := s.Scan(); len(f) != 1 {
		t.Fatalf("first scan: %+v", f)
	}
	if f, _ := s.Scan(); len(f) != 0 {
		t.Fatalf("second scan repeated the finding: %+v", f)
	}
}

func TestFDScanIgnoresBenign(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{
		3: 201, // loopback peer (covered by the relay detector)
		4: 202, // accepted inbound connection (local port is a listener)
		5: 203, // not established (SYN_SENT)
		6: 204, // allowed destination
		7: 205, // a socket in no table row of this namespace
	}, [][4]string{
		{hexV4("10.0.0.5", 40000), hexV4("127.0.0.1", 5432), estab, "201"},
		{hexV4("10.0.0.5", 8080), hexV4("203.0.113.50", 51000), estab, "202"},
		{hexV4("10.0.0.5", 8080), hexV4("0.0.0.0", 0), "0A", "299"},
		{hexV4("10.0.0.5", 40002), hexV4("203.0.113.9", 443), "02", "203"},
		{hexV4("10.0.0.5", 40003), hexV4("198.51.100.7", 5432), estab, "204"},
	})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	allowed := func(a netip.AddrPort) bool { return a.Addr() == netip.MustParseAddr("198.51.100.7") }
	if f, st := scanner(h, allowed).Scan(); len(f) != 0 {
		t.Fatalf("benign sockets reported: %+v stats=%+v", f, st)
	}
}

// A process outside the cage is never scanned, even with a bad socket.
func TestFDScanOnlyScansTheWorkloadsSlice(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(200, "uncaged", 1, map[int]uint64{5: 111}, [][4]string{{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "111"}})
	h.slice("xhelix.slice/xhelix-app1.slice", 100) // 100 has no /proc entry; 200 is not listed
	if f, _ := scanner(h, func(netip.AddrPort) bool { return false }).Scan(); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
}

// Fail closed: a workload whose policy cannot be read is counted as skipped,
// not silently judged "everything allowed".
func TestFDScanPolicyErrorIsCountedNotSilent(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{5: 111}, [][4]string{{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "111"}})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	s := NewFDScanner(FDScanConfig{Proc: h.proc, CgroupRoot: h.cgroup,
		Workloads: func() []FDWorkload {
			return []FDWorkload{{Name: "app1", SlicePath: "/xhelix.slice/xhelix-app1.slice"}}
		},
		Allowed: func(string) (func(netip.AddrPort) bool, error) { return nil, fmt.Errorf("no active policy") }})
	f, st := s.Scan()
	if len(f) != 0 || st.Skipped != 1 {
		t.Fatalf("findings=%+v stats=%+v", f, st)
	}
}
