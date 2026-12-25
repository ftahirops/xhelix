package cagepivot

import (
	"net/netip"
	"testing"
)

// (1) A listener on port P must not exempt every established socket whose local
// port is P. Only a socket a listener could have accepted (its exact local
// address, or any address under a wildcard listener) is exempt, and only when
// the workload is allowed to listen on that port.
func TestFDScanListenerExemptionIsNotByPortNumberAlone(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{5: 111, 6: 112, 7: 113}, [][4]string{
		{hexV4("10.0.0.5", 8080), hexV4("0.0.0.0", 0), "0A", "299"}, // listener bound to ONE address
		// outbound/donated socket that merely uses 8080 as its local port from ANOTHER local address
		{hexV4("10.0.0.9", 8080), hexV4("203.0.113.9", 443), estab, "111"},
		// an accepted connection of the listener: same local address
		{hexV4("10.0.0.5", 8080), hexV4("203.0.113.50", 51000), estab, "112"},
	})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	deny := func(netip.AddrPort) bool { return false }
	f, _ := scanner(h, deny).Scan()
	if len(f) != 1 || f[0].Inode != 111 {
		t.Fatalf("want only the non-accepted socket (inode 111), got %+v", f)
	}
}

// A socket that matches only a WILDCARD listener's port has no provenance: it
// may have been connected OUT by a donor that bound that local port first. It
// is reported, as a lower-confidence finding, not skipped.
func TestFDScanWildcardListenerMatchIsLowConfidenceNotSilent(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{5: 112, 6: 113}, [][4]string{
		{hexV4("0.0.0.0", 8080), hexV4("0.0.0.0", 0), "0A", "299"},
		{hexV4("10.0.0.5", 8080), hexV4("203.0.113.50", 51000), estab, "112"}, // wildcard-listener port only
		{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "113"},   // no listener at all
	})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	f, _ := scanner(h, func(netip.AddrPort) bool { return false }).Scan()
	if len(f) != 2 {
		t.Fatalf("findings=%+v", f)
	}
	for _, x := range f {
		if x.Inode == 112 && !x.LowConfidence {
			t.Fatalf("wildcard-only match not marked low confidence: %+v", x)
		}
		if x.Inode == 113 && x.LowConfidence {
			t.Fatalf("a socket with no listener marked low confidence: %+v", x)
		}
	}
}

// A listener on a port the workload is not allowed to listen on exempts nothing.
func TestFDScanListenerOnUnregisteredPortExemptsNothing(t *testing.T) {
	h := newFakeHost(t)
	h.proc1(100, "worker", 1, map[int]uint64{5: 112}, [][4]string{
		{hexV4("0.0.0.0", 31337), hexV4("0.0.0.0", 0), "0A", "299"},
		{hexV4("10.0.0.5", 31337), hexV4("203.0.113.50", 51000), estab, "112"},
	})
	h.slice("xhelix.slice/xhelix-app1.slice", 100)
	s := NewFDScanner(FDScanConfig{Proc: h.proc, CgroupRoot: h.cgroup,
		Workloads: func() []FDWorkload {
			return []FDWorkload{{Name: "app1", SlicePath: "/xhelix.slice/xhelix-app1.slice"}}
		},
		Allowed: func(string) (func(netip.AddrPort) bool, error) {
			return func(netip.AddrPort) bool { return false }, nil
		},
		ListenAllowed: func(_ string, port uint16) bool { return port == 8080 },
	})
	if f, _ := s.Scan(); len(f) != 1 {
		t.Fatalf("a listener on a non-registered port exempted a socket: %+v", f)
	}
}

// (2) A workload with more processes than MaxPIDs must not hide a donor pid: the
// window rotates so every pid is covered over successive scans, and the scan
// reports that it was truncated.
func TestFDScanRotatesWhenTruncated(t *testing.T) {
	h := newFakeHost(t)
	var pids []int
	for pid := 100; pid < 110; pid++ {
		fds := map[int]uint64{}
		// one network namespace: every process sees the same table
		rows := [][4]string{{hexV4("10.0.0.5", 40000), hexV4("203.0.113.9", 443), estab, "111"}}
		if pid == 108 { // only the donor, late in the list, holds the socket
			fds[5] = 111
		}
		h.proc1(pid, "w", 1, fds, rows)
		pids = append(pids, pid)
	}
	h.slice("xhelix.slice/xhelix-app1.slice", pids...)
	s := NewFDScanner(FDScanConfig{Proc: h.proc, CgroupRoot: h.cgroup, MaxPIDs: 3,
		Workloads: func() []FDWorkload {
			return []FDWorkload{{Name: "app1", SlicePath: "/xhelix.slice/xhelix-app1.slice"}}
		},
		Allowed: func(string) (func(netip.AddrPort) bool, error) {
			return func(netip.AddrPort) bool { return false }, nil
		}})
	found := false
	for i := 0; i < 4 && !found; i++ {
		f, st := s.Scan()
		if st.Truncated != 1 || len(st.TruncatedWorkloads) != 1 || st.TruncatedWorkloads[0] != "app1" {
			t.Fatalf("scan %d: truncation not reported: %+v", i, st)
		}
		for _, x := range f {
			if x.PID == 108 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("the donor pid beyond MaxPIDs was never scanned")
	}
}
