package cagepivot

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Inherited-socket detector (SCM_RIGHTS fd donation and fd inheritance).
//
// The cage is enforced at connect(2), sendmsg(2) and bind(2) of the caged
// process. A socket the process did NOT open itself, one an uncaged parent or
// a local service passed to it with SCM_RIGHTS or left in its fd table,
// is already connected: using it needs no connect(2), so the cage never sees
// it. This scans the file descriptors of the processes currently in a
// workload's cage slice for ESTABLISHED TCP sockets whose peer the workload's
// policy does not allow.
//
// Limits (also in docs): polling, so a donated connection that opens and
// closes between two scans is missed; TCP only (a donated connected UDP
// socket is not looked at); loopback and link-local peers are the relay
// detector's business and are skipped here; an fd that was donated and
// closed again, or a socket handed over inside an unestablished state, is not
// seen; a workload whose allowed set cannot be read is skipped and counted,
// never judged clean.

// FDWorkload is one workload to scan: its name and cage slice as a cgroup path.
type FDWorkload struct {
	Name      string
	SlicePath string // e.g. /xhelix.slice/xhelix-app1.slice
}

// FDScanConfig wires the scanner to the host. Zero Proc/CgroupRoot select
// /proc and /sys/fs/cgroup.
type FDScanConfig struct {
	Proc       string
	CgroupRoot string
	Workloads  func() []FDWorkload
	// Allowed returns the workload's allowed-destination test; an error
	// means the policy cannot be read and the workload is skipped (counted).
	Allowed func(workload string) (func(netip.AddrPort) bool, error)
	// MaxPIDs bounds the processes scanned per workload PER SCAN (default
	// 2048). A workload with more processes is covered by a window that
	// rotates between scans, so no pid is permanently skipped, and the scan
	// reports the truncation (FDStats.TruncatedWorkloads).
	MaxPIDs int
	// ListenAllowed says whether the workload may listen on a port (its
	// policy's listen entries). A listener only exempts the connections it
	// accepted when this is true; nil means every port counts.
	ListenAllowed func(workload string, port uint16) bool
}

// FDFinding: a process in the cage holds an established connection the
// workload's policy does not allow.
type FDFinding struct {
	Workload string
	PID      int
	Comm     string
	Local    netip.AddrPort
	Remote   netip.AddrPort
	Inode    uint64
	// LowConfidence: the socket matched only a WILDCARD listener's port. A
	// port match under a wildcard listener is not provenance (an uncaged
	// donor can connect OUT from a local port it bound first), so it is
	// reported as a lower-confidence finding instead of being skipped.
	LowConfidence bool
}

// FDStats describes one scan.
type FDStats struct {
	Workloads int // scanned
	Skipped   int // policy unreadable
	PIDs      int
	Truncated int // workloads that had more processes than MaxPIDs this scan
	// TruncatedWorkloads names them: their pids were covered by a rotating
	// window, so a donor may be seen only on a later scan.
	TruncatedWorkloads []string
}

// FDScanner holds the report-once memory. Not safe for concurrent Scan calls.
type FDScanner struct {
	cfg      FDScanConfig
	reported map[fdKey]bool
	offset   map[string]int // per workload: where the next truncated window starts
}

type fdKey struct {
	workload string
	pid      int
	inode    uint64
}

// NewFDScanner builds a scanner.
func NewFDScanner(cfg FDScanConfig) *FDScanner {
	if cfg.Proc == "" {
		cfg.Proc = "/proc"
	}
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = "/sys/fs/cgroup"
	}
	if cfg.MaxPIDs <= 0 {
		cfg.MaxPIDs = 2048
	}
	return &FDScanner{cfg: cfg, reported: map[fdKey]bool{}, offset: map[string]int{}}
}

// Scan reads every workload's slice once and returns the NEW findings (a
// socket already reported for the same process is not repeated while it
// stays open).
func (s *FDScanner) Scan() ([]FDFinding, FDStats) {
	var out []FDFinding
	var st FDStats
	seen := map[fdKey]bool{}
	for _, w := range s.cfg.Workloads() {
		allowed, err := s.cfg.Allowed(w.Name)
		if err != nil || allowed == nil {
			st.Skipped++
			continue
		}
		st.Workloads++
		pids, hardCut := slicePIDs(filepath.Join(s.cfg.CgroupRoot, w.SlicePath), maxCollectPIDs)
		if len(pids) > s.cfg.MaxPIDs || hardCut {
			st.Truncated++
			st.TruncatedWorkloads = append(st.TruncatedWorkloads, w.Name)
			if len(pids) > s.cfg.MaxPIDs {
				off := s.offset[w.Name] % len(pids)
				window := make([]int, 0, s.cfg.MaxPIDs)
				for i := 0; i < s.cfg.MaxPIDs; i++ {
					window = append(window, pids[(off+i)%len(pids)])
				}
				s.offset[w.Name] = (off + s.cfg.MaxPIDs) % len(pids)
				pids = window
			}
		}
		// One table read per network namespace per scan, not one per process.
		cands := map[string]map[uint64]fdCand{}
		for _, pid := range pids {
			st.PIDs++
			ns, err := os.Readlink(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), "ns", "net"))
			if err != nil {
				continue // exited, or unreadable: nothing to say about it
			}
			c, ok := cands[ns]
			if !ok {
				c = s.candidates(pid, w.Name, allowed)
				cands[ns] = c
			}
			if len(c) == 0 {
				continue
			}
			for ino := range socketInodes(s.cfg.Proc, pid) {
				cand, hit := c[ino]
				if !hit {
					continue
				}
				row := cand.row
				k := fdKey{w.Name, pid, ino}
				seen[k] = true
				if s.reported[k] {
					continue
				}
				out = append(out, FDFinding{Workload: w.Name, PID: pid, Comm: strings.TrimSpace(readFirstLine(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), "comm"))),
					Local: row.local, Remote: row.remote, Inode: ino, LowConfidence: cand.low})
			}
		}
	}
	for _, f := range out {
		seen[fdKey{f.Workload, f.PID, f.Inode}] = true
	}
	s.reported = seen // forget sockets that are gone, so a reused inode can report again
	return out, st
}

// candidates are the ESTABLISHED outbound sockets of pid's network namespace
// that are public, not an accepted connection, and not allowed.
type fdCand struct {
	row tcpRow
	low bool
}

func (s *FDScanner) candidates(pid int, workload string, allowed func(netip.AddrPort) bool) map[uint64]fdCand {
	var rows []tcpRow
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		rows = append(rows, readTCP(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), name), strings.HasSuffix(name, "6"))...)
	}
	// A connection a listener accepted has the listener's local address (or,
	// under a wildcard listener, any local address) and its port. Keying by
	// port alone let a workload open any listener and then keep sockets that
	// merely use that port number as their local port.
	listenExact := map[netip.AddrPort]bool{}
	listenWild := map[uint16]bool{}
	for _, r := range rows {
		if r.state != 0x0A {
			continue
		}
		if s.cfg.ListenAllowed != nil && !s.cfg.ListenAllowed(workload, r.local.Port()) {
			continue // a listener the policy does not register exempts nothing
		}
		a := r.local.Addr().Unmap()
		if a.IsUnspecified() {
			listenWild[r.local.Port()] = true
		} else {
			listenExact[netip.AddrPortFrom(a, r.local.Port())] = true
		}
	}
	exactAccepted := func(l netip.AddrPort) bool {
		return listenExact[netip.AddrPortFrom(l.Addr().Unmap(), l.Port())]
	}
	out := map[uint64]fdCand{}
	for _, r := range rows {
		if r.state != 0x01 || !r.remote.Addr().IsValid() || LocalKind(r.remote.Addr()) != "" || exactAccepted(r.local) {
			continue
		}
		if allowed(netip.AddrPortFrom(r.remote.Addr().Unmap(), r.remote.Port())) {
			continue
		}
		out[r.inode] = fdCand{row: r, low: listenWild[r.local.Port()]}
	}
	return out
}

// maxCollectPIDs bounds how many pids of one workload are listed per scan (the
// per-scan work bound is MaxPIDs; this only bounds the listing).
const maxCollectPIDs = 65536

// slicePIDs lists the processes in a slice and every cgroup below it
// (bounded: depth 4, 512 directories, max pids).
func slicePIDs(dir string, max int) (pids []int, truncated bool) {
	type item struct {
		path  string
		depth int
	}
	queue := []item{{dir, 0}}
	dirs := 0
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		dirs++
		if dirs > 512 {
			return pids, true
		}
		if b, err := os.ReadFile(filepath.Join(it.path, "cgroup.procs")); err == nil {
			for _, f := range strings.Fields(string(b)) {
				if n, err := strconv.Atoi(f); err == nil {
					if len(pids) >= max {
						return pids, true
					}
					pids = append(pids, n)
				}
			}
		}
		if it.depth >= 4 {
			continue
		}
		ents, err := os.ReadDir(it.path)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() {
				queue = append(queue, item{filepath.Join(it.path, e.Name()), it.depth + 1})
			}
		}
	}
	return pids, false
}
