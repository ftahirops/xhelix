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
	// MaxPIDs bounds the processes scanned per workload (default 2048).
	MaxPIDs int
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
}

// FDStats describes one scan.
type FDStats struct {
	Workloads int // scanned
	Skipped   int // policy unreadable
	PIDs      int
	Truncated int // workloads cut off at MaxPIDs
}

// FDScanner holds the report-once memory. Not safe for concurrent Scan calls.
type FDScanner struct {
	cfg      FDScanConfig
	reported map[fdKey]bool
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
	return &FDScanner{cfg: cfg, reported: map[fdKey]bool{}}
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
		pids, trunc := slicePIDs(filepath.Join(s.cfg.CgroupRoot, w.SlicePath), s.cfg.MaxPIDs)
		if trunc {
			st.Truncated++
		}
		// One table read per network namespace per scan, not one per process.
		cands := map[string]map[uint64]tcpRow{}
		for _, pid := range pids {
			st.PIDs++
			ns, err := os.Readlink(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), "ns", "net"))
			if err != nil {
				continue // exited, or unreadable: nothing to say about it
			}
			c, ok := cands[ns]
			if !ok {
				c = s.candidates(pid, allowed)
				cands[ns] = c
			}
			if len(c) == 0 {
				continue
			}
			for ino := range socketInodes(s.cfg.Proc, pid) {
				row, hit := c[ino]
				if !hit {
					continue
				}
				k := fdKey{w.Name, pid, ino}
				seen[k] = true
				if s.reported[k] {
					continue
				}
				out = append(out, FDFinding{Workload: w.Name, PID: pid, Comm: strings.TrimSpace(readFirstLine(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), "comm"))),
					Local: row.local, Remote: row.remote, Inode: ino})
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
func (s *FDScanner) candidates(pid int, allowed func(netip.AddrPort) bool) map[uint64]tcpRow {
	var rows []tcpRow
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		rows = append(rows, readTCP(filepath.Join(s.cfg.Proc, strconv.Itoa(pid), name), strings.HasSuffix(name, "6"))...)
	}
	listening := map[uint16]bool{}
	for _, r := range rows {
		if r.state == 0x0A {
			listening[r.local.Port()] = true
		}
	}
	out := map[uint64]tcpRow{}
	for _, r := range rows {
		if r.state != 0x01 || !r.remote.Addr().IsValid() || LocalKind(r.remote.Addr()) != "" || listening[r.local.Port()] {
			continue
		}
		if allowed(netip.AddrPortFrom(r.remote.Addr().Unmap(), r.remote.Port())) {
			continue
		}
		out[r.inode] = r
	}
	return out
}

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
