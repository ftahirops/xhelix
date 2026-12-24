package cagearm

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Bounds for the slice scan: a runaway or hostile slice must not make
// `xhelixctl health` read without limit.
const (
	maxScanDirs   = 512
	maxScanDepth  = 8
	maxScanPIDs   = 8192
	maxProcsBytes = 1 << 20
	maxStatBytes  = 16 << 10
)

// RootProc is a process inside a workload slice that holds uid 0.
type RootProc struct {
	PID  int
	Comm string
	UIDs string // the real/effective/saved/fs line from /proc/<pid>/status
}

// ParseStatusRoot reads a /proc/<pid>/status body. root is true when ANY of
// the real, effective, saved or filesystem uids is 0: a process whose saved
// uid is 0 can regain root at will.
func ParseStatusRoot(status string) (comm, uids string, root bool, err error) {
	for _, line := range strings.Split(status, "\n") {
		switch {
		case strings.HasPrefix(line, "Name:"):
			comm = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "Uid:"):
			f := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(f) < 4 {
				return comm, "", false, fmt.Errorf("short Uid line %q", line)
			}
			for _, s := range f[:4] {
				n, perr := strconv.ParseUint(s, 10, 32)
				if perr != nil {
					return comm, "", false, fmt.Errorf("bad Uid field %q", s)
				}
				if n == 0 {
					root = true
				}
			}
			return comm, strings.Join(f[:4], " "), root, nil
		}
	}
	return comm, "", false, fmt.Errorf("no Uid line")
}

// readBounded reads at most max bytes of a regular file.
func readBounded(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max))
	return string(b), err
}

// FindRootProcs lists the processes of a cage slice (the slice directory and
// its sub-cgroups, where the service itself lives) that hold uid 0.
// sliceDir is the slice's cgroup directory (CgroupFS + SlicePath); procRoot
// is "/proc". A process that exits between the two reads is skipped (it is
// gone); any other read error is returned, so the caller can fail closed.
func FindRootProcs(sliceDir, procRoot string) ([]RootProc, error) {
	var out []RootProc
	dirs, pids := 0, 0
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		dirs++
		if dirs > maxScanDirs {
			return fmt.Errorf("slice has more than %d cgroups: scan truncated", maxScanDirs)
		}
		raw, err := readBounded(filepath.Join(dir, "cgroup.procs"), maxProcsBytes)
		if err != nil {
			if os.IsNotExist(err) && depth > 0 {
				return nil // a child cgroup removed during the walk
			}
			return err
		}
		for _, f := range strings.Fields(raw) {
			pid, perr := strconv.Atoi(f)
			if perr != nil || pid <= 0 {
				return fmt.Errorf("bad pid %q in %s/cgroup.procs", f, dir)
			}
			if pids++; pids > maxScanPIDs {
				return fmt.Errorf("slice has more than %d processes: scan truncated", maxScanPIDs)
			}
			st, serr := readBounded(filepath.Join(procRoot, strconv.Itoa(pid), "status"), maxStatBytes)
			if serr != nil {
				if os.IsNotExist(serr) {
					continue
				}
				return serr
			}
			comm, uids, root, perr := ParseStatusRoot(st)
			if perr != nil {
				return fmt.Errorf("pid %d: %v", pid, perr)
			}
			if root {
				out = append(out, RootProc{PID: pid, Comm: comm, UIDs: uids})
			}
		}
		if depth >= maxScanDepth {
			return nil
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() {
				if err := walk(filepath.Join(dir, e.Name()), depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(sliceDir, 0); err != nil {
		return out, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}
