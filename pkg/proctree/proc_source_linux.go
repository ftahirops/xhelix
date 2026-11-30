//go:build linux

package proctree

import (
	"errors"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// osProcSource reads the live /proc.
type osProcSource struct{ root string }

func newOSProcSource() ProcSource { return osProcSource{root: "/proc"} }

// PIDs lists /proc. Any read error is returned (EMFILE/ENFILE/ENOMEM, ...):
// callers must never treat a failed listing as "no processes".
func (s osProcSource) PIDs() ([]uint32, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	out := make([]uint32, 0, len(entries))
	for _, de := range entries {
		name := de.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		if v, err := strconv.ParseUint(name, 10, 32); err == nil && v != 0 {
			out = append(out, uint32(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Probe is the cheap liveness check: ONE read of /proc/<pid>/stat (plus a
// /proc/<pid>/task listing only for a zombie leader). Gone is returned only on
// positive evidence (ENOENT/ESRCH, state X, or a zombie with no other thread);
// any other read failure is Unknown.
func (s osProcSource) Probe(pid uint32) ProcProbe {
	dir := s.root + "/" + strconv.FormatUint(uint64(pid), 10)
	raw, err := os.ReadFile(dir + "/stat")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return ProcProbe{State: ProbeGone}
		}
		return ProcProbe{}
	}
	stat := string(raw)
	start, tick := parseProcStatStart(stat, clockTicksPerSecond())
	if start == 0 {
		return ProcProbe{}
	}
	switch exitedState(dir, pid, stat) {
	case probeExited:
		return ProcProbe{State: ProbeGone}
	case probeUnsure:
		return ProcProbe{}
	}
	return ProcProbe{State: ProbeAlive, StartNS: start, TickNS: tick}
}

const (
	probeLive = iota
	probeExited
	probeUnsure
)

// exitedState classifies the stat line. A thread-group LEADER in state Z whose
// other threads still run (pthread_exit in the main thread) is a live process:
// it still owns the pid, the start time and its children.
func exitedState(dir string, pid uint32, stat string) int {
	r := strings.LastIndexByte(stat, ')')
	if r < 0 {
		return probeUnsure
	}
	f := strings.Fields(stat[r+1:])
	if len(f) == 0 {
		return probeUnsure
	}
	switch f[0] {
	case "X", "x":
		return probeExited
	case "Z":
		ents, err := os.ReadDir(dir + "/task")
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				return probeExited
			}
			return probeUnsure
		}
		self := strconv.FormatUint(uint64(pid), 10)
		for _, e := range ents {
			if e.Name() != self {
				return probeLive
			}
		}
		return probeExited
	}
	return probeLive
}

func (s osProcSource) Snapshot(pid uint32) (ProcSnap, bool) {
	dir := s.root + "/" + strconv.FormatUint(uint64(pid), 10)
	raw, rerr := os.ReadFile(dir + "/stat")
	stat := string(raw)
	if rerr != nil || stat == "" {
		return ProcSnap{}, false
	}
	start, tick := parseProcStatStart(stat, clockTicksPerSecond())
	ppid, comm, ok := parseProcStatPPID(stat)
	if !ok || start == 0 || exitedState(dir, pid, stat) != probeLive {
		return ProcSnap{}, false
	}
	snap := ProcSnap{PID: pid, PPID: ppid, StartNS: start, TickNS: tick, Comm: comm}
	if link, err := os.Readlink(dir + "/ns/pid"); err == nil {
		if i := strings.Index(link, ":["); i >= 0 {
			link = link[i+2:]
		}
		snap.PIDNS, _ = strconv.ParseUint(strings.TrimSuffix(link, "]"), 10, 64)
	}
	snap.CGroupID = cgroupIDOf(dir, s.root)
	for _, line := range strings.Split(readProcFile(dir+"/status"), "\n") {
		switch {
		case strings.HasPrefix(line, "NSpid:"):
			f := strings.Fields(strings.TrimPrefix(line, "NSpid:"))
			snap.NSInit = len(f) > 1 && f[len(f)-1] == "1"
		case strings.HasPrefix(line, "Uid:"):
			if f := strings.Fields(strings.TrimPrefix(line, "Uid:")); len(f) > 0 {
				if v, err := strconv.ParseUint(f[0], 10, 32); err == nil {
					snap.UID = uint32(v)
				}
			}
		}
	}
	snap.Image, _ = os.Readlink(dir + "/exe")
	if cl := readProcFile(dir + "/cmdline"); cl != "" {
		for _, a := range strings.Split(strings.TrimRight(cl, "\x00"), "\x00") {
			if a != "" {
				snap.Argv = append(snap.Argv, a)
			}
		}
	}
	// A pid that vanished mid-read must not yield a half-filled snapshot.
	if again := readProcFile(dir + "/stat"); again == "" {
		return ProcSnap{}, false
	}
	return snap, true
}

// cgroupIDOf resolves the cgroup v2 id of a process: the inode number of its
// cgroup directory (equal to the kernel cgroup id on 64-bit kernels, the value
// the eBPF sensor reports). 0 when unresolvable.
func cgroupIDOf(procDir, procRoot string) uint64 {
	if procRoot != "/proc" {
		return 0
	}
	for _, line := range strings.Split(readProcFile(procDir+"/cgroup"), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			var st syscall.Stat_t
			if syscall.Stat("/sys/fs/cgroup"+rest, &st) == nil {
				return st.Ino
			}
			return 0
		}
	}
	return 0
}

// parseProcStatPPID returns ppid (field 4) and comm (field 2) from a
// /proc/<pid>/stat line.
func parseProcStatPPID(stat string) (ppid uint32, comm string, ok bool) {
	l, r := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
	if l < 0 || r < l {
		return 0, "", false
	}
	f := strings.Fields(stat[r+1:])
	if len(f) < 2 {
		return 0, "", false
	}
	v, err := strconv.ParseUint(f[1], 10, 32)
	if err != nil {
		return 0, "", false
	}
	return uint32(v), stat[l+1 : r], true
}

// procStatExited reports a zombie (Z) or dead (X/x) task: its exit has already
// happened, so it is not a live process for graph purposes.
func procStatExited(stat string) bool {
	r := strings.LastIndexByte(stat, ')')
	if r < 0 {
		return true
	}
	f := strings.Fields(stat[r+1:])
	return len(f) == 0 || f[0] == "Z" || f[0] == "X" || f[0] == "x"
}
