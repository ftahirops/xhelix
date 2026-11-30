//go:build linux

// Bootstrap the proctree from the live /proc filesystem on daemon
// startup. Without this, any process that started BEFORE xhelix is
// invisible to the graph until it spawns a child — which means
// ancestor lookups return empty for nginx, sshd, systemd, etc.
//
// Walks /proc once, calls OnSpawn for every running PID with its PPID,
// comm, and exe. Cheap (~5-10 ms on a typical box, <1 s on a 50k-PID
// host). Idempotent — duplicate OnSpawn calls just refresh LastEvent.
package proctree

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// BootstrapFromProc walks /proc and seeds the graph with every
// currently-running process. Errors are best-effort and logged via
// the caller's logger (none in this package; we return a count).
//
// Returns the number of nodes inserted.
func (g *Graph) BootstrapFromProc() int {
	if g == nil {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	now := time.Now()
	count := 0
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid64, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		comm := strings.TrimSpace(readProcFile("/proc/" + name + "/comm"))
		exe, _ := os.Readlink("/proc/" + name + "/exe")
		ppid, uid := readProcStatus(name)
		startNS, tickNS := procStartBootNS(name)
		// Parse cmdline → argv.
		var argv []string
		if cl := readProcFile("/proc/" + name + "/cmdline"); cl != "" {
			parts := strings.Split(strings.TrimRight(cl, "\x00"), "\x00")
			for _, p := range parts {
				if p != "" {
					argv = append(argv, p)
				}
			}
		}
		if g.OnSpawn(Node{
			PID:       pid,
			PPID:      ppid,
			Comm:      comm,
			Image:     exe,
			UID:       uid,
			Argv:      argv,
			FirstSeen: now, // best-effort — real start time isn't critical for ancestor lookup
			LastEvent: now,
			// Real kernel start time: the only evidence that lets a later
			// fork record upgrade this pid-only node (PID-reuse guard).
			BootstrapStartBootNS: startNS,
			BootstrapStartTickNS: tickNS,
			Synthetic:            true,
		}) {
			count++
		}
	}
	return count
}

func readProcFile(path string) string {
	const max = 4096
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, max)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

func readProcStatus(pidStr string) (ppid, uid uint32) {
	body := readProcFile("/proc/" + pidStr + "/status")
	for _, line := range strings.Split(body, "\n") {
		switch {
		case strings.HasPrefix(line, "PPid:"):
			v := strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				ppid = uint32(n)
			}
		case strings.HasPrefix(line, "Uid:"):
			fs := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fs) > 0 {
				if n, err := strconv.ParseUint(fs[0], 10, 32); err == nil {
					uid = uint32(n)
				}
			}
		}
	}
	return
}

// atClkTck is AT_CLKTCK from <linux/auxvec.h>; golang.org/x/sys/unix does
// not export it.
const atClkTck = 17

// fallbackClockTicks is USER_HZ on every mainstream Linux architecture
// (x86, arm64, riscv, ppc, s390; alpha is the 1024 exception). It is only
// used when the auxiliary vector is unavailable.
const fallbackClockTicks = 100

var (
	clockTicksOnce sync.Once
	clockTicks     uint64
)

// clockTicksPerSecond is the kernel's USER_HZ, the unit of /proc/<pid>/stat
// starttime. sysconf(_SC_CLK_TCK) is a libc call (unavailable with
// CGO_ENABLED=0); it reads AT_CLKTCK from the ELF auxiliary vector, which
// is what this does via unix.Auxv. Falls back to fallbackClockTicks.
func clockTicksPerSecond() uint64 {
	clockTicksOnce.Do(func() {
		clockTicks = fallbackClockTicks
		if aux, err := unix.Auxv(); err == nil {
			for _, kv := range aux {
				if kv[0] == atClkTck && kv[1] > 0 {
					clockTicks = uint64(kv[1])
					break
				}
			}
		}
	})
	return clockTicks
}

// procStartBootNS returns /proc/<pid>/stat field 22 (starttime) converted
// to nanoseconds since boot, plus the conversion granularity (one clock
// tick). Since Linux 5.5 starttime is derived from task->start_boottime
// (CLOCK_BOOTTIME, truncated to ticks) — the same clock as the eBPF
// start_boot_ns — so the kernel value lies in [startNS, startNS+tickNS).
// Inside a non-initial time namespace the boottime offset is added; xhelix
// runs in the initial one. Returns (0, 0) when unreadable or unparseable.
func procStartBootNS(pidStr string) (startNS, tickNS uint64) {
	return parseProcStatStart(readProcFile("/proc/"+pidStr+"/stat"), clockTicksPerSecond())
}

// parseProcStatStart extracts starttime from a /proc/<pid>/stat line. comm
// (field 2) may contain spaces and parentheses, so fields are counted after
// the LAST ')'; the first field after it is field 3 (state).
func parseProcStatStart(stat string, ticksPerSec uint64) (startNS, tickNS uint64) {
	if ticksPerSec == 0 || ticksPerSec > uint64(time.Second) {
		return 0, 0
	}
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0
	}
	fields := strings.Fields(stat[i+1:])
	const starttimeIdx = 22 - 3
	if len(fields) <= starttimeIdx {
		return 0, 0
	}
	ticks, err := strconv.ParseUint(fields[starttimeIdx], 10, 64)
	if err != nil || ticks == 0 {
		return 0, 0
	}
	tickNS = uint64(time.Second) / ticksPerSec
	return ticks * tickNS, tickNS
}

// ProcStartBootNS returns a live pid's start time from /proc/<pid>/stat as
// nanoseconds since boot plus the one-tick granularity of that value: the
// kernel start_boot_ns of the same process lies in [startNS, startNS+tickNS).
// (0, 0) when unreadable.
func ProcStartBootNS(pid uint32) (startNS, tickNS uint64) {
	return procStartBootNS(strconv.FormatUint(uint64(pid), 10))
}
