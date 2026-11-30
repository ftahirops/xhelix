//go:build linux

package pipeline

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// procCgroupID returns the cgroup v2 id (the cgroupfs directory inode, the
// same value the kernel reports as an event's cgroup id) of a live pid.
// False on cgroup v1-only hosts or when /proc is unreadable.
func procCgroupID(pid uint32) (uint64, bool) {
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		path := strings.TrimPrefix(line, "0::")
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
			return 0, false
		}
		st, err := os.Stat("/sys/fs/cgroup" + path)
		if err != nil {
			return 0, false
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Ino == 0 {
			return 0, false
		}
		return sys.Ino, true
	}
	return 0, false
}
