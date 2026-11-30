//go:build linux

package filechain

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func defaultStat(p string) (FileStat, bool) {
	fi, err := os.Lstat(p)
	if err != nil {
		return FileStat{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileStat{}, false
	}
	return FileStat{UID: st.Uid, Mode: st.Mode}, true
}

func defaultEvalSymlinks(p string) (string, error) { return filepath.EvalSymlinks(p) }

// HostPIDNS reads the daemon's own PID namespace inode ("pid:[4026531836]").
func HostPIDNS() uint64 {
	l, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return 0
	}
	l = strings.TrimSuffix(strings.TrimPrefix(l, "pid:["), "]")
	n, _ := strconv.ParseUint(l, 10, 64)
	return n
}
