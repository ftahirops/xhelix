//go:build unix

package cagepolicy

import (
	"io/fs"
	"syscall"
)

// inodeOf is the inode of a stat result (0 when unavailable).
func inodeOf(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
