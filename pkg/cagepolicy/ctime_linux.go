//go:build linux

package cagepolicy

import (
	"io/fs"
	"syscall"
)

// ctimeOf is the inode change time in ns: userland cannot set it, so a
// restored mtime (touch -r) does not hide an in-place edit.
func ctimeOf(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Ctim.Sec)*1e9 + int64(st.Ctim.Nsec)
	}
	return 0
}
