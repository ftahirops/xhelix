//go:build linux

package ebpf

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// statSocketID returns the identity of path (symlinks followed, as the kernel's
// path.dentry of the bound socket is the resolved file) and whether it is a
// socket file. The device is converted to the kernel's internal s_dev encoding
// (major<<20 | minor), the value the BPF program reads from sb->s_dev.
func statSocketID(path string) (UnixID, bool, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return UnixID{}, false, err
	}
	dev := uint64(st.Dev)
	return UnixID{Ino: uint64(st.Ino), Dev: kernelDev(unix.Major(dev), unix.Minor(dev))},
		st.Mode&syscall.S_IFMT == syscall.S_IFSOCK, nil
}

// kernelDev is MKDEV(major, minor) in the kernel's internal dev_t encoding.
func kernelDev(major, minor uint32) uint32 { return major<<20 | minor&0xfffff }
