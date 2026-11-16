//go:build linux

package runtimecontext

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

func dialPacket(ctx context.Context, path string, timeout time.Duration) (*net.UnixConn, error) {
	d := net.Dialer{Timeout: timeout, Control: func(_, _ string, raw syscall.RawConn) error {
		var callErr error
		err := raw.Control(func(fd uintptr) { callErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) })
		if err != nil {
			return err
		}
		return callErr
	}}
	c, err := d.DialContext(ctx, "unixpacket", path)
	if err != nil {
		return nil, err
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("runtime transport is not Unix packet")
	}
	return u, nil
}

func BootNS() (uint64, error) {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		return 0, err
	}
	return uint64(t.Sec)*1e9 + uint64(t.Nsec), nil
}
func readPolicy(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("runtime policy must be regular, daemon-owned and not writable by group/world")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, fmt.Errorf("runtime policy unreadable or oversized")
	}
	return raw, nil
}

func socketCredentials(c *net.UnixConn) (Credentials, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Credentials{}, err
	}
	var cred *unix.Ucred
	var callErr error
	err = raw.Control(func(fd uintptr) { cred, callErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil {
		return Credentials{}, err
	}
	if callErr != nil {
		return Credentials{}, callErr
	}
	if cred == nil || cred.Pid <= 0 {
		return Credentials{}, fmt.Errorf("missing peer credentials")
	}
	return Credentials{PID: uint32(cred.Pid), UID: cred.Uid}, nil
}
func EnableCredentials(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var callErr error
	err = raw.Control(func(fd uintptr) { callErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) })
	if err != nil {
		return err
	}
	return callErr
}
func PeerCredentials(c *net.UnixConn) (Credentials, error) { return socketCredentials(c) }
func ReceivePacket(c *net.UnixConn) ([]byte, Credentials, error) {
	return ReceivePacketBounded(c, MaxFrame)
}

// ReceivePacketBounded retains per-message credential and descriptor rejection
// with an explicit allocation/packet budget. The default telemetry limit stays
// MaxFrame; native binary secret replies use a slightly larger bounded packet.
func ReceivePacketBounded(c *net.UnixConn, max int) ([]byte, Credentials, error) {
	if max < 1 || max > 128<<10 {
		return nil, Credentials{}, fmt.Errorf("invalid local packet budget")
	}
	buf := make([]byte, max+1)
	keep := false
	defer func() {
		if !keep {
			clear(buf)
		}
	}()
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred)+unix.CmsgSpace(16*4))
	n, on, flags, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, Credentials{}, err
	}

	msgs, parseErr := unix.ParseSocketControlMessage(oob[:on])
	forbidden := false
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_RIGHTS {
			fds, e := unix.ParseUnixRights(&m)
			if e == nil {
				for _, fd := range fds {
					_ = unix.Close(fd)
				}
			}
			forbidden = true
		}
	}
	if n > max || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || forbidden {
		return nil, Credentials{}, fmt.Errorf("truncated/oversized runtime packet or forbidden file descriptors")
	}
	if parseErr != nil {
		return nil, Credentials{}, parseErr
	}
	var cred *unix.Ucred
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_CREDENTIALS {
			if cred != nil {
				return nil, Credentials{}, fmt.Errorf("duplicate credentials")
			}
			cred, err = unix.ParseUnixCredentials(&m)
			if err != nil {
				return nil, Credentials{}, err
			}
		}
	}
	if cred == nil || cred.Pid <= 0 {
		return nil, Credentials{}, fmt.Errorf("per-message credentials required")
	}
	keep = true
	return buf[:n], Credentials{PID: uint32(cred.Pid), UID: cred.Uid}, nil
}
