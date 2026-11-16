//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func startWatchdog(ctx context.Context, p *Process, helper *os.File, nonce string, timeout time.Duration) error {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	for _, fd := range pair {
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			return err
		}
	}
	parent, child := os.NewFile(uintptr(pair[0]), "watchdog parent control"), os.NewFile(uintptr(pair[1]), "watchdog child control")
	defer parent.Close()
	defer child.Close()
	connection, err := net.FileConn(parent)
	if err != nil {
		return err
	}
	control, ok := connection.(*net.UnixConn)
	if !ok {
		connection.Close()
		return fmt.Errorf("watchdog packet socket required")
	}
	defer control.Close()
	parentfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return err
	}
	parentFile := os.NewFile(uintptr(parentfd), "watchdog exact parent")
	defer parentFile.Close()
	appfd, err := unix.Dup(p.pidfd)
	if err != nil {
		return err
	}
	appFile := os.NewFile(uintptr(appfd), "watchdog exact application")
	defer appFile.Close()
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	cmd := exec.Command("/proc/self/fd/"+strconv.Itoa(HelperImageFD), "--watchdog-v1")
	cmd.Args[0] = "xhelix-launch-helper"
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.ExtraFiles = []*os.File{parentFile, appFile, p.group, child, helper}
	pidfd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
	if err = cmd.Start(); err != nil {
		return err
	}
	child.Close()
	p.watchdogPIDfd = pidfd
	p.watchdogDone = make(chan struct{})
	p.watchdogPID = uint32(cmd.Process.Pid)
	go func() { p.watchdogErr = cmd.Wait(); close(p.watchdogDone) }()
	if pidfd < 0 {
		_ = cmd.Process.Kill()
		return fmt.Errorf("watchdog pidfd custody unavailable")
	}
	deadline, _ := ctx.Deadline()
	control.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = control.SetDeadline(time.Now()) })
	defer stop()
	if err = receiveHelper(control, p.watchdogPID, 0, "", "watchdog-hello"); err != nil {
		return err
	}
	config := WatchdogConfig{Version: HelperProtocolVersion, Nonce: nonce, ParentPID: uint32(os.Getpid()), ApplicationPID: p.PID, CgroupID: 0, TimeoutMS: uint32(timeout / time.Millisecond)}
	var st unix.Stat_t
	if err = unix.Fstat(int(p.group.Fd()), &st); err != nil {
		return err
	}
	config.CgroupID = st.Ino
	if err = sendControl(control, config); err != nil {
		return err
	}
	return receiveHelper(control, p.watchdogPID, 0, nonce, "watchdog-ready")
}
