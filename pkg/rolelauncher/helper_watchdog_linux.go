//go:build linux

package rolelauncher

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var watchdogCaps = [2]unix.CapUserData{{Effective: 1 << unix.CAP_KILL, Permitted: 1 << unix.CAP_KILL}}

// RunWatchdog is the other fixed helper mode. It receives no keys, executable,
// receipt directory or authority FD. AppArmor can clear PDEATHSIG at exec, so
// this separate process watches a real parent pidfd and kills the exclusive
// launch cgroup if the parent dies or the application leader exits. It never
// declares joined while the group remains populated, including blocked tasks.
func RunWatchdog() (err error) {
	runtime.LockOSThread()
	if os.Geteuid() != 0 || os.Getuid() != 0 || os.Getppid() <= 1 {
		return fmt.Errorf("root watchdog parent required")
	}
	for fd := 0; fd < 3; fd++ {
		if err = helperCheckStdio(fd); err != nil {
			return err
		}
	}
	parent, err := helperControlParentAt(WatchdogControlFD)
	if err != nil {
		return err
	}
	if err = helperSendAt(WatchdogControlFD, HelperPacket{Version: HelperProtocolVersion, Stage: "watchdog-hello"}, time.Now().Add(10*time.Second)); err != nil {
		return err
	}
	raw, err := helperReceiveAt(WatchdogControlFD, parent, time.Now().Add(10*time.Second))
	if err != nil {
		return err
	}
	var cfg WatchdogConfig
	if err = helperDecode(raw, &cfg); err != nil {
		return err
	}
	if err = validateWatchdogConfig(cfg, parent); err != nil {
		return err
	}
	if err = watchdogCheckPIDFD(WatchdogParentPIDFD, cfg.ParentPID); err != nil {
		return err
	}
	if err = watchdogCheckPIDFD(WatchdogApplicationPIDFD, cfg.ApplicationPID); err != nil {
		return err
	}
	if err = watchdogCheckGroup(cfg); err != nil {
		return err
	}
	killFD, err := watchdogOpenGroupFile("cgroup.kill", unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(killFD) }()
	// Keep the fixed watchdog-owned descriptors and its validated kill handle.
	// FD7 is the helper image, not an application executable or signing key.
	if err = unix.Close(WatchdogImageFD); err != nil {
		return err
	}
	for _, fd := range []int{WatchdogParentPIDFD, WatchdogApplicationPIDFD, WatchdogCgroupFD, WatchdogControlFD, killFD} {
		if err = helperCloexec(fd); err != nil {
			return err
		}
	}
	// Keep the validated kill handle at its actual owned descriptor. Forcing
	// Dup3 into the freed image slot could overwrite a descriptor concurrently
	// allocated by Go's trusted runtime on the now-shared file table. This mode
	// never execs an app; the handle and runtime internals remain private here.
	if err = helperPreserveRuntimeDescriptors(); err != nil {
		return err
	}
	armed := true
	defer func() {
		if armed {
			_ = watchdogKillAndJoin(cfg, killFD)
		}
	}()
	if err = watchdogHarden(); err != nil {
		return err
	}
	if os.Getppid() != int(cfg.ParentPID) {
		return fmt.Errorf("watchdog parent changed")
	}
	if err = helperSendAt(WatchdogControlFD, HelperPacket{Version: HelperProtocolVersion, Nonce: cfg.Nonce, Stage: "watchdog-ready"}, time.Now().Add(time.Duration(cfg.TimeoutMS)*time.Millisecond)); err != nil {
		return err
	}
	_ = unix.Close(WatchdogControlFD)
	fds := []unix.PollFd{{Fd: WatchdogParentPIDFD, Events: unix.POLLIN}, {Fd: WatchdogApplicationPIDFD, Events: unix.POLLIN}}
	for {
		_, err = unix.Poll(fds, 20) // fresh syscalls permit independently armed supervisor measurements
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if fds[0].Revents != 0 || fds[1].Revents != 0 {
			break
		}
	}
	err = watchdogKillAndJoin(cfg, killFD)
	if err == nil {
		armed = false
	}
	return err
}
func validateWatchdogConfig(c WatchdogConfig, parent *unix.Ucred) error {
	if c.Version != HelperProtocolVersion || !helperHex(c.Nonce, 64) || parent == nil || parent.Uid != 0 || c.ParentPID != uint32(parent.Pid) || c.ParentPID <= 1 || c.ApplicationPID <= 1 || c.ApplicationPID == c.ParentPID || c.ApplicationPID == uint32(os.Getpid()) || c.CgroupID == 0 || c.TimeoutMS < 100 || c.TimeoutMS > 10000 {
		return fmt.Errorf("explicit protected watchdog session required")
	}
	return nil
}
func watchdogCheckPIDFD(fd int, want uint32) error {
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return fmt.Errorf("live pidfd required: %w", err)
	}
	file, err := os.Open("/proc/thread-self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) > 4096 {
		return fmt.Errorf("bounded pidfd info required")
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Pid:") {
			if found {
				return fmt.Errorf("ambiguous pidfd identity")
			}
			found = true
			number, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "Pid:")), 10, 32)
			if err != nil || number != uint64(want) {
				return fmt.Errorf("pidfd does not name approved process")
			}
		}
	}
	if !found {
		return fmt.Errorf("pidfd identity unavailable")
	}
	return nil
}
func watchdogCheckGroup(c WatchdogConfig) error {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(WatchdogCgroupFD, &st) != nil || unix.Fstatfs(WatchdogCgroupFD, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 || st.Ino != c.CgroupID {
		return fmt.Errorf("exclusive protected cgroupv2 required")
	}
	// A watchdog inside the target group would kill itself before joining it.
	current, err := watchdogCurrentCgroup()
	if err != nil {
		return err
	}
	if current == c.CgroupID {
		return fmt.Errorf("watchdog must remain outside application cgroup")
	}
	raw, err := watchdogReadGroupFile("cgroup.procs", 4096)
	if err != nil {
		return err
	}
	members := strings.Fields(string(raw))
	if len(members) != 1 || members[0] != strconv.FormatUint(uint64(c.ApplicationPID), 10) {
		return fmt.Errorf("launch cgroup is not exclusive to parked application")
	}
	return nil
}
func watchdogCurrentCgroup() (uint64, error) {
	raw, err := os.ReadFile("/proc/thread-self/cgroup")
	if err != nil || len(raw) > 4096 {
		return 0, fmt.Errorf("watchdog host cgroup unavailable")
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "0::/") || strings.Contains(line, "\n") {
		return 0, fmt.Errorf("host cgroupv2 required")
	}
	relative := strings.TrimPrefix(line, "0::/")
	if relative == "" {
		relative = "."
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}
func watchdogOpenGroupFile(name string, access int) (int, error) {
	fd, err := unix.Openat(WatchdogCgroupFD, name, access|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("protected cgroup control file required")
	}
	return fd, nil
}
func watchdogReadGroupFile(name string, max int) ([]byte, error) {
	fd, err := watchdogOpenGroupFile(name, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil || len(raw) > max {
		return nil, fmt.Errorf("bounded cgroup state required")
	}
	return raw, nil
}
func watchdogHarden() error {
	raw, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil || len(raw) > 32 {
		return fmt.Errorf("kernel capability bound unavailable")
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || last < 0 || last > 63 {
		return fmt.Errorf("unsupported capability ABI")
	}
	for cap := 0; cap <= last; cap++ {
		if cap == unix.CAP_KILL {
			continue
		}
		_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, uintptr(cap), 0, 0, 0, 0)
		if e != 0 {
			return e
		}
	}
	_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0)
	if e != 0 {
		return e
	}
	if err = syscall.Setgroups([]int{}); err != nil {
		return err
	}
	_, _, e = syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&helperCapHeader)), uintptr(unsafe.Pointer(&watchdogCaps[0])), 0)
	if e != 0 {
		return e
	}
	if err = helperAllPrctl(unix.PR_SET_NO_NEW_PRIVS, 1); err != nil {
		return err
	}
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
func watchdogKillAndJoin(c WatchdogConfig, killFD int) error {
	// Keep this trusted owner alive while SIGKILL is pending on blocked kernel
	// work. A supervisor timeout cannot be reported as completed containment.
	for {
		_, _ = unix.Write(killFD, []byte("1"))
		_ = unix.PidfdSendSignal(WatchdogApplicationPIDFD, unix.SIGKILL, nil, 0)
		raw, readErr := watchdogReadGroupFile("cgroup.events", 4096)
		empty := false
		if readErr == nil {
			for _, line := range bytes.Split(raw, []byte{'\n'}) {
				if string(line) == "populated 0" {
					empty = true
				}
			}
		}
		app := []unix.PollFd{{Fd: WatchdogApplicationPIDFD, Events: unix.POLLIN}}
		_, pollErr := unix.Poll(app, 0)
		if pollErr != nil {
			empty = false
		}
		if empty && app[0].Revents&unix.POLLIN != 0 {
			return nil
		}
		_, _ = unix.Poll(nil, 20)
	}
}
