//go:build linux

package rolelauncher

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/unix"
)

const helperMaxExecutable = 64 << 20

var helperCapHeader = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
var helperZeroCaps = [2]unix.CapUserData{}

// RunHelper is a fixed trusted program, never a general subprocess hook. No
// signing key, receipt handle or native-control descriptor belongs in this
// process. Sibling Go runtime threads exist before exec; only successful exec
// establishes the new single-thread application image and on-exec profile.
func RunHelper() (err error) {
	runtime.LockOSThread()
	errorOwned := false
	failureStage := HelperFailRoot
	defer func() {
		if err != nil && errorOwned {
			helperWriteFailureAt(HelperErrorFD, failureStage, err)
		}
	}()
	if os.Geteuid() != 0 || os.Getuid() != 0 || os.Getppid() <= 1 {
		return fmt.Errorf("protected root parent required")
	}
	failureStage = HelperFailErrorFD
	if err = helperCheckErrorFD(); err != nil {
		return err
	}
	errorOwned = true
	if err = unix.SetNonblock(HelperErrorFD, true); err != nil {
		return err
	}
	if err = helperCloexec(HelperErrorFD); err != nil {
		return err
	}
	failureStage = HelperFailControl
	parent, err := helperControlParent()
	if err != nil {
		return err
	}
	failureStage = HelperFailHello
	if err = helperSend(HelperPacket{Version: HelperProtocolVersion, Stage: "hello"}, time.Now().Add(10*time.Second)); err != nil {
		return err
	}
	failureStage = HelperFailConfigRead
	raw, err := helperReceive(parent, time.Now().Add(10*time.Second))
	if err != nil {
		return err
	}
	var cfg HelperConfig
	failureStage = HelperFailConfigDecode
	if err = helperDecode(raw, &cfg); err != nil {
		return err
	}
	failureStage = HelperFailConfigValidate
	if err = validateHelperConfig(cfg, parent); err != nil {
		return err
	}
	failureStage = HelperFailExecutable
	if err = helperCheckExecutable(HelperExecutableFD, cfg.ExecutableSHA256); err != nil {
		return err
	}
	failureStage = HelperFailCgroup
	if err = helperCheckCgroup(HelperCgroupFD, cfg.CgroupID); err != nil {
		return err
	}
	failureStage = HelperFailStdio
	for fd := 0; fd < 3; fd++ {
		if err = helperCheckStdio(fd); err != nil {
			return err
		}
	}
	failureStage = HelperFailDescriptors
	for _, fd := range []int{HelperControlFD, HelperExecutableFD, HelperCgroupFD, HelperImageFD} {
		if err = helperCloexec(fd); err != nil {
			return err
		}
	}
	if err = unix.Close(HelperImageFD); err != nil {
		return err
	}
	// Preserve Go's shared descriptor table while the trusted runtime is still
	// active. Closing or unsharing its epoll/eventfds here can fatally break the
	// runtime before hardening/handshakes finish. The kernel closes marked FDs
	// only when the approved final exec succeeds.
	failureStage = HelperFailCloseExtra
	if err = helperPreserveRuntimeDescriptors(); err != nil {
		return err
	}
	if err = helperHarden(cfg, &failureStage); err != nil {
		return err
	}
	failureStage = HelperFailDescriptors
	if err = unix.Close(HelperCgroupFD); err != nil {
		return err
	}
	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	failureStage = HelperFailPrepared
	if err = helperSend(HelperPacket{Version: HelperProtocolVersion, Nonce: cfg.Nonce, Stage: "prepared"}, time.Now().Add(timeout)); err != nil {
		return err
	}
	failureStage = HelperFailMeasureWait
	if err = helperCommand(parent, cfg, "measure", time.Now().Add(timeout)); err != nil {
		return err
	}
	failureStage = HelperFailMeasured
	if err = helperSend(HelperPacket{Version: HelperProtocolVersion, Nonce: cfg.Nonce, Stage: "measured"}, time.Now().Add(timeout)); err != nil {
		return err
	}
	failureStage = HelperFailExecWait
	if err = helperCommand(parent, cfg, "exec", time.Now().Add(timeout)); err != nil {
		return err
	}
	// Recheck exact opened bytes immediately before exec. No path is reopened.
	failureStage = HelperFailExecutableRecheck
	if err = helperCheckExecutable(HelperExecutableFD, cfg.ExecutableSHA256); err != nil {
		return err
	}
	failureStage = HelperFailParentLive
	if os.Getppid() != int(cfg.ParentPID) {
		return fmt.Errorf("protected parent changed")
	}
	failureStage = HelperFailExec
	return helperExecPinned(HelperExecutableFD, cfg.Argv, cfg.Env)
}
func helperCloexec(fd int) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC)
	return err
}
func helperCheckErrorFD() error {
	var st unix.Stat_t
	if err := unix.Fstat(HelperErrorFD, &st); err != nil {
		return err
	}
	flags, err := unix.FcntlInt(HelperErrorFD, unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO || st.Uid != 0 || flags&unix.O_ACCMODE != unix.O_WRONLY {
		return fmt.Errorf("parent-private error pipe required")
	}
	return nil
}
func helperControlParent() (*unix.Ucred, error) { return helperControlParentAt(HelperControlFD) }
func helperControlParentAt(controlFD int) (*unix.Ucred, error) {
	kind, err := unix.GetsockoptInt(controlFD, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_SEQPACKET {
		return nil, fmt.Errorf("parent packet socket required")
	}
	peer, err := unix.GetsockoptUcred(controlFD, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return nil, err
	}
	if peer.Pid != int32(os.Getppid()) || peer.Pid <= 1 || peer.Uid != 0 {
		return nil, fmt.Errorf("protected parent kernel credentials required")
	}
	if err = unix.SetsockoptInt(controlFD, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		return nil, err
	}
	if err = unix.SetNonblock(controlFD, true); err != nil {
		return nil, err
	}
	return peer, nil
}
func helperPoll(fd int, event int16, deadline time.Time) error {
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return contextDeadline()
		}
		ms := (remaining + time.Millisecond - 1) / time.Millisecond
		if ms > 20 {
			ms = 20 // parked helper still produces fresh kernel identity observations
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: event}}
		n, err := unix.Poll(fds, int(ms))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents&event != 0 {
			return nil
		}
		return fmt.Errorf("parent channel closed")
	}
}
func contextDeadline() error { return fmt.Errorf("protected helper protocol deadline exceeded") }
func helperSend(packet HelperPacket, deadline time.Time) error {
	return helperSendAt(HelperControlFD, packet, deadline)
}
func helperSendAt(controlFD int, packet HelperPacket, deadline time.Time) error {
	raw, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	if len(raw) > HelperPacketLimit {
		return fmt.Errorf("helper packet exceeds bound")
	}
	for {
		if err = helperPoll(controlFD, unix.POLLOUT, deadline); err != nil {
			return err
		}
		n, e := unix.SendmsgN(controlFD, raw, nil, nil, unix.MSG_NOSIGNAL)
		if e == unix.EINTR || e == unix.EAGAIN {
			continue
		}
		if e != nil {
			return e
		}
		if n != len(raw) {
			return fmt.Errorf("incomplete parent packet")
		}
		return nil
	}
}
func helperReceive(parent *unix.Ucred, deadline time.Time) ([]byte, error) {
	return helperReceiveAt(HelperControlFD, parent, deadline)
}
func helperReceiveAt(controlFD int, parent *unix.Ucred, deadline time.Time) ([]byte, error) {
	raw := make([]byte, HelperPacketLimit+1)
	control := make([]byte, unix.CmsgSpace(12)+unix.CmsgSpace(16*4))
	for {
		if err := helperPoll(controlFD, unix.POLLIN, deadline); err != nil {
			return nil, err
		}
		n, oob, flags, _, err := unix.Recvmsg(controlFD, raw, control, unix.MSG_CMSG_CLOEXEC)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return nil, err
		}
		messages, parseErr := unix.ParseSocketControlMessage(control[:oob])
		bad := parseErr != nil
		count := 0
		for _, msg := range messages {
			if msg.Header.Level == unix.SOL_SOCKET && msg.Header.Type == unix.SCM_RIGHTS {
				fds, e := unix.ParseUnixRights(&msg)
				if e == nil {
					for _, fd := range fds {
						_ = unix.Close(fd)
					}
				}
				bad = true
				continue
			}
			if msg.Header.Level != unix.SOL_SOCKET || msg.Header.Type != unix.SCM_CREDENTIALS {
				bad = true
				continue
			}
			cred, e := unix.ParseUnixCredentials(&msg)
			if e != nil || cred.Pid != parent.Pid || cred.Uid != parent.Uid || cred.Gid != parent.Gid {
				bad = true
			}
			count++
		}
		if bad || count != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n == 0 || n > HelperPacketLimit {
			return nil, fmt.Errorf("invalid parent packet credentials or bounds")
		}
		return raw[:n], nil
	}
}
func helperCommand(parent *unix.Ucred, cfg HelperConfig, stage string, deadline time.Time) error {
	raw, err := helperReceive(parent, deadline)
	if err != nil {
		return err
	}
	var cmd HelperPacket
	if err = helperDecode(raw, &cmd); err != nil {
		return err
	}
	if cmd.Version != HelperProtocolVersion || cmd.Nonce != cfg.Nonce || cmd.Stage != stage || cmd.Error != "" || cmd.FailureStage != "" || cmd.Errno != 0 {
		return fmt.Errorf("helper command session or stage mismatch")
	}
	return nil
}
func helperDecode(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > HelperPacketLimit || !utf8.Valid(raw) {
		return fmt.Errorf("bounded helper object required")
	}
	depth := 0
	quoted, escaped := false, false
	for _, b := range raw {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > 4 {
				return fmt.Errorf("helper JSON nesting exceeds bound")
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return fmt.Errorf("invalid helper JSON")
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("helper object required")
	}
	seen := map[string]bool{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return fmt.Errorf("duplicate helper field")
		}
		seen[name] = true
		var v json.RawMessage
		if err = d.Decode(&v); err != nil {
			return err
		}
	}
	if _, err = d.Token(); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing helper data")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(out); err != nil {
		return err
	}
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing helper data")
	}
	return nil
}
func helperHex(v string, n int) bool {
	if len(v) != n || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func validateHelperConfig(c HelperConfig, parent *unix.Ucred) error {
	if c.Version != HelperProtocolVersion || !helperHex(c.Nonce, 64) || parent == nil || c.ParentPID != uint32(parent.Pid) || c.ParentUID != parent.Uid || c.ParentUID != 0 || c.UID == 0 || c.GID == 0 || c.CgroupID == 0 || c.TimeoutMS < 100 || c.TimeoutMS > 10000 || !helperHex(c.ExecutableSHA256, 64) {
		return fmt.Errorf("explicit bounded approved helper configuration required")
	}
	for _, char := range c.Profile {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
			return fmt.Errorf("simple approved profile component required")
		}
	}
	if len(c.Profile) == 0 || len(c.Profile) > 128 || c.Profile == "unconfined" || strings.ContainsAny(c.Profile, "\x00\r\n /\\:()&") {
		return fmt.Errorf("exact simple approved profile required")
	}
	if len(c.Argv) == 0 || len(c.Argv) > 64 || len(c.Env) > 4 {
		return fmt.Errorf("bounded explicit argv/environment required")
	}
	total := 0
	for _, v := range c.Argv {
		if v == "" || !utf8.ValidString(v) || len(v) > 4096 || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("invalid helper argument")
		}
		total += len(v)
	}
	seen := map[string]bool{}
	for _, v := range c.Env {
		key, value, ok := strings.Cut(v, "=")
		if !ok || seen[key] {
			return fmt.Errorf("invalid helper environment")
		}
		seen[key] = true
		allowed := key == "PATH" && value == "/usr/bin:/bin" || (key == "LANG" || key == "LC_ALL") && (value == "C" || value == "C.UTF-8") || key == "TZ" && value == "UTC"
		if !allowed {
			return fmt.Errorf("environment not on fixed helper whitelist")
		}
		total += len(v)
	}
	if total > 12<<10 {
		return fmt.Errorf("helper argument byte budget exceeded")
	}
	return nil
}
func helperCheckExecutable(fd int, want string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&06000 != 0 || st.Mode&0111 == 0 || st.Size <= 0 || st.Size > helperMaxExecutable || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 {
		return fmt.Errorf("pinned root-owned bounded executable required")
	}
	if _, err = unix.Fgetxattr(fd, "security.capability", nil); err != unix.ENODATA {
		return fmt.Errorf("file capabilities are not supported")
	}
	// ReaderAt/Pread preserves the shared file offset and uses the same pinned FD.
	reader := &helperFDReader{fd: fd}
	hash := sha256.New()
	if _, err = io.Copy(hash, io.NewSectionReader(reader, 0, st.Size)); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != want {
		return fmt.Errorf("pinned executable digest differs")
	}
	image, err := elf.NewFile(reader)
	if err != nil {
		return fmt.Errorf("static ELF executable required")
	}
	defer image.Close()
	if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return fmt.Errorf("unsupported executable ELF ABI")
	}
	machine := elf.EM_NONE
	switch runtime.GOARCH {
	case "amd64":
		machine = elf.EM_X86_64
	case "arm64":
		machine = elf.EM_AARCH64
	default:
		return fmt.Errorf("qualified helper architecture required")
	}
	if image.Machine != machine {
		return fmt.Errorf("executable architecture differs")
	}
	executableEntry := false
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("dynamic interpreter execution is not qualified")
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && image.Entry >= p.Vaddr && image.Entry-p.Vaddr < p.Filesz {
			executableEntry = true
		}
	}
	if !executableEntry {
		return fmt.Errorf("ELF executable entry unavailable")
	}
	return nil
}

type helperFDReader struct{ fd int }

func (r *helperFDReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := unix.Pread(r.fd, p, off)
	if err == nil && n < len(p) {
		err = io.EOF
	}
	return n, err
}
func helperCheckStdio(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	kind := st.Mode & unix.S_IFMT
	if kind == unix.S_IFIFO || kind == unix.S_IFCHR && st.Rdev == unix.Mkdev(1, 3) {
		return nil
	}
	return fmt.Errorf("only explicit pipes or devnull standard streams supported")
}
func helperCheckCgroup(fd int, want uint64) error {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 || st.Ino != want {
		return fmt.Errorf("pinned protected cgroupv2 authority required")
	}
	raw, err := os.ReadFile("/proc/thread-self/cgroup")
	if err != nil || len(raw) > 4096 {
		return fmt.Errorf("current cgroup unavailable")
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "0::/") || strings.Contains(line, "\n") {
		return fmt.Errorf("host cgroupv2 membership required")
	}
	relative := strings.TrimPrefix(line, "0::/")
	if relative == "" {
		relative = "."
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	actual, err := unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(actual)
	var current unix.Stat_t
	if unix.Fstat(actual, &current) != nil || current.Ino != st.Ino || current.Dev != st.Dev {
		return fmt.Errorf("child is not in exact approved cgroup")
	}
	return nil
}
func helperAllPrctl(option, arg uintptr) error {
	_, _, err := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, option, arg, 0, 0, 0, 0)
	if err != 0 {
		return err
	}
	return nil
}
func helperHarden(c HelperConfig, stage *string) error {
	*stage = HelperFailCapabilityABI
	raw, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil || len(raw) > 32 {
		return fmt.Errorf("kernel capability bound unavailable")
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || last < 0 || last > 63 {
		return fmt.Errorf("unsupported kernel capability ABI")
	}
	*stage = HelperFailKeepCaps
	if err = helperAllPrctl(unix.PR_SET_KEEPCAPS, 0); err != nil {
		return err
	}
	*stage = HelperFailBounding
	for cap := 0; cap <= last; cap++ {
		_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, uintptr(cap), 0, 0, 0, 0)
		if e != 0 {
			return e
		}
	}
	*stage = HelperFailAmbient
	_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0)
	if e != 0 {
		return e
	}
	*stage = HelperFailGroups
	if err = syscall.Setgroups([]int{}); err != nil {
		return err
	}
	*stage = HelperFailGID
	if err = syscall.Setresgid(int(c.GID), int(c.GID), int(c.GID)); err != nil {
		return err
	}
	*stage = HelperFailUID
	if err = syscall.Setresuid(int(c.UID), int(c.UID), int(c.UID)); err != nil {
		return err
	}
	*stage = HelperFailCapset
	_, _, e = syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&helperCapHeader)), uintptr(unsafe.Pointer(&helperZeroCaps[0])), 0)
	if e != 0 {
		return e
	}
	*stage = HelperFailNNP
	if err = helperAllPrctl(unix.PR_SET_NO_NEW_PRIVS, 1); err != nil {
		return err
	}
	*stage = HelperFailDumpable
	if err = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	*stage = HelperFailParentSignal
	if err = unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	*stage = HelperFailParentLive
	if os.Getppid() != int(c.ParentPID) {
		return fmt.Errorf("protected parent died during credential transition")
	}
	*stage = HelperFailCredentials
	if err = helperVerifyCredentials(c); err != nil {
		return err
	}
	*stage = HelperFailAppArmorOpen
	fd, err := unix.Open("/proc/thread-self/attr/apparmor/exec", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	command := []byte("exec " + c.Profile)
	*stage = HelperFailAppArmorWrite
	n, err := unix.Write(fd, command)
	if err != nil {
		return err
	}
	if n != len(command) {
		return fmt.Errorf("incomplete AppArmor onexec transition")
	}
	return nil
}
func helperVerifyCredentials(c HelperConfig) error {
	r, e, s := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	fsuid, err := unix.SetfsuidRetUid(-1)
	if err != nil {
		return err
	}
	fsgid, err := unix.SetfsgidRetGid(-1)
	if err != nil {
		return err
	}
	groups, err := unix.Getgroups()
	if err != nil {
		return err
	}
	if uint32(r) != c.UID || uint32(e) != c.UID || uint32(s) != c.UID || uint32(rg) != c.GID || uint32(eg) != c.GID || uint32(sg) != c.GID || uint32(fsuid) != c.UID || uint32(fsgid) != c.GID || len(groups) != 0 {
		return fmt.Errorf("credential drop incomplete")
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || nnp != 1 {
		return fmt.Errorf("no-new-privileges unavailable")
	}
	var caps [2]unix.CapUserData
	header := helperCapHeader
	if err = unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	if caps != helperZeroCaps {
		return fmt.Errorf("capabilities retained")
	}
	for cap := 0; cap <= 63; cap++ {
		value, e := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(cap), 0, 0, 0)
		if e == unix.EINVAL {
			break
		}
		if e != nil || value != 0 {
			return fmt.Errorf("capability bounding set retained")
		}
		ambient, e := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, uintptr(cap), 0, 0)
		if e != nil || ambient != 0 {
			return fmt.Errorf("ambient capabilities retained")
		}
	}
	return nil
}
func helperExecPinned(fd int, argv, env []string) error {
	args, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	vars, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	empty := []byte{0}
	// Catch every fixed authority FD and trusted runtime FD immediately before
	// the syscall. No Go allocation/open occurs between this sweep and exec.
	if err = helperPrepareExecDescriptors(); err != nil {
		return err
	}
	_, _, errno := unix.RawSyscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(&empty[0])), uintptr(unsafe.Pointer(&args[0])), uintptr(unsafe.Pointer(&vars[0])), unix.AT_EMPTY_PATH, 0)
	runtime.KeepAlive(args)
	runtime.KeepAlive(vars)
	runtime.KeepAlive(empty)
	if errno == 0 {
		return errors.New("execveat unexpectedly returned")
	}
	return errno
}
