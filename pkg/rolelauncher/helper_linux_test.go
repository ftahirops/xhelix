//go:build linux

package rolelauncher

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func helperTestConfig() HelperConfig {
	return HelperConfig{Version: 1, Nonce: strings.Repeat("a", 64), ParentPID: 123, ParentUID: 0, UID: 1001, GID: 1001, CgroupID: 99, Profile: "xhelix.reader", ExecutableSHA256: strings.Repeat("b", 64), Argv: []string{"approved-app", "--port=8080"}, Env: []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C", "TZ=UTC"}, TimeoutMS: 2000}
}
func TestHelperApprovedConfigurationBoundsAndFixedEnvironment(t *testing.T) {
	peer := &unix.Ucred{Pid: 123, Uid: 0}
	if err := validateHelperConfig(helperTestConfig(), peer); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*HelperConfig){
		"wrong-parent": func(c *HelperConfig) { c.ParentPID++ }, "root-app": func(c *HelperConfig) { c.UID = 0 }, "root-group": func(c *HelperConfig) { c.GID = 0 }, "short-nonce": func(c *HelperConfig) { c.Nonce = "a" }, "upper-nonce": func(c *HelperConfig) { c.Nonce = strings.Repeat("A", 64) }, "invalid-profile": func(c *HelperConfig) { c.Profile = "reader\nexec other" }, "namespace-profile": func(c *HelperConfig) { c.Profile = ":ns://profile" }, "tab-profile": func(c *HelperConfig) { c.Profile = "reader\tother" }, "loader-env": func(c *HelperConfig) { c.Env = []string{"LD_PRELOAD=/tmp/attack"} }, "runtime-env": func(c *HelperConfig) { c.Env = []string{"GODEBUG=unsafe"} }, "path-env": func(c *HelperConfig) { c.Env = []string{"PATH=/tmp:/bin"} }, "duplicate-env": func(c *HelperConfig) { c.Env = []string{"TZ=UTC", "TZ=UTC"} }, "unbounded-env": func(c *HelperConfig) { c.Env = make([]string, 5) }, "bad-argv": func(c *HelperConfig) { c.Argv = []string{"app\x00bad"} }, "argv-volume": func(c *HelperConfig) {
			c.Argv = []string{strings.Repeat("a", 4096), strings.Repeat("b", 4096), strings.Repeat("c", 4096), "extra"}
		}, "timeout": func(c *HelperConfig) { c.TimeoutMS = 10001 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := helperTestConfig()
			mutate(&c)
			if err := validateHelperConfig(c, peer); err == nil {
				t.Fatal("unsafe helper configuration accepted")
			}
		})
	}
}
func TestHelperParserRejectsAmbiguousAndDeepControlData(t *testing.T) {
	raw, _ := json.Marshal(helperTestConfig())
	var got HelperConfig
	if err := helperDecode(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte(`{"version":1,"version":2}`), []byte(`{"unknown":true}`), []byte(`{} {}`), []byte(`{"argv":[[[[["x"]]]]]}`), append([]byte(`{"profile":"`), 0xff, '"', '}'), []byte(strings.Repeat(" ", HelperPacketLimit+1))} {
		if err := helperDecode(raw, &got); err == nil {
			t.Fatalf("ambiguous helper control input accepted: %.30q", raw)
		}
	}
}
func helperTestELF() []byte {
	b := make([]byte, 128)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], 2)
	machine := uint16(62)
	if runtime.GOARCH == "arm64" {
		machine = 183
	}
	binary.LittleEndian.PutUint16(b[18:], machine)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint64(b[24:], 0x400078)
	binary.LittleEndian.PutUint64(b[32:], 64)
	binary.LittleEndian.PutUint16(b[52:], 64)
	binary.LittleEndian.PutUint16(b[54:], 56)
	binary.LittleEndian.PutUint16(b[56:], 1)
	binary.LittleEndian.PutUint32(b[64:], 1)
	binary.LittleEndian.PutUint32(b[68:], 5)
	binary.LittleEndian.PutUint64(b[80:], 0x400000)
	binary.LittleEndian.PutUint64(b[88:], 0x400000)
	binary.LittleEndian.PutUint64(b[96:], uint64(len(b)))
	binary.LittleEndian.PutUint64(b[104:], uint64(len(b)))
	binary.LittleEndian.PutUint64(b[112:], 4096)
	return b
}
func TestHelperPinnedExecutableRejectsInterpreterAndMutableMetadata(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("positive protected-file fixture requires root file ownership")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("helper ABI intentionally unqualified")
	}
	for _, which := range []string{"static", "script", "interpreter", "wrong-digest", "writable", "entry"} {
		t.Run(which, func(t *testing.T) {
			raw := helperTestELF()
			switch which {
			case "script":
				raw = []byte("#!/bin/sh\nexit 0\n")
			case "interpreter":
				binary.LittleEndian.PutUint32(raw[64:], 3)
			case "entry":
				binary.LittleEndian.PutUint64(raw[24:], 0x900000)
			}
			path := filepath.Join(t.TempDir(), "app")
			mode := os.FileMode(0700)
			if which == "writable" {
				mode = 0770
			}
			if err := os.WriteFile(path, raw, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			sum := sha256.Sum256(raw)
			want := hex.EncodeToString(sum[:])
			if which == "wrong-digest" {
				want = strings.Repeat("0", 64)
			}
			err = helperCheckExecutable(int(file.Fd()), want)
			if which == "static" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unqualified executable accepted")
			}
		})
	}
}
func helperSocketPair(t *testing.T) (int, int, *unix.Ucred) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(pair[0]); unix.Close(pair[1]) })
	if err = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		t.Fatal(err)
	}
	if err = unix.SetNonblock(pair[0], true); err != nil {
		t.Fatal(err)
	}
	return pair[0], pair[1], &unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
}
func TestHelperPacketCredentialsBoundsAndReceivedRightsCleanup(t *testing.T) {
	for _, which := range []string{"valid", "wrong-uid", "oversize", "rights"} {
		t.Run(which, func(t *testing.T) {
			left, right, cred := helperSocketPair(t)
			raw := []byte(`{"version":1,"stage":"measure"}`)
			var control []byte
			var pipe [2]int
			if which == "wrong-uid" {
				cred.Uid++
			}
			if which == "oversize" {
				raw = make([]byte, HelperPacketLimit+2)
			}
			if which == "rights" {
				if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
					t.Fatal(err)
				}
				defer unix.Close(pipe[0])
				control = unix.UnixRights(pipe[1])
			}
			if err := unix.Sendmsg(right, raw, control, nil, unix.MSG_NOSIGNAL); err != nil {
				t.Fatal(err)
			}
			if which == "rights" {
				unix.Close(pipe[1])
			}
			got, err := helperReceiveAt(left, cred, time.Now().Add(time.Second))
			if which == "valid" {
				if err != nil || len(got) == 0 {
					t.Fatal("credential-bound packet failed", err)
				}
			} else if err == nil {
				t.Fatal("invalid credential/bounds/descriptor accepted")
			}
			if which == "rights" {
				var b [1]byte
				n, e := unix.Read(pipe[0], b[:])
				if e != nil || n != 0 {
					t.Fatalf("received write right was not closed: %d %v", n, e)
				}
			}
		})
	}
}
func TestHelperParkedControlDeadlineAndFalseParent(t *testing.T) {
	left, _, cred := helperSocketPair(t)
	start := time.Now()
	if _, err := helperReceiveAt(left, cred, time.Now().Add(45*time.Millisecond)); err == nil {
		t.Fatal("parked helper ignored deadline")
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatal("bounded parked poll overran")
	}
	if _, err := helperControlParentAt(left); err == nil {
		t.Fatal("same-process socket accepted as protected parent")
	}
}
func TestHelperWatchdogRequiresExactLivePidfds(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skip("pidfd unavailable", err)
	}
	defer unix.Close(fd)
	if err = watchdogCheckPIDFD(fd, uint32(os.Getpid())); err != nil {
		t.Fatal(err)
	}
	if err = watchdogCheckPIDFD(fd, uint32(os.Getpid()+1)); err == nil {
		t.Fatal("pidfd target confusion accepted")
	}
	left, _, _ := helperSocketPair(t)
	if err = watchdogCheckPIDFD(left, uint32(os.Getpid())); err == nil {
		t.Fatal("non-pidfd accepted")
	}
}
func TestHelperWatchdogConfigurationCannotTargetParentOrItself(t *testing.T) {
	peer := &unix.Ucred{Pid: 123, Uid: 0}
	base := WatchdogConfig{Version: 1, Nonce: strings.Repeat("a", 64), ParentPID: 123, ApplicationPID: 456, CgroupID: 99, TimeoutMS: 1000}
	if err := validateWatchdogConfig(base, peer); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*WatchdogConfig){func(c *WatchdogConfig) { c.ApplicationPID = c.ParentPID }, func(c *WatchdogConfig) { c.ApplicationPID = uint32(os.Getpid()) }, func(c *WatchdogConfig) { c.Nonce = "" }, func(c *WatchdogConfig) { c.CgroupID = 0 }} {
		cfg := base
		mutate(&cfg)
		if err := validateWatchdogConfig(cfg, peer); err == nil {
			t.Fatal("unsafe watchdog target accepted")
		}
	}
}

// The child rejects before any credential/AppArmor/cgroup operation. This proves
// the real inherited-FD packet boundary without running privileged success paths.
func TestHelperRealChildRejectsInvalidParentConfiguration(t *testing.T) {
	if os.Getenv("XHELIX_HELPER_NEGATIVE_CHILD") == "1" {
		if RunHelper() == nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("protected root parent required for real helper hello")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(pair[0]), "parent-control")
	defer parent.Close()
	child := os.NewFile(uintptr(pair[1]), "child-control")
	defer child.Close()
	if err = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		t.Fatal(err)
	}
	errorRead, errorWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer errorRead.Close()
	defer errorWrite.Close()
	app, err := os.CreateTemp(t.TempDir(), "unexecuted-app")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	group, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	image, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperRealChildRejectsInvalidParentConfiguration$")
	cmd.Env = append(os.Environ(), "XHELIX_HELPER_NEGATIVE_CHILD=1")
	cmd.ExtraFiles = []*os.File{child, errorWrite, app, group, image}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child.Close()
	errorWrite.Close()
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	peer := &unix.Ucred{Pid: int32(cmd.Process.Pid), Uid: 0, Gid: uint32(os.Getgid())}
	raw, err := helperReceiveAt(pair[0], peer, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var hello HelperPacket
	if err = helperDecode(raw, &hello); err != nil || hello.Stage != "hello" {
		t.Fatal("real helper hello missing", err)
	}
	config := helperTestConfig()
	config.ParentPID = uint32(os.Getpid())
	config.Nonce = "INVALID-MUST-NOT-APPEAR-IN-ERROR"
	raw, _ = json.Marshal(config)
	if err = unix.Sendmsg(pair[0], raw, nil, nil, unix.MSG_NOSIGNAL); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal("negative helper child failed", err)
	}
	output, err := io.ReadAll(io.LimitReader(errorRead, HelperPacketLimit+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(output) == 0 || len(output) > HelperFailureLimit || bytes.Contains(output, []byte(config.Nonce)) {
		t.Fatalf("helper error output not bounded/generic: %q", output)
	}
	var failure HelperPacket
	if err = helperDecode(bytes.TrimSpace(output), &failure); err != nil || failure.Stage != "error" || failure.FailureStage != HelperFailConfigValidate || failure.Errno != 0 {
		t.Fatal("generic helper error missing", err)
	}
}
