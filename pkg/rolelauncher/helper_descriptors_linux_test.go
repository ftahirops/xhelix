//go:build linux

package rolelauncher

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type helperDescriptorIdentity struct {
	FD            int
	Device, Inode uint64
}

func helperDescriptorFixtureRun() error {
	runtime.LockOSThread()
	mode := os.Getenv("XHELIX_HELPER_DESCRIPTOR_CHILD")
	if mode == "executed" {
		var expected []helperDescriptorIdentity
		if json.Unmarshal([]byte(os.Getenv("XHELIX_HELPER_DESCRIPTOR_IDENTITIES")), &expected) != nil || len(expected) > 32 {
			return fmt.Errorf("invalid descriptor fixture")
		}
		for _, v := range expected {
			var st unix.Stat_t
			if unix.Fstat(v.FD, &st) == nil && uint64(st.Dev) == v.Device && st.Ino == v.Inode {
				return fmt.Errorf("helper descriptor survived successful exec")
			}
		}
		return nil
	}
	// Only five explicitly supplied fixture descriptors and descriptors created
	// by this child are examined. No host/private descriptor enumeration occurs.
	expected := make([]helperDescriptorIdentity, 0, 24)
	for fd := 3; fd <= 7; fd++ {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		expected = append(expected, helperDescriptorIdentity{FD: fd, Device: uint64(st.Dev), Inode: st.Ino})
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	for i := 0; i < 4; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		files = append(files, r, w)
	}
	r, w := files[len(files)-2], files[len(files)-1]
	if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	for _, f := range files {
		connection, err := f.SyscallConn()
		if err != nil {
			return err
		}
		var checkErr error
		if err = connection.Control(func(fd uintptr) {
			if fd < 8 {
				checkErr = fmt.Errorf("high descriptor fixture expected")
				return
			}
			var st unix.Stat_t
			if checkErr = unix.Fstat(int(fd), &st); checkErr != nil {
				return
			}
			expected = append(expected, helperDescriptorIdentity{FD: int(fd), Device: uint64(st.Dev), Inode: st.Ino})
			var flags int
			flags, checkErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
			if checkErr == nil {
				_, checkErr = unix.FcntlInt(fd, unix.F_SETFD, flags&^unix.FD_CLOEXEC)
			}
		}); err != nil {
			return err
		}
		if checkErr != nil {
			return checkErr
		}
	}
	if err := helperPreserveRuntimeDescriptors(); err != nil {
		return err
	}
	for _, f := range files {
		connection, err := f.SyscallConn()
		if err != nil {
			return err
		}
		var checkErr error
		if err = connection.Control(func(fd uintptr) {
			flags, e := unix.FcntlInt(fd, unix.F_GETFD, 0)
			if e != nil || flags&unix.FD_CLOEXEC == 0 {
				checkErr = fmt.Errorf("runtime descriptor was closed or not marked")
			}
		}); err != nil {
			return err
		}
		if checkErr != nil {
			return checkErr
		}
	}
	// Continue Go netpoll/timer/goroutine activity on the execution thread.
	// The old close_range(UNSHARE) invalidated these live descriptors/epoll.
	done := make(chan error, 1)
	go func() { time.Sleep(10 * time.Millisecond); _, err := w.Write([]byte{'x'}); done <- err }()
	var value [1]byte
	if _, err := io.ReadFull(r, value[:]); err != nil {
		return err
	}
	if err := <-done; err != nil || value[0] != 'x' {
		return fmt.Errorf("Go runtime did not survive descriptor preparation")
	}
	image, err := os.Open(os.Args[0])
	if err != nil {
		return err
	}
	defer image.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(image.Fd()), &st); err != nil {
		return err
	}
	expected = append(expected, helperDescriptorIdentity{FD: int(image.Fd()), Device: uint64(st.Dev), Inode: st.Ino})
	raw, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	env := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "XHELIX_HELPER_DESCRIPTOR_CHILD=") && !strings.HasPrefix(entry, "XHELIX_HELPER_DESCRIPTOR_IDENTITIES=") {
			env = append(env, entry)
		}
	}
	env = append(env, "XHELIX_HELPER_DESCRIPTOR_CHILD=executed", "XHELIX_HELPER_DESCRIPTOR_IDENTITIES="+string(raw))
	// Actual production execveat wrapper, not a subprocess replacement. After
	// exec the new runtime may reuse FD numbers: inode identity prevents confusing
	// its new descriptors with leaked helper authority or runtime pipe handles.
	return helperExecPinned(int(image.Fd()), []string{"descriptor-probe", "-test.run=^TestHelperRuntimeSurvivesDescriptorPreparationAndExecLeaksNoHandles$"}, env)
}
func TestHelperRuntimeSurvivesDescriptorPreparationAndExecLeaksNoHandles(t *testing.T) {
	if os.Getenv("XHELIX_HELPER_DESCRIPTOR_CHILD") != "" {
		if helperDescriptorFixtureRun() != nil {
			os.Exit(21)
		}
		os.Exit(0)
	}
	var inherited []*os.File
	for i := 0; i < 5; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		inherited = append(inherited, r)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperRuntimeSurvivesDescriptorPreparationAndExecLeaksNoHandles$")
	cmd.Env = append(os.Environ(), "XHELIX_HELPER_DESCRIPTOR_CHILD=preexec")
	cmd.ExtraFiles = inherited
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("real descriptor/exec child failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("descriptor/exec child failed to terminate")
	}
}
