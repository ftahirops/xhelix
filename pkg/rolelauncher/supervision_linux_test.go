//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These are ordinary disposable child processes, not cgroup or AppArmor tests.
// Temporary files simulate an already validated owned-group handle so we can
// prove pidfd fault classification, exact-child kill, joins and error reporting.
func supervisionFixture(t *testing.T, appDuration, watchDuration string, delayAppWait bool) (*Process, func()) {
	t.Helper()
	tool, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("ordinary sleep fixture unavailable")
	}
	app := exec.Command(tool, appDuration)
	appfd := -1
	app.SysProcAttr = &syscall.SysProcAttr{PidFD: &appfd}
	if err = app.Start(); err != nil {
		t.Fatal(err)
	}
	waitAllowed := make(chan struct{})
	var allowOnce sync.Once
	releaseWait := func() { allowOnce.Do(func() { close(waitAllowed) }) }
	p := &Process{PID: uint32(app.Process.Pid), cmd: app, pidfd: appfd, done: make(chan struct{}), watchdogPIDfd: -1, closeLock: make(chan struct{}, 1)}
	go func() { <-waitAllowed; p.waitErr = app.Wait(); close(p.done) }()
	var dog *exec.Cmd
	t.Cleanup(func() {
		_ = app.Process.Kill()
		if dog != nil && dog.Process != nil {
			_ = dog.Process.Kill()
		}
		releaseWait()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if p.group != nil {
			_ = p.Close(ctx)
		}
		if !p.closed.Load() {
			<-p.done
			if p.watchdogDone != nil {
				<-p.watchdogDone
			}
			_ = unix.Close(p.pidfd)
			if p.watchdogPIDfd >= 0 {
				_ = unix.Close(p.watchdogPIDfd)
			}
			if p.group != nil {
				_ = p.group.Close()
			}
		}
	})
	if !delayAppWait {
		releaseWait()
	} else {
		waitPidfdFixture(t, appfd)
	}
	dog = exec.Command(tool, watchDuration)
	dogfd := -1
	dog.SysProcAttr = &syscall.SysProcAttr{PidFD: &dogfd}
	if err = dog.Start(); err != nil {
		t.Fatal(err)
	}
	p.watchdogPID = uint32(dog.Process.Pid)
	p.watchdogPIDfd = dogfd
	p.watchdogDone = make(chan struct{})
	go func() { p.watchdogErr = dog.Wait(); close(p.watchdogDone) }()
	groupPath := t.TempDir()
	if err = os.WriteFile(filepath.Join(groupPath, "cgroup.kill"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(groupPath, "cgroup.events"), []byte("populated 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p.group, err = os.Open(groupPath)
	if err != nil {
		t.Fatal(err)
	}
	return p, releaseWait
}
func waitPidfdFixture(t *testing.T, fd int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ready, err := pidfdExited(fd)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture child never reached kernel exit")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestParentMonitorKillsExactChildAndSurfacesWatchdogFailure(t *testing.T) {
	p, _ := supervisionFixture(t, "60", "60", false)
	p.startSupervisionMonitor()
	if err := unix.PidfdSendSignal(p.watchdogPIDfd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := p.Wait(ctx); err == nil || !strings.Contains(err.Error(), "watchdog") {
		t.Fatalf("supervision failure missing from Wait: %v", err)
	}
	if state, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !state.Signaled() || state.Signal() != syscall.SIGKILL {
		t.Fatalf("exact application child was not killed: %v", p.cmd.ProcessState)
	}
	status := p.Status()
	if status.SupervisionFault == "" || !status.Closed || status.MonitorRunning || status.CleanupError != "" {
		t.Fatalf("fault/cleanup status incorrect: %+v", status)
	}
	if exited, err := pidfdExited(p.pidfd); err == nil && !exited {
		t.Fatal("application stayed alive after supervisor loss")
	}
	if err := p.Close(ctx); err == nil {
		t.Fatal("subsequent Close erased latched supervision failure")
	}
}
func TestParentMonitorNormalExitUsesKernelReadinessBeforeGoWait(t *testing.T) {
	p, release := supervisionFixture(t, "0.01", "0.01", true)
	select {
	case <-p.done:
		t.Fatal("fixture did not delay Go Wait")
	default:
	}
	p.startSupervisionMonitor()
	select {
	case <-p.monitorDone:
	case <-time.After(2 * time.Second):
		t.Fatal("normal-exit monitor did not join")
	}
	if status := p.Status(); status.SupervisionFault != "" || status.MonitorRunning {
		t.Fatalf("normal kernel exit was mistaken for watchdog failure: %+v", status)
	}
	release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Wait(ctx); err != nil {
		t.Fatalf("normal application/watchdog exit was not clean: %v", err)
	}
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
func TestParentMonitorConcurrentCloseAndWaitJoinWithoutSelfDeadlock(t *testing.T) {
	p, _ := supervisionFixture(t, "60", "60", false)
	p.startSupervisionMonitor()
	if err := unix.PidfdSendSignal(p.watchdogPIDfd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	// Wait until fault publication, then race explicit Close with monitor cleanup.
	deadline := time.Now().Add(time.Second)
	for p.Status().SupervisionFault == "" {
		if time.Now().After(deadline) {
			t.Fatal("supervision fault not published")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- p.Close(ctx) }()
	go func() { results <- p.Wait(ctx) }()
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("join deadlocked: %v", err)
			}
			if err == nil {
				t.Fatal("concurrent observer lost supervision failure")
			}
		case <-ctx.Done():
			t.Fatal("supervision Close/Wait did not join")
		}
	}
	if s := p.Status(); !s.Closed || s.MonitorRunning {
		t.Fatalf("concurrent cleanup lost custody: %+v", s)
	}
}

func TestParentMonitorFailedGroupCleanupRetainsRetryCustody(t *testing.T) {
	p, _ := supervisionFixture(t, "60", "60", false)
	groupPath := p.group.Name()
	if err := os.Remove(filepath.Join(groupPath, "cgroup.kill")); err != nil {
		t.Fatal(err)
	}
	p.startSupervisionMonitor()
	if err := unix.PidfdSendSignal(p.watchdogPIDfd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.monitorDone:
	case <-time.After(3 * time.Second):
		t.Fatal("failed cleanup did not return retained custody")
	}
	if status := p.Status(); status.Closed || status.CleanupError == "" || status.SupervisionFault == "" {
		t.Fatalf("failed cleanup lost explicit retry state: %+v", status)
	}
	if exited, err := pidfdExited(p.pidfd); err != nil || !exited {
		t.Fatalf("failed group write did not kill the exact child: %v", err)
	}
	if _, err := unix.FcntlInt(p.group.Fd(), unix.F_GETFD, 0); err != nil {
		t.Fatalf("failed cleanup released group custody: %v", err)
	}
	if err := os.WriteFile(filepath.Join(groupPath, "cgroup.kill"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Close(ctx); err == nil {
		t.Fatal("successful cleanup retry erased the historical supervision fault")
	}
	if !p.Status().Closed {
		t.Fatal("cleanup retry did not join and release retained custody")
	}
}
func TestParentSupervisorStatusAndBirthParsing(t *testing.T) {
	parent := []byte("Uid:\t0\t0\t0\t0\n")
	if err := supervisorRootStatus(parent, false); err != nil {
		t.Fatal(err)
	}
	dog := "Uid:\t0\t0\t0\t0\nNoNewPrivs:\t1\nCapEff:\t0000000000000020\nCapPrm:\t0000000000000020\nCapBnd:\t0000000000000020\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\nGroups:\t\n"
	if err := supervisorRootStatus([]byte(dog), true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(dog, "Uid:\t0\t0\t0\t0", "Uid:\t0\t0\t1000\t0", 1), strings.Replace(dog, "CapEff:\t0000000000000020", "CapEff:\t0000000000000021", 1), strings.Replace(dog, "Groups:\t\n", "Groups:\t0\n", 1), strings.Replace(dog, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)} {
		if err := supervisorRootStatus([]byte(bad), true); err == nil {
			t.Fatal("unsafe watchdog status accepted")
		}
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[19] = "9007199254740993"
	raw := []byte("1234 (name ) with spaces) " + strings.Join(fields, " "))
	if ticks, err := supervisorTicks(raw, 1234); err != nil || ticks != 9007199254740993 {
		t.Fatal(ticks, err)
	}
	if _, err := supervisorTicks(raw, 1235); err == nil {
		t.Fatal("wrong supervisor PID accepted")
	}
	fields[19] = "0"
	if _, err := supervisorTicks([]byte("1234 (x) "+strings.Join(fields, " ")), 1234); err == nil {
		t.Fatal("zero birth ticks accepted")
	}
	if _, err := pidfdExited(-1); err == nil {
		t.Fatal("missing pidfd accepted")
	}
}
