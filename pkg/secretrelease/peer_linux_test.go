//go:build linux

package secretrelease

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func testHostView(t *testing.T) HostNamespaces {
	t.Helper()
	result := HostNamespaces{}
	for _, n := range []struct {
		name string
		out  *uint64
	}{{"pid", &result.PID}, {"cgroup", &result.Cgroup}, {"user", &result.User}, {"mnt", &result.Mount}} {
		var st unix.Stat_t
		if err := unix.Stat("/proc/self/ns/"+n.name, &st); err != nil {
			t.Skip("namespace test view unavailable", err)
		}
		*n.out = st.Ino
	}
	// This local measurement is a test fixture, not production host authority.
	return result
}

func TestPeerNativeHealthWithdrawsBeforeCloseGetsWriteLock(t *testing.T) {
	o, err := NewPeerObserver(testHostView(t))
	if err != nil {
		t.Skip("trusted local view unavailable", err)
	}
	o.mu.RLock()
	locked := true
	defer func() {
		if locked {
			o.mu.RUnlock()
		}
		_ = o.Close()
	}()
	done := make(chan error, 1)
	go func() { done <- o.Close() }()
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		_, ready := o.NativeHealth()
		if !ready {
			break
		}
		select {
		case <-deadline:
			t.Fatal("observer health waited behind retained read lock")
		case <-ticker.C:
		}
	}
	o.mu.RUnlock()
	locked = false
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func peerStatus(uid string) []byte {
	return []byte("Name:\tfixture\nUid:\t" + uid + "\nNoNewPrivs:\t1\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\n")
}
func TestPeerCredentialEvidenceFailsClosed(t *testing.T) {
	good := peerStatus("1000 1000 1000 1000")
	if err := validatePeerStatus(good, 1000); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"root": peerStatus("0 0 0 0"), "mixed-uid": peerStatus("1000 0 1000 1000"),
		"missing-nnp":     []byte(strings.ReplaceAll(string(good), "NoNewPrivs:\t1\n", "")),
		"unset-nnp":       []byte(strings.ReplaceAll(string(good), "NoNewPrivs:\t1", "NoNewPrivs:\t0")),
		"effective-cap":   []byte(strings.ReplaceAll(string(good), "CapEff:\t0000000000000000", "CapEff:\t0000000000200000")),
		"inheritable-cap": []byte(strings.ReplaceAll(string(good), "CapInh:\t0000000000000000", "CapInh:\t0000000000000001")),
		"duplicate":       append(append([]byte(nil), good...), []byte("NoNewPrivs:\t1\n")...),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validatePeerStatus(raw, 1000); err == nil {
				t.Fatal("incomplete or privileged credentials accepted")
			}
		})
	}
	if err := validatePeerStatus(good, 0); err == nil {
		t.Fatal("root native role accepted")
	}
}
func TestUnifiedPeerPathRejectsTraversalAndHybridViews(t *testing.T) {
	for _, raw := range []string{"0::/../../host", "0::/a/../b", "0:://a", "0::/a/", "0::/a\n0::/b", "1:cpu:/a", "1:cpu:/a\n0::/b", "0::/a\x00b"} {
		if _, err := unifiedPeerPath([]byte(raw)); err == nil {
			t.Fatal("unsafe cgroup path accepted")
		}
	}
	for raw, want := range map[string]string{"0::/\n": ".", "0::/system.slice/app.service\n": "system.slice/app.service"} {
		got, err := unifiedPeerPath([]byte(raw))
		if err != nil || got != want {
			t.Fatal("valid path rejected", got, err)
		}
	}
}
func TestPeerStatParsingDoesNotTrustCommOrWrongPID(t *testing.T) {
	raw := "1234 (fixture ) (worker)) S " + strings.Repeat("0 ", 18) + "27 0\n"
	ticks, err := parsePeerTicks([]byte(raw), 1234)
	if err != nil || ticks != 27 {
		t.Fatal(ticks, err)
	}
	if _, err := parsePeerTicks([]byte(raw), 1235); err == nil {
		t.Fatal("wrong process stat accepted")
	}
	if _, err := parsePeerTicks([]byte("1234 (fixture) S 0"), 1234); err == nil {
		t.Fatal("short stat accepted")
	}
}
func TestPeerObserverRequiresExactViewAndIdempotentClose(t *testing.T) {
	if _, err := NewPeerObserver(HostNamespaces{}); err == nil {
		t.Fatal("implicit namespace authority accepted")
	}
	view := testHostView(t)
	wrong := view
	wrong.Mount++
	if o, err := NewPeerObserver(wrong); err == nil {
		o.Close()
		t.Fatal("wrong namespace accepted")
	}
	o, err := NewPeerObserver(view)
	if err != nil {
		t.Skip("unified test host view unavailable", err)
	}
	if _, err := o.Pin(1, 1000); err == nil {
		t.Fatal("PID 1 accepted")
	}
	if _, err := o.Pin(uint32(os.Getpid()), 0); err == nil {
		t.Fatal("root native peer accepted")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Pin(uint32(os.Getpid()), 1000); err == nil {
		t.Fatal("closed observer reused")
	}
}
func livePeerFixture(t *testing.T) (*PeerObserver, *PinnedPeer, func()) {
	t.Helper()
	o, err := NewPeerObserver(testHostView(t))
	if err != nil {
		t.Skip("host view unavailable", err)
	}
	t.Cleanup(func() { o.Close() })
	// Qualify the host's visible cgroup view before judging Pin. Do not turn an
	// unexplained Pin failure into a skip on an otherwise supported fixture.
	raw, err := readPeerAt(o.proc, strconv.FormatUint(uint64(os.Getpid()), 10)+"/cgroup", 16<<10)
	if err != nil {
		t.Skip("host cgroup view unavailable", err)
	}
	path, err := unifiedPeerPath(raw)
	if err != nil {
		t.Skip("host unified cgroup view unavailable", err)
	}
	if _, err := o.cgroupID(path); err != nil {
		t.Skip("nondelegated visible host cgroup required", err)
	}
	tool, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("isolated no-new-privileges fixture requires setpriv")
	}
	args := []string{"--no-new-privs"}
	uid := uint32(os.Getuid())
	if os.Geteuid() == 0 {
		uid = 65534
		args = append(args, "--reuid=65534", "--regid=65534", "--clear-groups")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("fixture sleep unavailable")
	}
	args = append(args, sleep, "30")
	child := exec.Command(tool, args...)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { child.Process.Kill(); _ = child.Wait() }) }
	t.Cleanup(stop)
	var p *PinnedPeer
	var last error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p, last = o.Pin(uint32(child.Process.Pid), uid)
		if last == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if p == nil {
		t.Fatal("qualified live peer could not be pinned", last)
	}
	t.Cleanup(func() { p.Close() })
	return o, p, stop
}
func TestPinnedPeerReadbackAndExit(t *testing.T) {
	_, p, stop := livePeerFixture(t)
	snapshot, err := p.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Peer.PID <= 1 || snapshot.Peer.UID == 0 || snapshot.CgroupID == 0 || snapshot.StartTicks == 0 {
		t.Fatal("incomplete pinned process snapshot")
	}
	at, err := runtimecontext.BootNS()
	if err != nil {
		t.Fatal(err)
	}
	id := workloadidentity.ObservedProcess{BootID: snapshot.BootID, Observation: workloadidentity.Observation{UID: snapshot.Peer.UID, ProcessRef: workloadidentity.ProcessRef{PID: snapshot.Peer.PID, StartBootNS: 1, CgroupID: snapshot.CgroupID}, BootID: snapshot.BootID, EventBootNS: at}, Workload: model.WorkloadContext{Authenticated: true}}
	if err := p.Check(id); err != nil {
		t.Fatal(err)
	}
	wrong := id
	wrong.Observation.CgroupID++
	if err := p.Check(wrong); err == nil {
		t.Fatal("different current cgroup accepted")
	}
	old := id
	old.Observation.EventBootNS = snapshot.Peer.PinnedAtBootNS
	if err := p.Check(old); err == nil {
		t.Fatal("pre-pin observed generation accepted")
	}
	stop()
	if _, err := p.Snapshot(); err == nil {
		t.Fatal("exited pinned process accepted")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Snapshot(); err == nil {
		t.Fatal("closed pin accepted")
	}
}

func TestBoundedPeerReadRejectsSymlinksAndOversize(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(root+"/large", []byte(strings.Repeat("x", 100)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("large", root+"/link"); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := readPeerAt(fd, "large", 32); err == nil {
		t.Fatal("oversized record accepted")
	}
	if _, err := readPeerAt(fd, "link", 1024); err == nil {
		t.Fatal("symlink read accepted")
	}
	if _, err := readPeerAt(fd, "../outside", 1024); err == nil {
		t.Fatal("path escaped root")
	}
	// A FIFO must be rejected immediately, without waiting for a writer.
	if err := unix.Mkfifo(root+"/fifo", 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPeerAt(fd, "fifo", 32); err == nil {
		t.Fatal("special file accepted")
	}
}

func TestLivePinBudgetAndObserverShutdownDrainHandles(t *testing.T) {
	o, p, _ := livePeerFixture(t)
	peer := p.Peer()
	pins := []*PinnedPeer{p}
	for len(pins) < maxLivePins {
		next, err := o.Pin(peer.PID, peer.UID)
		if err != nil {
			t.Fatal("pin budget exhausted prematurely", err)
		}
		pins = append(pins, next)
	}
	if extra, err := o.Pin(peer.PID, peer.UID); err == nil {
		extra.Close()
		t.Fatal("unbounded live pins admitted")
	}
	if err := pins[len(pins)-1].Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := o.Pin(peer.PID, peer.UID)
	if err != nil {
		t.Fatal("closed pin did not release capacity", err)
	}
	pins = append(pins, replacement)
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pin := range pins {
		if _, err := pin.Snapshot(); err == nil {
			t.Fatal("observer shutdown left active pin")
		}
		if err := pin.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.pins) != 0 {
		t.Fatal("observer retained closed pin ownership")
	}
}

func TestConcurrentObserverCloseWaitsForPinDrain(t *testing.T) {
	o, p, _ := livePeerFixture(t)
	p.mu.Lock()
	var once sync.Once
	unlock := func() { once.Do(func() { p.mu.Unlock() }) }
	defer unlock()
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { first <- o.Close() }()
	deadline := time.Now().Add(2 * time.Second)
	closed := false
	for time.Now().Before(deadline) {
		o.mu.RLock()
		closed = o.closed
		o.mu.RUnlock()
		if closed {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !closed {
		t.Fatal("observer shutdown did not begin")
	}
	go func() { second <- o.Close() }()
	select {
	case err := <-second:
		t.Fatal("concurrent close returned before pin drain", err)
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	for _, done := range []chan error{first, second} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("observer shutdown deadlocked")
		}
	}
	o.mu.RLock()
	remaining := len(o.pins)
	o.mu.RUnlock()
	if remaining != 0 {
		t.Fatal("concurrent close retained live handles")
	}
}
func TestZeroValuePeerBoundariesNeverCloseUnownedDescriptors(t *testing.T) {
	before, beforeErr := unix.FcntlInt(0, unix.F_GETFD, 0)
	var observer PeerObserver
	var pin PinnedPeer
	if err := observer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := observer.Pin(1234, 1000); err == nil {
		t.Fatal("uninitialized observer admitted peer")
	}
	if _, err := pin.Snapshot(); err == nil {
		t.Fatal("uninitialized pin produced identity")
	}
	after, afterErr := unix.FcntlInt(0, unix.F_GETFD, 0)
	if (beforeErr == nil) != (afterErr == nil) || (beforeErr == nil && before != after) {
		t.Fatal("zero-value cleanup changed unowned stdin")
	}
}
func TestCgroupReadbackRejectsDelegationAndSymlinkPaths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned cgroup-control permission fixture")
	}
	for _, mode := range []string{"writable-root", "writable-procs", "writable-threads", "delegated", "threaded", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			for name, value := range map[string]string{"cgroup.procs": "", "cgroup.threads": "", "cgroup.type": "domain\n"} {
				if err := os.WriteFile(root+"/"+name, []byte(value), 0644); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "writable-root":
				if err := os.Chmod(root, 0777); err != nil {
					t.Fatal(err)
				}
			case "writable-procs":
				if err := os.Chmod(root+"/cgroup.procs", 0666); err != nil {
					t.Fatal(err)
				}
			case "writable-threads":
				if err := os.Chmod(root+"/cgroup.threads", 0666); err != nil {
					t.Fatal(err)
				}
			case "delegated":
				if err := os.Chown(root+"/cgroup.procs", 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "threaded":
				if err := os.WriteFile(root+"/cgroup.type", []byte("threaded\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(".", root+"/linked"); err != nil {
					t.Fatal(err)
				}
			}
			fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			// Private path-check fixture only. The public constructor separately refuses
			// ordinary filesystems, so these files never qualify as a real cgroup mount.
			o := &PeerObserver{cgroup: fd}
			path := "."
			if mode == "symlink" {
				path = "linked"
			}
			if _, err := o.cgroupID(path); err == nil {
				t.Fatal("unsafe membership control accepted")
			}
		})
	}
}

func TestTrustedRootDuplicatesAreCloseOnExec(t *testing.T) {
	fd, err := unix.Open(t.TempDir(), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	copied, err := duplicatePeerRoot(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(copied)
	flags, err := unix.FcntlInt(uintptr(copied), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("trusted host root could survive exec", flags, err)
	}
}
func TestPidfdReadinessRetriesInterruptsWithoutTreatingThemAsLife(t *testing.T) {
	calls := 0
	err := peerAlivePoll(10, func(p []unix.PollFd, _ int) (int, error) {
		calls++
		if calls < 3 {
			return -1, unix.EINTR
		}
		return 0, nil
	})
	if err != nil || calls != 3 {
		t.Fatal("transient readiness interrupt was not retried", err, calls)
	}
	calls = 0
	err = peerAlivePoll(10, func(p []unix.PollFd, _ int) (int, error) {
		calls++
		if calls == 1 {
			return -1, unix.EINTR
		}
		p[0].Revents = unix.POLLIN
		return 1, nil
	})
	if err == nil || calls != 2 {
		t.Fatal("interrupt hid exited process", err, calls)
	}
	calls = 0
	if err := peerAlivePoll(10, func([]unix.PollFd, int) (int, error) { calls++; return -1, unix.EINTR }); err == nil || calls != 8 {
		t.Fatal("readiness retry is unbounded or fail-open", err, calls)
	}
}
