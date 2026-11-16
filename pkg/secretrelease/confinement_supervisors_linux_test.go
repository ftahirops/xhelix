//go:build linux

package secretrelease

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

type fixtureSupervisorLiveness struct{ dead atomic.Bool }

func (p *fixtureSupervisorLiveness) alive() error {
	if p.dead.Load() {
		return errors.New("fixture supervisor dead")
	}
	return nil
}
func TestSupervisorDeathErrDoesNotDependOnPollingScheduling(t *testing.T) {
	for _, which := range []string{"parent", "watchdog", "both"} {
		t.Run(which, func(t *testing.T) {
			parent, watchdog := &fixtureSupervisorLiveness{}, &fixtureSupervisorLiveness{}
			base, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			// Deliberately start no worker. Direct final IO Err checks must withdraw.
			ctx := &supervisorAdmissionContext{Context: base, cancel: cancel, parent: parent, watchdog: watchdog}
			if ctx.Err() != nil {
				t.Fatal("live fixture unavailable")
			}
			if which != "watchdog" {
				parent.dead.Store(true)
			}
			if which != "parent" {
				watchdog.dead.Store(true)
			}
			if ctx.Err() == nil {
				t.Fatal("dead supervisor remained eligible before watcher ran")
			}
			select {
			case <-ctx.Done():
			default:
				t.Fatal("direct Err failure did not synchronously close Done")
			}
		})
	}
}
func TestSupervisorWatcherCancellationJoinsOwnedWorker(t *testing.T) {
	parent, watchdog := &fixtureSupervisorLiveness{}, &fixtureSupervisorLiveness{}
	ctx, join, err := watchRootSupervisors(context.Background(), parent, watchdog)
	if err != nil {
		t.Fatal(err)
	}
	watchdog.dead.Store(true)
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("watcher did not cancel dead watchdog")
	}
	join()
	if ctx.Err() == nil {
		t.Fatal("joined monitor became eligible")
	}
}
func TestSupervisorReceiptRequiresDistinctRootLifetimesOutsideApplication(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	f.k.mu.Lock()
	good := *f.k.launch.Launch.Evidence
	f.k.mu.Unlock()
	if err := validateConfinementSupervisors(&good, f.g.Process); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing-parent", "missing-watchdog", "parent-is-app", "watchdog-is-app", "same-supervisor", "app-group", "zero-birth", "zero-ticks", "missing-image"} {
		t.Run(mode, func(t *testing.T) {
			e := good
			switch mode {
			case "missing-parent":
				e.ParentProcess = workloadidentity.ProcessRef{}
			case "missing-watchdog":
				e.WatchdogProcess = workloadidentity.ProcessRef{}
			case "parent-is-app":
				e.ParentProcess = f.g.Process
			case "watchdog-is-app":
				e.WatchdogProcess = f.g.Process
			case "same-supervisor":
				e.WatchdogProcess = e.ParentProcess
			case "app-group":
				e.WatchdogProcess.CgroupID = f.g.Process.CgroupID
			case "zero-birth":
				e.ParentProcess.StartBootNS = 0
			case "zero-ticks":
				e.WatchdogStartTicks = 0
			case "missing-image":
				e.WatchdogExeInode = 0
			}
			if validateConfinementSupervisors(&e, f.g.Process) == nil {
				t.Fatal("malformed supervisor identity accepted")
			}
		})
	}
}
func TestRootSupervisorStatusAndExactNanosecondBirth(t *testing.T) {
	root := []byte("Uid:\t0 0 0 0\n")
	if err := validateRootSupervisorStatus(root, false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Uid:\t0 1000 0 0\n", "Uid:\t0 0\n", "Uid:\t0 0 0 0\nUid:\t0 0 0 0\n"} {
		if validateRootSupervisorStatus([]byte(bad), false) == nil {
			t.Fatal("unknown/nonroot supervisor accepted")
		}
	}
	watchdog := "Uid:\t0 0 0 0\nNoNewPrivs:\t1\nCapEff:\t20\nCapPrm:\t20\nCapInh:\t0\nCapAmb:\t0\nCapBnd:\t20\n"
	if err := validateRootSupervisorStatus([]byte(watchdog), true); err != nil {
		t.Fatal(err)
	}
	if validateRootSupervisorStatus([]byte(strings.Replace(watchdog, "CapBnd:\t20", "CapBnd:\t0", 1)), true) == nil {
		t.Fatal("watchdog lost required killing authority without denial")
	}
	ref := workloadidentity.ProcessRef{PID: 55, StartBootNS: 1000001, CgroupID: 99}
	good := taskprobe.Snapshot{PID: 55, UID: 0, StartBootNS: 1000001, CgroupID: 99, EventBootNS: 2000000}
	if err := validateRootSupervisorMeasurement(good, ref, 1500000, 2100000); err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.StartBootNS++ // Same proc clock tick is not equal nanosecond lifetime.
	if validateRootSupervisorMeasurement(bad, ref, 1500000, 2100000) == nil {
		t.Fatal("same-tick PID reuse laundered exact kernel birth")
	}
	if validateRootSupervisorCoordinates(ref, 123, 124, ref.CgroupID) == nil {
		t.Fatal("wrong proc birth ticks accepted")
	}
	if validateRootSupervisorCoordinates(ref, 123, 123, ref.CgroupID+1) == nil {
		t.Fatal("wrong supervisor group accepted")
	}
}
func TestSupervisorNamespacesRejectOrdinaryFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/55/ns", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pid", "cgroup", "user", "mnt"} {
		if err := os.WriteFile(dir+"/55/ns/"+name, []byte("fake"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	o := &PeerObserver{proc: fd, expected: HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}}
	if checkSupervisorNamespaces(o, 55) == nil {
		t.Fatal("ordinary namespace files establish host authority")
	}
}

type supervisedFixtureKernel struct {
	*confinementFixtureKernel
	parent, watchdog supervisorLiveness
}

func (k supervisedFixtureKernel) withPeer(ctx context.Context, _ workloadidentity.ObservedProcess, _ ConfinementLaunch, _ ConfinementPolicy, action func(context.Context) error) error {
	supervised, join, err := watchRootSupervisors(ctx, k.parent, k.watchdog)
	if err != nil {
		return err
	}
	defer join()
	return action(supervised)
}
func TestPrivateMeasuredMarkerRetainsDirectSupervisorLiveness(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	parent, watchdog := &fixtureSupervisorLiveness{}, &fixtureSupervisorLiveness{}
	f.c.kernel = supervisedFixtureKernel{f.k, parent, watchdog}
	if err := f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(ctx context.Context) error {
		parent.dead.Store(true)
		watchdog.dead.Store(true)
		if f.c.takeMeasuredAdmission(context.WithoutCancel(ctx), f.id, f.g) == nil {
			t.Fatal("marker detached from original supervisor lifetimes")
		}
		return ctx.Err()
	}); err == nil {
		t.Fatal("dead supervisors left native gate eligible")
	}
}
