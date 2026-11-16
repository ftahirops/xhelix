//go:build linux

package secretrelease

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

type rootSupervisorPin struct {
	mu       sync.RWMutex
	fd       int
	observer *PeerObserver // roots retained by actual withPeer boundary
	process  workloadidentity.ProcessRef
	ticks    uint64
	watchdog *ConfinementLaunchEvidenceV2
}

func (p *rootSupervisorPin) close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fd < 0 {
		return nil
	}
	err := unix.Close(p.fd)
	p.fd = -1
	return err
}
func (p *rootSupervisorPin) alive() error {
	if p == nil {
		return fmt.Errorf("supervisor pin unavailable")
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.fd < 0 {
		return fmt.Errorf("supervisor pin unavailable")
	}
	return peerAlive(p.fd)
}
func validateRootSupervisorStatus(raw []byte, watchdog bool) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		switch name {
		case "Uid:":
			if seen[name] || len(fields) != 5 {
				return fmt.Errorf("complete unique root supervisor credentials required")
			}
			seen[name] = true
			for _, v := range fields[1:] {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil || n != 0 {
					return fmt.Errorf("protected supervisor must retain exact root UID set")
				}
			}
		case "NoNewPrivs:", "CapEff:", "CapPrm:", "CapInh:", "CapAmb:", "CapBnd:":
			if !watchdog {
				continue
			}
			if seen[name] || len(fields) != 2 {
				return fmt.Errorf("complete watchdog hardening required")
			}
			seen[name] = true
			if name == "NoNewPrivs:" {
				if fields[1] != "1" {
					return fmt.Errorf("watchdog no-new-privileges required")
				}
				continue
			}
			n, err := strconv.ParseUint(fields[1], 16, 64)
			want := uint64(0)
			if name == "CapEff:" || name == "CapPrm:" || name == "CapBnd:" {
				want = uint64(1) << unix.CAP_KILL
			}
			if err != nil || n != want {
				return fmt.Errorf("watchdog must retain only approved kill capability")
			}
		}
	}
	want := 1
	if watchdog {
		want = 7
	}
	if len(seen) != want {
		return fmt.Errorf("supervisor credential evidence incomplete")
	}
	return nil
}
func checkSupervisorNamespaces(o *PeerObserver, pid uint32) error {
	base := strconv.FormatUint(uint64(pid), 10) + "/ns/"
	for _, n := range []struct {
		name  string
		inode uint64
	}{{"pid", o.expected.PID}, {"cgroup", o.expected.Cgroup}, {"user", o.expected.User}, {"mnt", o.expected.Mount}} {
		fd, err := unix.Openat(o.proc, base+n.name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		var fs unix.Statfs_t
		err = unix.Fstat(fd, &st)
		fsErr := unix.Fstatfs(fd, &fs)
		unix.Close(fd)
		if err != nil || fsErr != nil || int64(fs.Type) != unix.NSFS_MAGIC || st.Ino != n.inode {
			return fmt.Errorf("supervisor differs from independently approved host namespace")
		}
	}
	return nil
}
func validateRootSupervisorMeasurement(sample taskprobe.Snapshot, expected workloadidentity.ProcessRef, after, now uint64) error {
	if sample.PID != expected.PID || sample.UID != 0 || sample.CgroupID != expected.CgroupID || sample.StartBootNS != expected.StartBootNS || sample.StartBootNS == 0 || sample.StartBootNS > sample.EventBootNS || sample.EventBootNS <= after || sample.EventBootNS > now || now-sample.EventBootNS > uint64(5*time.Second) {
		return fmt.Errorf("supervisor differs from fresh exact kernel birth/cgroup measurement")
	}
	return nil
}
func validateRootSupervisorCoordinates(ref workloadidentity.ProcessRef, expectedTicks, actualTicks, cgroup uint64) error {
	if expectedTicks == 0 || actualTicks != expectedTicks || cgroup != ref.CgroupID {
		return fmt.Errorf("supervisor birth or cgroup coordinates changed")
	}
	return nil
}

// The actual cgroup2 kernel filesystem omits cgroup.type only at its hierarchy
// root. Ordinary children retain this ununlinkable kernel control even when
// bind-mounted. This verifier is called only for exact path "." and ENOENT,
// after common ancestry/membership-control checks; no application path uses it.
func (o *PeerObserver) verifySupervisorHierarchyRoot(fd int) error {
	if err := o.checkNamespaces(); err != nil {
		return err
	}
	var fs unix.Statfs_t
	var root, current unix.Stat_t
	if unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != unix.CGROUP2_SUPER_MAGIC || unix.Fstat(o.cgroup, &root) != nil || unix.Fstat(fd, &current) != nil || current.Mode&unix.S_IFMT != unix.S_IFDIR || current.Uid != 0 || current.Mode&0022 != 0 || current.Ino == 0 || current.Dev != root.Dev || current.Ino != root.Ino {
		return fmt.Errorf("verified protected cgroup2 hierarchy root required for supervisor")
	}
	return nil
}
func (p *rootSupervisorPin) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.alive(); err != nil {
		return err
	}
	o := p.observer
	if o == nil || !o.nativeReady.Load() || o.closed {
		return fmt.Errorf("supervisor roots unavailable")
	}
	if err := o.checkNamespaces(); err != nil {
		return err
	}
	base := strconv.FormatUint(uint64(p.process.PID), 10) + "/"
	status, err := readPeerAt(o.proc, base+"status", 32<<10)
	if err != nil {
		return err
	}
	if err = validateRootSupervisorStatus(status, p.watchdog != nil); err != nil {
		return err
	}
	raw, err := readPeerAt(o.proc, base+"stat", 16<<10)
	if err != nil {
		return err
	}
	ticks, err := parsePeerTicks(raw, p.process.PID)
	if err != nil || ticks != p.ticks {
		return fmt.Errorf("supervisor process birth ticks changed")
	}
	raw, err = readPeerAt(o.proc, base+"cgroup", 16<<10)
	if err != nil {
		return err
	}
	path, err := unifiedPeerPath(raw)
	if err != nil {
		return err
	}
	cg, err := o.supervisorCgroupID(path)
	if err != nil || cg != p.process.CgroupID {
		return fmt.Errorf("supervisor cgroup identity changed")
	}
	if err = validateRootSupervisorCoordinates(p.process, p.ticks, ticks, cg); err != nil {
		return err
	}
	if err = checkSupervisorNamespaces(o, p.process.PID); err != nil {
		return err
	}
	if p.watchdog != nil {
		e := p.watchdog
		image := &ConfinementLaunchEvidenceV2{AppSHA256: e.HelperSHA256, ExeDevice: e.WatchdogExeDevice, ExeInode: e.WatchdogExeInode}
		if err = verifyConfinementV2Executable(ctx, o.proc, p.process.PID, image); err != nil {
			return fmt.Errorf("watchdog approved helper executable unavailable: %w", err)
		}
	}
	return p.alive()
}
func openRootSupervisorPin(o *PeerObserver, ref workloadidentity.ProcessRef, ticks uint64, e *ConfinementLaunchEvidenceV2) (*rootSupervisorPin, error) {
	fd, err := unix.PidfdOpen(int(ref.PID), 0)
	if err != nil {
		return nil, err
	}
	p := &rootSupervisorPin{fd: fd, observer: o, process: ref, ticks: ticks, watchdog: e}
	return p, nil
}
func (k *appArmorKernel) measureSupervisor(ctx context.Context, p *rootSupervisorPin) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if k.probe == nil || k.probe.BootID() != k.observer.bootID || k.probe.Check() != nil {
		return fmt.Errorf("fresh daemon-owned supervisor measurement required")
	}
	after, err := runtimecontext.BootNS()
	if err != nil {
		return err
	}
	watch, err := k.probe.Arm(ctx, p.process.PID, after)
	if err != nil {
		return err
	}
	defer watch.Close()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		sample, err := watch.Sample(ctx)
		if err != nil && !errors.Is(err, taskprobe.ErrPending) {
			return err
		}
		if err == nil {
			now, clockErr := runtimecontext.BootNS()
			if clockErr != nil || k.probe.Check() != nil || validateRootSupervisorMeasurement(sample, p.process, after, now) != nil {
				return fmt.Errorf("supervisor differs from fresh exact kernel birth/cgroup measurement")
			}
			return p.check(ctx)
		}
		if err := p.alive(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
func (k *appArmorKernel) pinMeasuredSupervisors(ctx context.Context, receipt ConfinementLaunch) (*rootSupervisorPin, *rootSupervisorPin, error) {
	e := receipt.Evidence
	if err := validateConfinementSupervisors(e, receipt.Process); err != nil {
		return nil, nil, err
	}
	stageConfinementAudit(ctx, "supervisor_parent_pin")
	parent, err := openRootSupervisorPin(k.observer, e.ParentProcess, e.ParentStartTicks, nil)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*rootSupervisorPin, *rootSupervisorPin, error) { parent.close(); return nil, nil, err }
	stageConfinementAudit(ctx, "supervisor_parent_readback")
	if err = parent.check(ctx); err != nil {
		return fail(err)
	}
	stageConfinementAudit(ctx, "supervisor_parent_kernel_measurement")
	if err = k.measureSupervisor(ctx, parent); err != nil {
		return fail(err)
	}
	stageConfinementAudit(ctx, "supervisor_watchdog_pin")
	watchdog, err := openRootSupervisorPin(k.observer, e.WatchdogProcess, e.WatchdogStartTicks, e)
	if err != nil {
		return fail(err)
	}
	stageConfinementAudit(ctx, "supervisor_watchdog_readback")
	if err = watchdog.check(ctx); err == nil {
		stageConfinementAudit(ctx, "supervisor_watchdog_kernel_measurement")
		err = k.measureSupervisor(ctx, watchdog)
	}
	if err != nil {
		watchdog.close()
		return fail(err)
	}
	return parent, watchdog, nil
}

type supervisorLiveness interface{ alive() error }
type supervisorAdmissionContext struct {
	context.Context
	cancel           context.CancelCauseFunc
	parent, watchdog supervisorLiveness
}

// Err polls the retained pidfds directly. Even if a polling goroutine has not
// run since a supervisor died, the final IO boundary observes death synchronously.
func (c *supervisorAdmissionContext) Err() error {
	if err := c.Context.Err(); err != nil {
		return err
	}
	if err := c.parent.alive(); err != nil {
		c.cancel(fmt.Errorf("protected parent unavailable: %w", err))
		return c.Context.Err()
	}
	if err := c.watchdog.alive(); err != nil {
		c.cancel(fmt.Errorf("protected watchdog unavailable: %w", err))
		return c.Context.Err()
	}
	return c.Context.Err()
}
func watchRootSupervisors(ctx context.Context, parent, watchdog supervisorLiveness) (context.Context, func(), error) {
	monitored, cancel := context.WithCancelCause(ctx)
	c := &supervisorAdmissionContext{Context: monitored, cancel: cancel, parent: parent, watchdog: watchdog}
	if err := c.Err(); err != nil {
		cancel(err)
		return nil, nil, err
	}
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monitored.Done():
				return
			case <-ticker.C:
				if c.Err() != nil {
					return
				}
			}
		}
	}()
	return c, func() { cancel(context.Canceled); <-joined }, nil
}
