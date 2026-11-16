//go:build linux

package secretrelease

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

const confinementAAFSMagic = 0x5a3c69f0
const confinementReceiptBudget = 32 << 10

type appArmorKernel struct {
	probe                             taskprobe.Source
	observer                          *PeerObserver
	security, sys, profiles, receipts int
}

// NewAppArmorConfinement constructs the real Linux verifier. No alternate root
// paths or caller-supplied success callbacks exist in this production API.
// It requires privileged introspection, locked root-namespace policy, SHA256
// introspection and user-namespace mediation; unsupported hosts fail closed.
func NewAppArmorConfinement(cfg AppArmorConfinementConfig) (*AppArmorConfinement, error) {
	if err := ValidateAppArmorConfinementConfig(cfg); err != nil {
		return nil, err
	}
	if len(cfg.RoleFloors) > 0 && (!sameProbe(cfg.TaskProbe, cfg.TaskProbe) || cfg.TaskProbe.BootID() != cfg.BootID || cfg.TaskProbe.Check() != nil) {
		return nil, fmt.Errorf("measured confinement requires actual healthy boot-bound task source")
	}
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("protected root confinement controller required")
	}
	k := &appArmorKernel{security: -1, sys: -1, profiles: -1, receipts: -1, probe: cfg.TaskProbe}
	fail := func(err error) (*AppArmorConfinement, error) { k.close(); return nil, err }
	var err error
	k.observer, err = NewPeerObserver(cfg.HostNamespaces)
	if err != nil {
		return fail(err)
	}
	if k.observer.bootID != cfg.BootID {
		return fail(fmt.Errorf("confinement boot authority mismatch"))
	}
	k.security, err = openPeerRoot("/sys/kernel/security", unix.SECURITYFS_MAGIC)
	if err != nil {
		return fail(err)
	}
	k.sys, err = openPeerRoot("/sys", unix.SYSFS_MAGIC)
	if err != nil {
		return fail(err)
	}
	// AppArmor's policy entry is a kernel magic symlink, unlike untrusted path
	// symlinks. Follow ONLY this fixed entry under pinned verified securityfs,
	// then demand the distinct AppArmor filesystem type and root-owned object.
	policy, err := unix.Openat(k.security, "apparmor/policy", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(policy, &fs) != nil || int64(fs.Type) != confinementAAFSMagic || unix.Fstat(policy, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		unix.Close(policy)
		return fail(fmt.Errorf("real root-namespace AppArmor policy filesystem required"))
	}
	k.profiles, err = unix.Openat2(policy, "profiles", &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	unix.Close(policy)
	if err != nil {
		return fail(err)
	}
	k.receipts, err = openConfinementReceiptDirectory(cfg.ReceiptDirectory)
	if err != nil {
		return fail(err)
	}
	c, err := newAppArmorConfinement(cfg, k)
	if err != nil {
		return fail(err)
	}
	return c, nil
}
func openConfinementReceiptDirectory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, fmt.Errorf("absolute protected receipt directory required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		next, e := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, e
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&07000 != 0 && !(i < len(parts)-1 && st.Mode&unix.S_ISVTX != 0) || st.Mode&0022 != 0 && !(i < len(parts)-1 && st.Mode&unix.S_ISVTX != 0) {
			unix.Close(fd)
			return -1, fmt.Errorf("root-owned nondelegated receipt ancestry required")
		}
	}
	return fd, nil
}
func readConfinementAt(root int, path string, max int, regularCustody bool) ([]byte, error) {
	fd, err := unix.Openat2(root, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&07000 != 0 || regularCustody && st.Nlink != 1 {
		return nil, fmt.Errorf("root-owned regular protected confinement record required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(raw) > max {
		return nil, fmt.Errorf("confinement record unreadable or oversized")
	}
	return raw, nil
}
func confinementTextAt(root int, path string, max int) (string, error) {
	raw, err := readConfinementAt(root, path, max, false)
	return strings.TrimSpace(string(raw)), err
}

// Task attributes are kernel-generated procfs interfaces owned by the task,
// commonly writable by that owner. Their authority is pinned kernel provenance
// and the live process boundary, not static-file ownership or custody modes.
// This reader is deliberately separate from protected policy/receipt reads.
func confinementProcLabel(root int, pid uint32) (string, error) {
	var rootFS unix.Statfs_t
	if pid == 0 || unix.Fstatfs(root, &rootFS) != nil || int64(rootFS.Type) != unix.PROC_SUPER_MAGIC {
		return "", fmt.Errorf("pinned real procfs required for task label")
	}
	path := strconv.FormatUint(uint64(pid), 10) + "/attr/apparmor/current"
	fd, err := unix.Openat2(root, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != unix.PROC_SUPER_MAGIC || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", fmt.Errorf("real regular procfs task label required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil {
		return "", err
	}
	return parseConfinementProcLabel(raw)
}

func parseConfinementProcLabel(raw []byte) (string, error) {
	label := strings.TrimSuffix(string(raw), "\n")
	if len(raw) > 512 || label == "" || strings.ContainsAny(label, "\x00\r\n") {
		return "", fmt.Errorf("invalid or oversized task label")
	}
	return label, nil
}
func (k *appArmorKernel) check(policies []SignedConfinementPolicy) error {
	if k == nil || k.observer == nil {
		return fmt.Errorf("confinement kernel roots unavailable")
	}
	k.observer.mu.RLock()
	defer k.observer.mu.RUnlock()
	if !k.observer.nativeReady.Load() || k.observer.closed {
		return fmt.Errorf("confinement host observer unavailable")
	}
	if err := k.observer.checkNamespaces(); err != nil {
		return err
	}
	if k.probe != nil && (k.probe.BootID() != k.observer.bootID || k.probe.Check() != nil) {
		return fmt.Errorf("supervisor measurement source unavailable")
	}
	var receipts unix.Stat_t
	if unix.Fstat(k.receipts, &receipts) != nil || receipts.Mode&unix.S_IFMT != unix.S_IFDIR || receipts.Uid != 0 || receipts.Mode&0022 != 0 || receipts.Mode&07000 != 0 {
		return fmt.Errorf("protected launch receipt directory custody unavailable")
	}
	return k.checkPolicy(policies)
}
func (k *appArmorKernel) checkPolicy(policies []SignedConfinementPolicy) error {
	checks := []struct {
		root       int
		path, want string
	}{
		{k.sys, "module/apparmor/parameters/enabled", "Y"},
		{k.sys, "module/apparmor/parameters/lock_policy", "Y"},
		{k.sys, "module/apparmor/parameters/mode", "enforce"},
		{k.security, "apparmor/.ns_level", "0"},
		{k.security, "apparmor/.stacked", "no"},
		{k.security, "apparmor/.ns_stacked", "no"},
		{k.security, "apparmor/features/namespaces/mask", "userns_create"},
	}
	for _, v := range checks {
		actual, err := confinementTextAt(v.root, v.path, 256)
		if err != nil || actual != v.want {
			return fmt.Errorf("required locked AppArmor kernel evidence unavailable: %s", v.path)
		}
	}
	for _, s := range policies {
		p := s.Policy
		for _, v := range []struct{ name, want string }{{"name", p.Profile}, {"mode", "enforce"}, {"sha256", p.KernelSHA256}} {
			actual, err := confinementTextAt(k.profiles, p.ProfileDirectory+"/"+v.name, 512)
			if err != nil || actual != v.want {
				return fmt.Errorf("approved loaded AppArmor profile differs: %s", v.name)
			}
		}
	}
	return nil
}
func (k *appArmorKernel) receipt(ref workloadidentity.ProcessRef) (SignedConfinementLaunch, error) {
	name := fmt.Sprintf("%d-%d-%d.json", ref.PID, ref.StartBootNS, ref.CgroupID)
	raw, err := readConfinementAt(k.receipts, name, confinementReceiptBudget, true)
	if err != nil {
		return SignedConfinementLaunch{}, err
	}
	var s SignedConfinementLaunch
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&s); err != nil {
		return s, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return s, fmt.Errorf("invalid trailing confinement receipt data")
	}
	return s, nil
}
func (k *appArmorKernel) withPeer(ctx context.Context, id workloadidentity.ObservedProcess, receipt ConfinementLaunch, policy ConfinementPolicy, action func(context.Context) error) error {
	stageConfinementAudit(ctx, "confinement_role_pidfd")
	pin, err := k.observer.Pin(id.Observation.PID, id.Observation.UID)
	if err != nil {
		return err
	}
	defer pin.Close()
	return pin.withBoundary(func(_ Peer, _ func(workloadidentity.ObservedProcess) error) error {
		if receipt.Version == 2 {
			stageConfinementAudit(ctx, "confinement_supervisor_pair")
			parent, watchdog, err := k.pinMeasuredSupervisors(ctx, receipt)
			if err != nil {
				return err
			}
			defer parent.close()
			defer watchdog.close()
			stageConfinementAudit(ctx, "confinement_supervisor_monitor")
			supervised, join, err := watchRootSupervisors(ctx, parent, watchdog)
			if err != nil {
				return err
			}
			defer join()
			ctx = supervised
		}
		check := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			stageConfinementAudit(ctx, "confinement_live_policy")
			if err := k.checkPolicy([]SignedConfinementPolicy{{Policy: policy}}); err != nil {
				return err
			}
			stageConfinementAudit(ctx, "confinement_role_readback")
			snapshot, err := pin.snapshotLocked()
			if err != nil {
				return err
			}
			if snapshot.BootID != receipt.Binding.BootID || snapshot.StartTicks != receipt.StartTicks || snapshot.CgroupID != receipt.Process.CgroupID || snapshot.Peer.PID != receipt.Process.PID || snapshot.Peer.UID != receipt.Binding.UID {
				return fmt.Errorf("launch receipt differs from live pinned process")
			}
			base := strconv.FormatUint(uint64(snapshot.Peer.PID), 10) + "/"
			if receipt.Version == 2 {
				status, err := readPeerAt(k.observer.proc, base+"status", 32<<10)
				if err != nil {
					return err
				}
				stageConfinementAudit(ctx, "confinement_role_credentials")
				if err = verifyConfinementV2Credentials(status, receipt.Evidence); err != nil {
					return err
				}
				stageConfinementAudit(ctx, "confinement_role_executable")
				if err = verifyConfinementV2Executable(ctx, k.observer.proc, snapshot.Peer.PID, receipt.Evidence); err != nil {
					return err
				}
			}

			stageConfinementAudit(ctx, "confinement_role_profile")
			label, err := confinementProcLabel(k.observer.proc, snapshot.Peer.PID)
			if err != nil || label != policy.Profile+" (enforce)" {
				return fmt.Errorf("live process lacks exact approved enforce profile")
			}
			stageConfinementAudit(ctx, "confinement_role_namespaces")
			for _, v := range []struct {
				name string
				ino  uint64
			}{{"pid", k.observer.expected.PID}, {"cgroup", k.observer.expected.Cgroup}, {"user", k.observer.expected.User}, {"mnt", k.observer.expected.Mount}} {
				// Only the known kernel namespace magic-link location is followed.
				fd, err := unix.Openat(k.observer.proc, base+"ns/"+v.name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					return err
				}
				var st unix.Stat_t
				var fs unix.Statfs_t
				err = unix.Fstat(fd, &st)
				fsErr := unix.Fstatfs(fd, &fs)
				unix.Close(fd)
				if err != nil || fsErr != nil || int64(fs.Type) != unix.NSFS_MAGIC || st.Ino != v.ino {
					return fmt.Errorf("unsupported peer namespace boundary")
				}
			}
			return nil
		}
		if err := check(); err != nil {
			return err
		}
		// The trusted pre-exec receipt and approved no-transition inherited policy,
		// not leader enumeration or this read lock, establish all-thread coverage.
		// Kernel policy is globally locked; protected host controllers remain trusted
		// not to move role tasks or bypass the launcher. Engine still rechecks its
		// original live peer immediately before actual plaintext delivery.
		stageConfinementAudit(ctx, "confinement_sensitive_callback")
		if err := action(ctx); err != nil {
			return err
		}
		return check()
	})
}
func (k *appArmorKernel) close() error {
	if k == nil {
		return nil
	}
	var first error
	if k.observer != nil {
		first = k.observer.Close()
		k.observer = nil
	}
	for _, fd := range []*int{&k.security, &k.sys, &k.profiles, &k.receipts} {
		if *fd >= 0 {
			if err := unix.Close(*fd); first == nil {
				first = err
			}
			*fd = -1
		}
	}
	return first
}
