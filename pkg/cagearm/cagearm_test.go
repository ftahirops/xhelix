package cagearm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// fakeGuard stands in for the kernel: it records what was installed and
// "verifies" only a receipt it issued and has not removed.
type fakeGuard struct {
	installed map[uint64]egressguard.WorkloadPolicyReceipt
	installs  int
	failNext  error
	emptyOnly map[uint64]bool // slices that are populated: install refused
	onInstall func()          // called at the start of every install
}

func newGuard() *fakeGuard {
	return &fakeGuard{installed: map[uint64]egressguard.WorkloadPolicyReceipt{}, emptyOnly: map[uint64]bool{}}
}

func (g *fakeGuard) InstallWorkloadPolicy(binary, pol, floor string, cg uint64, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error) {
	if g.onInstall != nil {
		g.onInstall()
	}
	if g.failNext != nil {
		err := g.failNext
		g.failNext = nil
		return egressguard.WorkloadPolicyReceipt{}, err
	}
	if g.emptyOnly[cg] {
		return egressguard.WorkloadPolicyReceipt{}, errors.New("default-deny policy requires an empty reserved cgroup subtree")
	}
	g.installs++
	r := egressguard.WorkloadPolicyReceipt{Binary: binary, PolicySHA256: pol, FloorDigest: floor, CGroupID: cg, Generation: uint64(1000 + g.installs), AllowedEntries: len(allowed)}
	g.installed[cg] = r
	return r, nil
}
func (g *fakeGuard) VerifyWorkloadPolicy(r egressguard.WorkloadPolicyReceipt) error {
	if got, ok := g.installed[r.CGroupID]; !ok || got.Generation != r.Generation {
		return errors.New("no such active policy")
	}
	return nil
}
func (g *fakeGuard) RemoveWorkloadPolicy(r egressguard.WorkloadPolicyReceipt) error {
	if g.emptyOnly[r.CGroupID] {
		return errors.New("cgroup is not empty")
	}
	delete(g.installed, r.CGroupID)
	return nil
}

type fakePolicies struct {
	by  map[string]cagepolicy.Policy
	err error
}

func (f fakePolicies) ActivePolicy(key, sha string) (cagepolicy.Policy, error) {
	if f.err != nil {
		return cagepolicy.Policy{}, f.err
	}
	p, ok := f.by[key]
	if !ok || (sha != "" && p.SHA256 != sha) {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return p, nil
}

func sealed(key, sha string, version int, ports ...uint16) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: version, Unit: key, SHA256: sha}
	for _, port := range ports {
		p.Egress = append(p.Egress, cagepolicy.EgressAllow{IP: "10.1.2.3", Port: port, Proto: "tcp"})
	}
	p.Hash = p.ComputeHash()
	return p
}

type env struct {
	a     *Armer
	g     *fakeGuard
	root  string
	boot  string
	slice string
}

const sha1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newEnv(t *testing.T) *env {
	t.Helper()
	reg, err := cageworkload.New([]cageworkload.Workload{{Name: "app1", Kind: cageworkload.KindSystemd, Unit: "app1.service"}, {Name: "app2", Kind: cageworkload.KindLauncher, User: "app2"}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{g: newGuard(), root: t.TempDir(), boot: "boot-a"}
	e.slice = e.root + "/xhelix.slice/xhelix-app1.slice"
	if err := os.MkdirAll(e.slice, 0o755); err != nil {
		t.Fatal(err)
	}
	e.a = &Armer{Dir: filepath.Join(t.TempDir(), "cage"), CgroupFS: e.root, Registry: func() *cageworkload.Registry { return reg },
		Policies: fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": sealed("workload:app1", sha1, 3, 443, 5432)}},
		Guard:    e.g, BootID: func() string { return e.boot },
		Identity: func(cageworkload.Workload) (UnitIdentity, error) { return UnitIdentity{User: "1001", Props: SafeSandbox()}, nil }}
	return e
}

func (e *env) sliceID(t *testing.T) uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat(e.slice, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func TestArmVerifyDisarm(t *testing.T) {
	e := newEnv(t)
	if st := e.a.Verify("app1"); st.State != StateUnarmed {
		t.Fatalf("before arming: %+v", st)
	}
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.PolicyVersion != 3 || rec.Entries != 2 || rec.SliceID != e.sliceID(t) || rec.Key != "workload:app1" || rec.SHA256 != sha1 {
		t.Fatalf("record: %+v", rec)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("after arming: %+v", st)
	}
	info, _ := os.Stat(e.a.path("app1"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("receipt mode %v", info.Mode().Perm())
	}
	if _, err := e.a.Arm("app1", ""); err == nil {
		t.Fatal("armed twice")
	}
	if e.g.installs != 1 {
		t.Fatalf("second arm touched the kernel: %d installs", e.g.installs)
	}
	if err := e.a.Disarm("app1"); err != nil {
		t.Fatal(err)
	}
	if st := e.a.Verify("app1"); st.State != StateUnarmed || len(e.g.installed) != 0 {
		t.Fatalf("after disarm: %+v installed=%d", st, len(e.g.installed))
	}
	if err := e.a.Disarm("app1"); err == nil {
		t.Fatal("disarmed twice")
	}
}

func TestArmRefusals(t *testing.T) {
	e := newEnv(t)
	check := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: arming succeeded", label)
		}
		if st := e.a.Verify("app1"); st.State != StateUnarmed {
			t.Errorf("%s left state %s", label, st.State)
		}
		if e.g.installs != 0 || len(e.g.installed) != 0 {
			t.Errorf("%s touched the kernel", label)
		}
	}
	_, err := e.a.Arm("ghost", "")
	check("unregistered workload", err)
	_, err = e.a.Arm("app2", "") // registered, slice does not exist
	check("missing slice", err)
	e.a.Policies = fakePolicies{err: errors.New("never activated")}
	_, err = e.a.Arm("app1", "")
	check("no active policy", err)
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": sealed("workload:other", sha1, 1)}}
	_, err = e.a.Arm("app1", "")
	check("policy of another identity", err)
	bad := sealed("workload:app1", sha1, 1, 443)
	bad.Egress[0].Port = 25 // modified after sealing
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": bad}}
	_, err = e.a.Arm("app1", "")
	check("tampered policy", err)
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": sealed("workload:app1", sha1, 1, 443)}}
	e.g.emptyOnly[e.sliceID(t)] = true
	_, err = e.a.Arm("app1", "")
	check("populated slice", err)
	delete(e.g.emptyOnly, e.sliceID(t))
	_, err = e.a.Arm("app1", "ffff"+sha1[4:])
	check("wrong binary sha", err)
	e.a.Guard = nil
	_, err = e.a.Arm("app1", "")
	check("enforcement unavailable", err)
}

// A receipt that does not match the kernel keeps the workload down.
func TestVerifyFailsClosed(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	broken := func(label string) {
		t.Helper()
		st := e.a.Verify("app1")
		if st.State != StateBroken || st.Reason == "" {
			t.Errorf("%s: state=%s reason=%q, want %s with a reason", label, st.State, st.Reason, StateBroken)
		}
	}
	// the kernel lost the policy (daemon restart without pins, manual removal)
	saved := e.g.installed
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	broken("kernel lost the policy")
	e.g.installed = saved
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("restored: %+v", st)
	}
	// a reboot: same receipt, different boot
	e.boot = "boot-b"
	broken("different boot")
	e.boot = "boot-a"
	// the slice was recreated (new cgroup id): armed id no longer matches
	if err := os.Remove(e.slice); err != nil {
		t.Fatal(err)
	}
	if st := e.a.Verify("app1"); st.State != StateBroken {
		t.Fatalf("slice removed: %+v", st)
	}
	if err := os.Mkdir(e.slice, 0o755); err != nil {
		t.Fatal(err)
	}
	// a recreated directory usually gets a new inode; force the comparison
	rec, _ := e.a.load("app1")
	rec.SliceID++
	if err := e.a.save(rec); err != nil {
		t.Fatal(err)
	}
	broken("slice recreated with another id")
	rec.SliceID--
	_ = e.a.save(rec)
	// the guard disappeared
	g := e.a.Guard
	e.a.Guard = nil
	broken("enforcement unavailable")
	e.a.Guard = g
	// receipt files that are tampered with or unsafe
	path := e.a.path("app1")
	for label, content := range map[string]string{
		"garbage":       "not json",
		"unknown field": `{"version":1,"workload":"app1","allow_all":true}`,
		"other worker":  `{"version":1,"workload":"app2"}`,
		"old version":   `{"version":99,"workload":"app1"}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		broken(label)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"workload":"app1"}`), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o666)
	broken("world-writable receipt")
	// an unreadable receipt is never "unarmed": the gate must refuse
	_ = os.Remove(path)
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Fatal(err)
	}
	broken("symlinked receipt")
}

func TestArmRollsBackWhenReceiptCannotBeWritten(t *testing.T) {
	// /proc cannot hold new directories: reading a receipt says "not found",
	// writing one fails, so the failure happens AFTER the kernel was armed.
	e := newEnv(t)
	e.a.Dir = "/proc/xhelix-test-cage"
	if _, err := e.a.Arm("app1", ""); err == nil {
		t.Fatal("armed without being able to record it")
	}
	if len(e.g.installed) != 0 || e.g.installs != 1 {
		t.Fatalf("kernel policy left installed with no receipt (installs=%d, still installed=%d)", e.g.installs, len(e.g.installed))
	}
	// Rollback itself failing is reported loudly, never swallowed.
	e2 := newEnv(t)
	e2.a.Dir = "/proc/xhelix-test-cage"
	e2.a.Guard = &rollbackFail{fakeGuard: e2.g}
	if _, err := e2.a.Arm("app1", ""); err == nil || !contains(err.Error(), "without a receipt") {
		t.Fatalf("a failed rollback must say the slice is caged without a receipt: %v", err)
	}
}

type rollbackFail struct{ *fakeGuard }

func (r *rollbackFail) RemoveWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error {
	return errors.New("busy")
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestDisarmAfterRebootOnlyDropsTheReceipt(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	e.boot = "boot-b"
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{} // reboot cleared the kernel
	if err := e.a.Disarm("app1"); err != nil {
		t.Fatalf("disarm after reboot: %v", err)
	}
	if st := e.a.Verify("app1"); st.State != StateUnarmed {
		t.Fatalf("%+v", st)
	}
}

func TestDisarmRefusedWhileRunning(t *testing.T) {
	e := newEnv(t)
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	e.g.emptyOnly[rec.SliceID] = true // the service is running in the slice
	if err := e.a.Disarm("app1"); err == nil {
		t.Fatal("removed the cage of a running workload")
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("a refused disarm changed the state: %+v", st)
	}
}

// After a reboot Reconcile re-arms from the CURRENT active policy, creating
// the slice first; if it cannot, the receipt stays so the gate keeps refusing.
func TestReconcileRearmsAfterReboot(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	// daemon restart in the same boot: nothing to do, nothing reinstalled
	before := e.g.installs
	if out := e.a.Reconcile(); len(out) != 1 || out[0].State != StateArmed || e.g.installs != before {
		t.Fatalf("same-boot reconcile: %+v installs %d->%d", out, before, e.g.installs)
	}
	// reboot: the kernel forgot, the slice cgroup is gone until systemd makes it
	e.boot = "boot-b"
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	if err := os.Remove(e.slice); err != nil {
		t.Fatal(err)
	}
	started := 0
	e.a.StartSlice = func(unit string) error {
		started++
		if unit != "xhelix-app1.slice" {
			t.Errorf("started %q", unit)
		}
		return os.MkdirAll(e.slice, 0o755)
	}
	out := e.a.Reconcile()
	if len(out) != 1 || out[0].State != StateArmed || started != 1 || out[0].Record.BootID != "boot-b" {
		t.Fatalf("after reboot: %+v started=%d", out, started)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("verify after re-arm: %+v", st)
	}
	// reboot again, but the policy is gone: the receipt stays, the gate refuses
	e.boot = "boot-c"
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	e.a.Policies = fakePolicies{err: errors.New("deactivated")}
	out = e.a.Reconcile()
	if len(out) != 1 || out[0].State != StateBroken || out[0].Reason == "" {
		t.Fatalf("failed re-arm: %+v", out)
	}
	if _, err := os.Stat(e.a.path("app1")); err != nil {
		t.Fatalf("the receipt was lost when re-arming failed: %v", err)
	}
	if st := e.a.Verify("app1"); st.State != StateBroken {
		t.Fatalf("a failed re-arm must keep the workload down: %+v", st)
	}
}

func TestStatusAllListsRegisteredAndOrphanReceipts(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	// a receipt for a workload that is no longer registered
	if err := os.WriteFile(e.a.path("gone"), []byte(`{"version":1,"workload":"gone"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := map[string]State{}
	for _, st := range e.a.StatusAll() {
		got[st.Workload] = st.State
	}
	want := map[string]State{"app1": StateArmed, "app2": StateUnarmed, "gone": StateBroken}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("status = %v, want %v", got, want)
	}
}

// After the slice is stopped and recreated the old cage cannot be removed
// through the kernel (its cgroup is gone) and must not block the operator:
// the receipt is dropped and the new slice can be armed.
func TestDisarmAfterSliceRecreation(t *testing.T) {
	e := newEnv(t)
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.slice); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.slice, 0o755); err != nil {
		t.Fatal(err)
	}
	// the recreated directory may reuse an inode number in a tmpfs; make the id differ
	rec.SliceID++
	if err := e.a.save(rec); err != nil {
		t.Fatal(err)
	}
	e.g.emptyOnly[rec.SliceID-1] = true // the kernel would refuse: the old cgroup is gone
	if err := e.a.Disarm("app1"); err != nil {
		t.Fatalf("disarm after the slice was recreated: %v", err)
	}
	if st := e.a.Verify("app1"); st.State != StateUnarmed {
		t.Fatalf("%+v", st)
	}
	delete(e.g.emptyOnly, rec.SliceID-1)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatalf("re-arming the recreated slice: %v", err)
	}
}

// The receipt is what makes the start gate fail closed: "no receipt" reads as
// "never caged". Reconcile used to delete it BEFORE re-arming, so a crash, an
// OOM kill or a full disk inside Arm left a workload with no receipt and no
// kernel cage, and it started uncaged. The receipt must exist at every instant.
func TestReconcileNeverRemovesTheReceiptWhileRearming(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(e.a.path("app1"))
	if err != nil {
		t.Fatal(err)
	}
	e.boot = "boot-b"
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	sawReceipt := false
	e.g.onInstall = func() {
		if b, err := os.ReadFile(e.a.path("app1")); err == nil && string(b) == string(before) {
			sawReceipt = true // the OLD receipt is still there while the new cage is installed
		}
	}
	out := e.a.Reconcile()
	if !sawReceipt {
		t.Fatal("the receipt was gone while the cage was being re-armed: a crash here leaves the workload uncaged and the gate open")
	}
	if len(out) != 1 || out[0].State != StateArmed || out[0].Record.BootID != "boot-b" {
		t.Fatalf("re-arm: %+v", out)
	}
	// A failed re-arm leaves the OLD receipt byte for byte, so the gate keeps refusing.
	e.boot = "boot-c"
	e.g.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	e.g.onInstall = nil
	e.g.failNext = errors.New("kernel refused")
	after, _ := os.ReadFile(e.a.path("app1"))
	out = e.a.Reconcile()
	now, err := os.ReadFile(e.a.path("app1"))
	if err != nil || string(now) != string(after) {
		t.Fatalf("a failed re-arm changed or removed the receipt (err=%v)", err)
	}
	if out[0].State != StateBroken || e.a.Verify("app1").State != StateBroken {
		t.Fatalf("a failed re-arm must leave the workload refused: %+v", out)
	}
}

// A transient stat error on the slice (EACCES, EIO, ENOTDIR here) is not "the
// slice was replaced": treating it so skipped the kernel removal and deleted
// the receipt, leaving a live cage with no receipt.
func TestDisarmTransientSliceErrorKeepsReceiptAndCage(t *testing.T) {
	e := newEnv(t)
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	real := e.a.CgroupFS
	e.a.CgroupFS = notADir // stat of <file>/xhelix.slice/... fails with ENOTDIR, not ENOENT
	if err := e.a.Disarm("app1"); err == nil {
		t.Fatal("a transient error was read as 'slice replaced' and the disarm went ahead")
	}
	e.a.CgroupFS = real
	if _, ok := e.g.installed[rec.SliceID]; !ok {
		t.Fatal("the kernel cage was removed although the disarm failed")
	}
	if e.a.Verify("app1").State != StateArmed {
		t.Fatalf("a failed disarm must leave the cage armed with its receipt: %+v", e.a.Verify("app1"))
	}
	if err := e.a.Disarm("app1"); err != nil {
		t.Fatalf("a normal disarm still works: %v", err)
	}
}

// Two concurrent arms of one workload: exactly one installs.
func TestConcurrentArmInstallsOnce(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	var okN, failN int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.a.Arm("app1", ""); err == nil {
				atomic.AddInt32(&okN, 1)
			} else {
				atomic.AddInt32(&failN, 1)
			}
		}()
	}
	wg.Wait()
	if okN != 1 || failN != 7 || e.g.installs != 1 {
		t.Fatalf("ok=%d failed=%d installs=%d, want exactly one install", okN, failN, e.g.installs)
	}
}

func TestReceiptWorkloadsListsOnlyReceipts(t *testing.T) {
	e := newEnv(t)
	if got := e.a.ReceiptWorkloads(); len(got) != 0 {
		t.Fatalf("before arming: %v", got)
	}
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	// noise that is not a receipt must not be listed
	_ = os.WriteFile(filepath.Join(e.a.Dir, "app1.json.tmp"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(e.a.Dir, "notes.txt"), []byte("x"), 0o600)
	_ = os.Mkdir(filepath.Join(e.a.Dir, "dir.json"), 0o700)
	if got := e.a.ReceiptWorkloads(); len(got) != 1 || got[0] != "app1" {
		t.Fatalf("receipts: %v", got)
	}
}
