//go:build linux

package secretrelease

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type measuredConfinementFixture struct {
	cfg                     AppArmorConfinementConfig
	k                       *confinementFixtureKernel
	c                       *AppArmorConfinement
	id                      workloadidentity.ObservedProcess
	g                       Grant
	floor                   ConfinementRoleFloor
	bindingKey, launcherKey ed25519.PrivateKey
	admission               SignedConfinementBinding
}

func measuredConfinement(t *testing.T) *measuredConfinementFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned durable binding fixture requires euid0")
	}
	cfg, k, id, g, launcherKey := confinementFixture(t)
	p := cfg.Policies[0].Policy
	pub, key, _ := ed25519.GenerateKey(nil)
	bindingPub, bindingKey, _ := ed25519.GenerateKey(nil)
	floor := ConfinementRoleFloor{Version: 2, Role: ConfinementRole{NodeID: cfg.NodeID, BootID: cfg.BootID, Scope: p.Binding.Scope, Generation: p.Binding.Generation, DeploymentDigest: p.Binding.DeploymentDigest, UID: p.Binding.UID, GID: 1001}, Profile: p.Profile, ProfileDirectory: p.ProfileDirectory, KernelSHA256: p.KernelSHA256, Contract: p.Contract, HelperSHA256: strings.Repeat("b", 64), AppSHA256: strings.Repeat("c", 64), LauncherSigner: "launcher", IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt}
	signed, _ := SignConfinementRoleFloor(floor, "reviewer", key)
	cfg.PolicyKeys = map[string]ed25519.PublicKey{"reviewer": pub}
	cfg.BindingKeys = map[string]ed25519.PublicKey{"deployer": bindingPub}
	cfg.RoleFloors = []SignedConfinementRoleFloor{signed}
	cfg.Policies = nil
	cfg.BindingStoreDirectory = t.TempDir()
	if err := os.Chmod(cfg.BindingStoreDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := newAppArmorConfinement(cfg, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	g.Version = 2
	g.RoleFloorDigest = ConfinementRoleFloorDigest(floor)
	return &measuredConfinementFixture{cfg: cfg, k: k, c: c, id: id, g: g, floor: floor, bindingKey: bindingKey, launcherKey: launcherKey}
}
func (f *measuredConfinementFixture) approve(t *testing.T) SignedConfinementBinding {
	t.Helper()
	state, err := f.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s, err := SignConfinementBinding(ConfinementBindingApproval{Version: 2, FloorDigest: ConfinementRoleFloorDigest(f.floor), Binding: floorRoleBinding(f.floor, f.id.Workload.ManifestHash), Process: f.id.Observation.ProcessRef, StartTicks: 123, SessionNonce: strings.Repeat("a", 64), ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now.Add(-time.Millisecond), ExpiresAt: now.Add(20 * time.Minute)}, "deployer", f.bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func (f *measuredConfinementFixture) activate(t *testing.T) {
	t.Helper()
	s := f.approve(t)
	if err := f.c.ValidateBinding(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := f.c.ApplyBinding(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	f.admission = s
	a := s.Approval
	e := &ConfinementLaunchEvidenceV2{ParentProcess: workloadidentity.ProcessRef{PID: 4321, StartBootNS: 111, CgroupID: 88}, ParentStartTicks: 11, WatchdogProcess: workloadidentity.ProcessRef{PID: 5432, StartBootNS: 222, CgroupID: 88}, WatchdogStartTicks: 22, WatchdogExeDevice: 1, WatchdogExeInode: 3, FloorDigest: a.FloorDigest, BindingDigest: ConfinementBindingDigest(s), SessionNonce: a.SessionNonce, HelperSHA256: f.floor.HelperSHA256, AppSHA256: f.floor.AppSHA256, ExeDevice: 1, ExeInode: 2, RealUID: f.floor.Role.UID, EffectiveUID: f.floor.Role.UID, SavedUID: f.floor.Role.UID, FilesystemUID: f.floor.Role.UID, RealGID: f.floor.Role.GID, EffectiveGID: f.floor.Role.GID, SavedGID: f.floor.Role.GID, FilesystemGID: f.floor.Role.GID, NoNewPrivileges: true, ExecMethod: ConfinementPinnedExecMethod}
	launch, err := SignConfinementLaunch(ConfinementLaunch{Version: 2, Binding: a.Binding, Process: a.Process, StartTicks: a.StartTicks, PolicyDigest: a.FloorDigest, Method: ConfinementMeasuredLaunchMethod, IssuedAt: time.Now().UTC(), ExpiresAt: a.ExpiresAt, Evidence: e}, "launcher", f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	f.k.mu.Lock()
	f.k.launch = launch
	f.k.mu.Unlock()
}
func (f *measuredConfinementFixture) retirement(t *testing.T) SignedConfinementRetirement {
	t.Helper()
	state, err := f.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	a := f.admission.Approval
	now := time.Now().UTC()
	r, err := SignConfinementRetirement(ConfinementRetirement{Version: 2, NodeID: f.cfg.NodeID, BootID: f.cfg.BootID, FloorDigest: a.FloorDigest, Process: a.Process, SessionNonce: a.SessionNonce, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, Reason: "retire exact deployed lifetime", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, "deployer", f.bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNativeAdmissionBindingIsHiddenUntilRegistryCommitAndReplayIsIdempotent(t *testing.T) {
	f := measuredConfinement(t)
	s := f.approve(t)
	digest := ConfinementBindingDigest(s)
	tx := workloadidentity.NativeAdmissionTransactionID(s.Approval.Binding.ManifestHash, digest)
	f.c.SetNativeAdmissionCommitCheck(func(string) bool { return false })
	if err := f.c.ApplyBindingForNativeAdmission(context.Background(), s, tx); err != nil {
		t.Fatal(err)
	}
	if err := f.c.VerifyAdmissionBindingContext(context.Background(), s, tx); err != nil {
		t.Fatal(err)
	}
	if err := f.c.ApplyBindingForNativeAdmission(context.Background(), s, tx); err != nil {
		t.Fatalf("exact admission retry failed: %v", err)
	}
	if _, err := f.c.BindingState(); err == nil {
		t.Fatal("uncommitted native binding was exposed")
	}
	f.c.SetNativeAdmissionCommitCheck(func(got string) bool { return got == tx })
	state, err := f.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Records) != 1 || state.Records[0].AdmissionTransaction != tx {
		t.Fatalf("committed native binding missing: %+v", state.Records)
	}
}

func TestSignedRetirementReleasesBindingStateAfterOrphanedNativeAdmission(t *testing.T) {
	f := measuredConfinement(t)
	s := f.approve(t)
	digest := ConfinementBindingDigest(s)
	tx := workloadidentity.NativeAdmissionTransactionID(s.Approval.Binding.ManifestHash, digest)
	f.c.SetNativeAdmissionCommitCheck(func(string) bool { return false })
	if err := f.c.ApplyBindingForNativeAdmission(context.Background(), s, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.BindingState(); err == nil {
		t.Fatal("uncommitted binding unexpectedly visible")
	}
	state := f.c.bindingState
	a := s.Approval
	now := time.Now().UTC()
	retirement, err := SignConfinementRetirement(ConfinementRetirement{Version: 2, NodeID: f.cfg.NodeID, BootID: f.cfg.BootID, FloorDigest: a.FloorDigest, Process: a.Process, SessionNonce: a.SessionNonce, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, Reason: "retire uncommitted native admission", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, "deployer", f.bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.c.RetireBinding(context.Background(), retirement); err != nil {
		t.Fatal(err)
	}
	visible, err := f.c.BindingState()
	if err != nil {
		t.Fatalf("retired orphan still blocks binding state: %v", err)
	}
	if len(visible.Records) != 1 || visible.Records[0].Retirement == nil {
		t.Fatal("orphan retirement missing from public history")
	}
}
func TestMeasuredConfinementKnownRoleFloorPrecedesManifestAndPID(t *testing.T) {
	f := measuredConfinement(t)
	if _, err := f.c.BindingState(); err != nil {
		t.Fatal(err)
	}
	if f.c.CheckMeasuredBinding(f.id, f.g, f.g.RoleFloorDigest) == nil {
		t.Fatal("preapproved role floor alone authorized a process")
	}
	f.activate(t)
	if err := f.c.CheckMeasuredBinding(f.id, f.g, f.g.RoleFloorDigest); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(context.Context) error { calls++; return nil }); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("missing actual callback")
	}
	state, err := f.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Revision != 2 || len(state.Records) != 1 {
		t.Fatal("binding not durably published")
	}
	if err := f.c.ApplyBinding(context.Background(), f.admission); err == nil {
		t.Fatal("replay accepted")
	}
}
func TestMeasuredConfinementCannotSubstituteObservedHashScopeOrSigner(t *testing.T) {
	for _, mode := range []string{"apphash", "scope", "manifest", "birth", "nonce", "helper", "bounds", "legacy", "wrong-key"} {
		t.Run(mode, func(t *testing.T) {
			f := measuredConfinement(t)
			f.activate(t)
			f.k.mu.Lock()
			launch := f.k.launch
			f.k.mu.Unlock()
			key := f.launcherKey
			switch mode {
			case "apphash":
				launch.Launch.Evidence.AppSHA256 = strings.Repeat("f", 64)
			case "scope":
				launch.Launch.Binding.Scope.Tenant = "other"
			case "manifest":
				launch.Launch.Binding.ManifestHash = strings.Repeat("f", 64)
			case "birth":
				launch.Launch.Process.StartBootNS++
			case "nonce":
				launch.Launch.Evidence.SessionNonce = strings.Repeat("f", 64)
			case "helper":
				launch.Launch.Evidence.HelperSHA256 = strings.Repeat("f", 64)
			case "bounds":
				launch.Launch.Evidence.CapBounding = 1
			case "legacy":
				launch.Launch.Version = 1
				launch.Launch.Method = ConfinementLaunchMethod
				launch.Launch.Evidence = nil
			case "wrong-key":
				_, key, _ = ed25519.GenerateKey(nil)
			}
			launch, _ = SignConfinementLaunch(launch.Launch, "launcher", key)
			f.k.mu.Lock()
			f.k.launch = launch
			f.k.mu.Unlock()
			if f.c.CheckMeasuredBinding(f.id, f.g, f.g.RoleFloorDigest) == nil {
				t.Fatal("unapproved measured evidence accepted")
			}
			if f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(context.Context) error { t.Fatal("invalid v2 evidence reached action"); return nil }) == nil {
				t.Fatal("invalid evidence allowed")
			}
		})
	}
}
func TestMeasuredBindingRetirementCancelsActiveAndSurvivesRestart(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	entered := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- f.c.WithAllowedRelease(context.Background(), f.id, f.g, func(ctx context.Context) error { close(entered); <-ctx.Done(); return ctx.Err() })
	}()
	<-entered
	r := f.retirement(t)
	if err := f.c.RetireBinding(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("retired active admission returned clean")
		}
	case <-time.After(time.Second):
		t.Fatal("retirement did not cancel active release")
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := newAppArmorConfinement(f.cfg, f.k)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.CheckMeasuredBinding(f.id, f.g, f.g.RoleFloorDigest) == nil {
		t.Fatal("retired receipt resurrected on restart")
	}
	if c.ApplyBinding(context.Background(), f.admission) == nil {
		t.Fatal("retired nonce/process replay admitted")
	}
	state, err := c.BindingState()
	if err != nil || state.Revision != 3 || state.Records[0].Retirement == nil {
		t.Fatal("retirement not retained", err)
	}
}

type failConfinementWrite struct{ confinementBindingDisk }

func (d failConfinementWrite) write(ConfinementBindingState) error {
	return errors.New("injected durable write failure")
}
func TestMeasuredBindingUncertainRetirementFailsClosedAcrossRestart(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	r := f.retirement(t)
	f.c.bindingsMu.Lock()
	f.c.bindingDisk = failConfinementWrite{f.c.bindingDisk}
	f.c.bindingsMu.Unlock()
	if f.c.RetireBinding(context.Background(), r) == nil || f.c.Check() == nil {
		t.Fatal("uncertain persistence remained healthy")
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := newAppArmorConfinement(f.cfg, f.k); err == nil {
		t.Fatal("unclean binding session resumed without independent repair")
	}
}
func TestMeasuredBindingExternalMutationAndMissingStateFailClosed(t *testing.T) {
	for _, mode := range []string{"writable", "symlink", "hardlink", "missing"} {
		t.Run(mode, func(t *testing.T) {
			f := measuredConfinement(t)
			f.activate(t)
			path := filepath.Join(f.cfg.BindingStoreDirectory, confinementBindingStateFile)
			switch mode {
			case "writable":
				os.Chmod(path, 0666)
			case "symlink":
				os.Rename(path, path+".real")
				os.Symlink(path+".real", path)
			case "hardlink":
				os.Link(path, path+".link")
			case "missing":
				os.Remove(path)
			}
			if f.c.Check() == nil {
				t.Fatal("unsafe dynamic checkpoint remained healthy")
			}
			f.c.Close()
			if _, err := newAppArmorConfinement(f.cfg, f.k); err == nil {
				t.Fatal("unsafe session restart reset binding restrictions")
			}
		})
	}
}
func TestMeasuredLaunchSigningNeverDowncasts(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	if _, err := SignConfinementLaunch(ConfinementLaunch{Version: 1, Evidence: &ConfinementLaunchEvidenceV2{}}, "launcher", key); err == nil {
		t.Fatal("measured evidence silently signed v1")
	}
	if _, err := SignConfinementLaunch(ConfinementLaunch{Version: 3}, "launcher", key); err == nil {
		t.Fatal("unsupported version silently downcast")
	}
}
func TestMeasuredCredentialsIncludeBoundingAndSupplementaryGroups(t *testing.T) {
	e := &ConfinementLaunchEvidenceV2{RealUID: 1001, EffectiveUID: 1001, SavedUID: 1001, FilesystemUID: 1001, RealGID: 1001, EffectiveGID: 1001, SavedGID: 1001, FilesystemGID: 1001, NoNewPrivileges: true}
	good := "Uid:\t1001 1001 1001 1001\nGid:\t1001 1001 1001 1001\nGroups:\nNoNewPrivs:\t1\nCapEff:\t0\nCapPrm:\t0\nCapInh:\t0\nCapAmb:\t0\nCapBnd:\t0\n"
	if err := verifyConfinementV2Credentials([]byte(good), e); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(good, "CapBnd:\t0", "CapBnd:\t1", 1), strings.Replace(good, "Groups:\n", "Groups:\t1001\n", 1), strings.Replace(good, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)} {
		if verifyConfinementV2Credentials([]byte(bad), e) == nil {
			t.Fatal("unsafe measured credentials accepted")
		}
	}
}

func TestMeasuredBindingQueueWaitConsumesContext(t *testing.T) {
	f := measuredConfinement(t)
	approval := f.approve(t)
	f.c.bindingsMu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := f.c.ValidateBinding(ctx, approval); !errors.Is(err, context.DeadlineExceeded) {
		f.c.bindingsMu.Unlock()
		t.Fatal("binding queue escaped caller budget", err)
	}
	f.c.bindingsMu.Unlock()
	f.c.mu.Lock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if err := f.c.ApplyBinding(ctx2, approval); !errors.Is(err, context.DeadlineExceeded) {
		f.c.mu.Unlock()
		t.Fatal("provider read fence escaped caller budget", err)
	}
	f.c.mu.Unlock()
}
func TestMeasuredBindingStoreExclusiveAndMissingInitializedState(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	if _, err := newAppArmorConfinement(f.cfg, f.k); err == nil {
		t.Fatal("second provider obtained same binding custody")
	}
	if err := f.c.Check(); err != nil {
		t.Fatal("second opener disturbed original owner", err)
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.cfg.BindingStoreDirectory, confinementBindingStateFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := newAppArmorConfinement(f.cfg, f.k); err == nil {
		t.Fatal("initialized missing state reset to clean admissions")
	}
}

func TestMeasuredBindingPreflightPreservesCallerBudget(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	f.c.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := f.c.CheckMeasuredBindingContext(ctx, f.id, f.g, f.g.RoleFloorDigest)
	f.c.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("socket budget replaced by longer grant lifetime", err)
	}
	f.c.bindingsMu.Lock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	err = f.c.CheckMeasuredBindingContext(ctx2, f.id, f.g, f.g.RoleFloorDigest)
	f.c.bindingsMu.Unlock()
	if !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation lost behind binding mutation", err)
	}
}

func TestMeasuredBindingSnapshotChecksumIsStructuralOnly(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	state, err := f.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfinementBindingStateSnapshot(state); err != nil {
		t.Fatal(err)
	}
	state.Records[0].Admission.Approval.Binding.ManifestHash = strings.Repeat("f", 64)
	if ValidateConfinementBindingStateSnapshot(state) == nil {
		t.Fatal("changed snapshot retained checksum")
	}
	// Rehashing only restores structural consistency, never cryptographic
	// permission. The cfg-aware provider still rejects the altered signature.
	state.Hash = ConfinementBindingStateHash(state)
	if err := ValidateConfinementBindingStateSnapshot(state); err != nil {
		t.Fatal(err)
	}
	if f.c.validateBindingState(state) == nil {
		t.Fatal("snapshot checksum laundered altered deployment signature")
	}
}

func TestFreshMeasuredStoreInstancePreventsArchivedFirstApprovalReplay(t *testing.T) {
	first := measuredConfinement(t)
	oldApproval := first.approve(t)
	firstState, err := first.c.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	cfg := first.cfg
	cfg.BindingStoreDirectory = t.TempDir()
	if err = os.Chmod(cfg.BindingStoreDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	second, err := newAppArmorConfinement(cfg, first.k)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	secondState, err := second.BindingState()
	if err != nil {
		t.Fatal(err)
	}
	if firstState.Instance == secondState.Instance || firstState.Hash == secondState.Hash {
		t.Fatal("fresh same-target stores share a replayable initial identity")
	}
	if err = second.ApplyBinding(context.Background(), oldApproval); err == nil {
		t.Fatal("archived first approval replayed into fresh store")
	}
}
