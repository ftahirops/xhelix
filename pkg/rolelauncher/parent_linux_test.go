//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func parentApprovalFixture(t *testing.T) (Config, ApprovalRequest, Approval) {
	t.Helper()
	key := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	now := time.Now().UTC()
	role := secretrelease.ConfinementRole{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}, Generation: 9007199254740993, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), UID: 10001, GID: 10001}
	floor, err := secretrelease.SignConfinementRoleFloor(secretrelease.ConfinementRoleFloor{Role: role, Profile: "worker", ProfileDirectory: "worker.1", KernelSHA256: strings.Repeat("b", 64), Contract: secretrelease.AppArmorInheritanceContract, HelperSHA256: strings.Repeat("c", 64), AppSHA256: strings.Repeat("d", 64), LauncherSigner: "launcher", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour)}, "policy", key(1))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Floor: floor, PolicyKeys: map[string]ed25519.PublicKey{"policy": key(1).Public().(ed25519.PublicKey)}, BindingKeys: map[string]ed25519.PublicKey{"binding": key(2).Public().(ed25519.PublicKey)}, LauncherKeys: map[string]ed25519.PublicKey{"launcher": key(3).Public().(ed25519.PublicKey)}, WorkloadPolicy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: key(4).Public().(ed25519.PublicKey), Floors: []workloadidentity.Floor{{Scope: role.Scope, BootID: role.BootID, CgroupIDs: []uint64{99}}}}}}}
	req := ApprovalRequest{Floor: floor, Process: workloadidentity.ProcessRef{PID: 1234, StartBootNS: 9007199254741001, CgroupID: 99}, StartTicks: 123, SessionNonce: strings.Repeat("e", 64)}
	manifest, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: role.NodeID, BootID: role.BootID, Scope: role.Scope, Generation: role.Generation, DeploymentDigest: role.DeploymentDigest, Role: role.Scope.Role, Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Minute), Processes: []workloadidentity.ProcessRef{req.Process}}, "deployer", key(4))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := secretrelease.SignConfinementBinding(secretrelease.ConfinementBindingApproval{FloorDigest: secretrelease.ConfinementRoleFloorDigest(floor.Floor), Binding: secretrelease.ConfinementBinding{NodeID: role.NodeID, BootID: role.BootID, Scope: role.Scope, Generation: role.Generation, DeploymentDigest: role.DeploymentDigest, ManifestHash: workloadidentity.Hash(manifest), UID: role.UID}, Process: req.Process, StartTicks: req.StartTicks, SessionNonce: req.SessionNonce, ExpectedRevision: 1, ExpectedHash: strings.Repeat("f", 64), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Minute)}, "binding", key(2))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, req, Approval{Manifest: manifest, Binding: binding}
}

func TestParentApprovalRequiresPrearmedPolicyDigestBinding(t *testing.T) {
	cfg, req, approval := parentApprovalFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	receipt := egressguard.WorkloadPolicyReceipt{Binary: "/opt/app/worker", PolicySHA256: strings.Repeat("9", 64), FloorDigest: secretrelease.ConfinementRoleFloorDigest(cfg.Floor.Floor), CGroupID: req.Process.CgroupID, Generation: 7, AllowedEntries: 2, ExpectedProgramIDs: [egressguard.HookCount]uint32{1, 2, 3, 4, 5, 6}, ObservedProgramIDs: [egressguard.HookCount]uint32{1, 2, 3, 4, 5, 6}}
	req.EgressPolicy = &receipt
	cfg.EgressPolicyBinary = receipt.Binary
	approval.Manifest.Manifest.EgressPolicySHA256 = receipt.PolicySHA256
	var err error
	approval.Manifest, err = workloadidentity.Sign(approval.Manifest.Manifest, "deployer", key)
	if err != nil {
		t.Fatal(err)
	}
	bindingKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	approval.Binding.Approval.Binding.ManifestHash = workloadidentity.Hash(approval.Manifest)
	approval.Binding, err = secretrelease.SignConfinementBinding(approval.Binding.Approval, "binding", bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	approval.EgressPolicy = &receipt
	if err := validateApproval(cfg, req, approval, time.Now()); err != nil {
		t.Fatalf("exact prearmed policy admission rejected: %v", err)
	}

	wrongReceipt := receipt
	wrongReceipt.PolicySHA256 = strings.Repeat("8", 64)
	badRequest := req
	badRequest.EgressPolicy = &wrongReceipt
	if err := validateApproval(cfg, badRequest, approval, time.Now()); err == nil {
		t.Fatal("policy digest not bound to signed workload manifest")
	}
	badRequest = req
	badRequest.EgressPolicy = nil
	if err := validateApproval(cfg, badRequest, approval, time.Now()); err == nil {
		t.Fatal("prearmed policy dropped from activation request")
	}
}
func TestParentApprovalRequiresIndependentExactSignatures(t *testing.T) {
	cfg, req, a := parentApprovalFixture(t)
	if err := validateApproval(cfg, req, a, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"nonce", "birth", "ticks", "cgroup", "manifest", "signature", "deployer", "floor", "expired"} {
		t.Run(which, func(t *testing.T) {
			cfg, req, a := parentApprovalFixture(t)
			switch which {
			case "nonce":
				req.SessionNonce = strings.Repeat("0", 64)
			case "birth":
				req.Process.StartBootNS++
			case "ticks":
				req.StartTicks++
			case "cgroup":
				req.Process.CgroupID++
			case "manifest":
				a.Manifest.Manifest.Processes[0].StartBootNS++
			case "signature":
				a.Binding.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
			case "deployer":
				delete(cfg.WorkloadPolicy.Signers, "deployer")
			case "floor":
				cfg.Floor.Floor.Role.UID++
			case "expired":
				a.Binding.Approval.ExpiresAt = time.Now().Add(-time.Second)
			}
			if err := validateApproval(cfg, req, a, time.Now()); err == nil {
				t.Fatal("independent approval mismatch accepted")
			}
		})
	}
}
func TestParentLiveSecurityStatusAndKernelMeasurements(t *testing.T) {
	status := "Uid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nNoNewPrivs:\t1\nCapEff:\t0000000000000000\nCapPrm:\t0000000000000000\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\nCapBnd:\t0000000000000000\nGroups:\t\n"
	if _, err := readLiveStatus([]byte(status), 10001, 10001); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Replace(status, "CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001", 1), strings.Replace(status, "Groups:\t\n", "Groups:\t10001\n", 1), strings.Replace(status, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1), strings.Replace(status, "Uid:\t10001\t10001\t10001\t10001", "Uid:\t10001\t10001\t0\t10001", 1), status + "Uid:\t10001\t10001\t10001\t10001\n"} {
		if _, err := readLiveStatus([]byte(raw), 10001, 10001); err == nil {
			t.Fatal("incomplete/privileged process evidence accepted")
		}
	}
	sample := taskprobe.Snapshot{PID: 1234, UID: 10001, CgroupID: 99, StartBootNS: 100, EventBootNS: 200}
	if err := validateMeasurement(sample, 1234, 10001, 99, 100, 200); err != nil {
		t.Fatal(err)
	}
	for _, s := range []taskprobe.Snapshot{{PID: 1235, UID: 10001, CgroupID: 99, StartBootNS: 100, EventBootNS: 200}, {PID: 1234, UID: 0, CgroupID: 99, StartBootNS: 100, EventBootNS: 200}, {PID: 1234, UID: 10001, CgroupID: 98, StartBootNS: 100, EventBootNS: 200}, {PID: 1234, UID: 10001, CgroupID: 99, StartBootNS: 99, EventBootNS: 200}, {PID: 1234, UID: 10001, CgroupID: 99, StartBootNS: 100, EventBootNS: 199}} {
		if err := validateMeasurement(s, 1234, 10001, 99, 100, 200); err == nil {
			t.Fatal("wrong/stale kernel birth accepted")
		}
	}
}
func TestParentProtectedArtifactAndKeyCustody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected artifact fixtures require root")
	}
	for _, which := range []string{"symlink", "ancestor", "writable", "hardlink", "fifo", "owner", "oversize"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "artifact")
			if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			switch which {
			case "symlink":
				if err := os.Rename(path, path+".target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".target", path); err != nil {
					t.Fatal(err)
				}
			case "ancestor":
				link := dir + "-link"
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(link)
				path = filepath.Join(link, "artifact")
			case "writable":
				if err := os.Chmod(path, 0660); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".link"); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "owner":
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.WriteFile(path, make([]byte, 65), 0600); err != nil {
					t.Fatal(err)
				}
			}
			f, _, err := checkedArtifact(path, 64, false)
			if f != nil {
				f.Close()
			}
			if err == nil {
				t.Fatal("unsafe protected artifact accepted")
			}
		})
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	dir := t.TempDir()
	path := filepath.Join(dir, "launcher.key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadLauncherKey(path, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	clear(loaded)
	bad := append([]byte(nil), key...)
	bad[63] ^= 1
	if err = os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(bad)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadLauncherKey(path, key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("inconsistent private key accepted")
	}
	missing := filepath.Join(dir, "missing")
	if _, err = loadLauncherKey(missing, key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err = os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("missing key created")
	}
}
func syntheticStaticELF() []byte {
	raw := make([]byte, 128)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	order := binary.LittleEndian
	order.PutUint16(raw[16:], uint16(elf.ET_EXEC))
	machine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		machine = elf.EM_AARCH64
	}
	order.PutUint16(raw[18:], uint16(machine))
	order.PutUint32(raw[20:], 1)
	order.PutUint64(raw[24:], 0x400078)
	order.PutUint64(raw[32:], 64)
	order.PutUint16(raw[52:], 64)
	order.PutUint16(raw[54:], 56)
	order.PutUint16(raw[56:], 1)
	order.PutUint32(raw[64:], uint32(elf.PT_LOAD))
	order.PutUint32(raw[68:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint64(raw[80:], 0x400000)
	order.PutUint64(raw[88:], 0x400000)
	order.PutUint64(raw[96:], uint64(len(raw)))
	order.PutUint64(raw[104:], uint64(len(raw)))
	order.PutUint64(raw[112:], 4096)
	return raw
}
func TestParentStaticImageRequiresIndependentDigestAndNativeEntry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned executable fixture requires root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "app")
	raw := syntheticStaticELF()
	if err := os.WriteFile(path, raw, 0700); err != nil {
		t.Fatal(err)
	}
	f, read, err := checkedArtifact(path, artifactLimit, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if err = checkStaticImage(f, read, digest); err != nil {
		t.Fatal(err)
	}
	if err = checkStaticImage(f, read, strings.Repeat("0", 64)); err == nil {
		t.Fatal("observed image self-approved instead of comparing reviewed digest")
	}
	raw[68] = byte(elf.PF_R | elf.PF_W | elf.PF_X)
	if err = os.WriteFile(path, raw, 0700); err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(raw)
	if err = checkStaticImage(f, raw, hex.EncodeToString(sum[:])); err == nil {
		t.Fatal("writable executable segment accepted")
	}
}
func TestParentReceiptPublicationPinsDirectoryAndNeverOverwrites(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root receipt custody fixture requires root")
	}
	base := t.TempDir()
	path := filepath.Join(base, "receipts")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := checkedDirectory(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	_, req, a := parentApprovalFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	signed, err := secretrelease.SignConfinementLaunch(secretrelease.ConfinementLaunch{Version: 2, Binding: a.Binding.Approval.Binding, Process: req.Process, StartTicks: req.StartTicks, PolicyDigest: a.Binding.Approval.FloorDigest, Method: secretrelease.ConfinementMeasuredLaunchMethod, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Evidence: &secretrelease.ConfinementLaunchEvidenceV2{SessionNonce: req.SessionNonce}}, "launcher", key)
	if err != nil {
		t.Fatal(err)
	}
	if err = publishReceipt(dir, req.Process, signed); err != nil {
		t.Fatal(err)
	}
	name := "1234-9007199254741001-99.json"
	raw, err := os.ReadFile(filepath.Join(path+"-old", name))
	if err != nil {
		t.Fatal(err)
	}
	var retained secretrelease.SignedConfinementLaunch
	if err = json.Unmarshal(raw, &retained); err != nil {
		t.Fatal(err)
	}
	if retained.Signature != signed.Signature {
		t.Fatal("receipt signature lost")
	}
	if _, err = os.Stat(filepath.Join(path, name)); !os.IsNotExist(err) {
		t.Fatal("publication reopened attacker-replaced path")
	}
	if err = publishReceipt(dir, req.Process, signed); err == nil {
		t.Fatal("existing receipt overwritten")
	}
}
func TestParentMissingApprovalAndOrdinaryDirectoryNeverLaunch(t *testing.T) {
	cfg, _, _ := parentApprovalFixture(t)
	if _, err := Launch(context.Background(), cfg); err == nil {
		t.Fatal("launch accepted without mandatory approval dependencies")
	}
	if _, err := openLaunchGroup(t.TempDir(), 99, true); err == nil {
		t.Fatal("ordinary directory accepted as cgroup")
	}
	if _, err := openLaunchGroup("/", 1, false); err == nil {
		t.Fatal("undeclared group accepted")
	}
}

type parentCheckProbe struct {
	boot   string
	checks *int
}

func (p *parentCheckProbe) BootID() string { return p.boot }
func (p *parentCheckProbe) Check() error   { *p.checks++; return nil }
func (p *parentCheckProbe) Arm(context.Context, uint32, uint64) (taskprobe.Watch, error) {
	panic("preflight regression must never arm a source")
}
func TestParentCgroupScopeAuthorityRequiredBeforeAnyLaunch(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root launcher preflight")
	}
	cfg, _, _ := parentApprovalFixture(t)
	checks := 0
	cfg.Timeout = time.Second
	cfg.Probe = &parentCheckProbe{boot: cfg.Floor.Floor.Role.BootID, checks: &checks}
	cfg.Approve = func(context.Context, ApprovalRequest) (Approval, error) {
		t.Fatal("unapproved cgroup reached approval")
		return Approval{}, nil
	}
	cfg.Activate = func(context.Context, Approval) error { t.Fatal("unapproved cgroup reached activation"); return nil }
	cfg.HelperPath = "/etc/xhelix/helper"
	cfg.ExecutablePath = "/etc/xhelix/app"
	cfg.LauncherPrivateKeyPath = "/etc/xhelix/launcher.key"
	cfg.CgroupPath = "/sys/fs/cgroup/unapproved"
	cfg.ReceiptDirectory = "/etc/xhelix/receipts"
	cfg.CgroupID = 100
	cfg.ExclusiveCgroup = true
	cfg.Argv = []string{"app"}
	cfg.HostNamespaces = secretrelease.HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}
	if _, err := Launch(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "scope authority") {
		t.Fatalf("unapproved cgroup not rejected at preflight: %v", err)
	}
	if checks != 0 {
		t.Fatal("unapproved group reached kernel source operations")
	}
	cfg.CgroupID = 99
	if err := validateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if checks != 1 {
		t.Fatal("approved exact group was not checked")
	}
}
