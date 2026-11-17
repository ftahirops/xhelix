package secretrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const ConfinementMeasuredLaunchMethod = "xhelix.measured-pinned-exec.v2"
const ConfinementPinnedExecMethod = "execveat-pinned-elf.v1"
const maxConfinementBindings = 1024
const maxActiveConfinementBindings = 128

type ConfinementRole struct {
	NodeID           string                 `json:"node_id"`
	BootID           string                 `json:"boot_id"`
	Scope            workloadidentity.Scope `json:"scope"`
	Generation       uint64                 `json:"generation"`
	DeploymentDigest string                 `json:"deployment_digest"`
	UID              uint32                 `json:"uid"`
	GID              uint32                 `json:"gid"`
}
type ConfinementRoleFloor struct {
	Version          int             `json:"version"`
	Role             ConfinementRole `json:"role"`
	Profile          string          `json:"profile"`
	ProfileDirectory string          `json:"profile_directory"`
	KernelSHA256     string          `json:"kernel_sha256"`
	Contract         string          `json:"contract"`
	HelperSHA256     string          `json:"helper_sha256"`
	AppSHA256        string          `json:"app_sha256"`
	LauncherSigner   string          `json:"launcher_signer"`
	IssuedAt         time.Time       `json:"issued_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
}
type SignedConfinementRoleFloor struct {
	Floor     ConfinementRoleFloor `json:"floor"`
	Signer    string               `json:"signer"`
	Signature string               `json:"signature"`
}
type ConfinementBindingApproval struct {
	Version          int                         `json:"version"`
	FloorDigest      string                      `json:"floor_digest"`
	Binding          ConfinementBinding          `json:"binding"`
	Process          workloadidentity.ProcessRef `json:"process"`
	StartTicks       uint64                      `json:"start_ticks"`
	SessionNonce     string                      `json:"session_nonce"`
	ExpectedRevision uint64                      `json:"expected_revision"`
	ExpectedHash     string                      `json:"expected_hash"`
	IssuedAt         time.Time                   `json:"issued_at"`
	ExpiresAt        time.Time                   `json:"expires_at"`
}
type SignedConfinementBinding struct {
	Approval  ConfinementBindingApproval `json:"approval"`
	Signer    string                     `json:"signer"`
	Signature string                     `json:"signature"`
}
type ConfinementRetirement struct {
	Version          int                         `json:"version"`
	NodeID           string                      `json:"node_id"`
	BootID           string                      `json:"boot_id"`
	FloorDigest      string                      `json:"floor_digest"`
	Process          workloadidentity.ProcessRef `json:"process"`
	SessionNonce     string                      `json:"session_nonce"`
	ExpectedRevision uint64                      `json:"expected_revision"`
	ExpectedHash     string                      `json:"expected_hash"`
	Reason           string                      `json:"reason"`
	IssuedAt         time.Time                   `json:"issued_at"`
	ExpiresAt        time.Time                   `json:"expires_at"`
}
type SignedConfinementRetirement struct {
	Retirement ConfinementRetirement `json:"retirement"`
	Signer     string                `json:"signer"`
	Signature  string                `json:"signature"`
}
type ConfinementBindingRecord struct {
	Admission            SignedConfinementBinding     `json:"admission"`
	AdmittedRevision     uint64                       `json:"admitted_revision"`
	AdmittedAt           time.Time                    `json:"admitted_at"`
	Retirement           *SignedConfinementRetirement `json:"retirement,omitempty"`
	RetiredAt            time.Time                    `json:"retired_at,omitempty"`
	RetiredRevision      uint64                       `json:"retired_revision,omitempty"`
	AdmissionTransaction string                       `json:"admission_transaction,omitempty"`
}
type ConfinementBindingState struct {
	Instance string                     `json:"instance"`
	Version  int                        `json:"version"`
	NodeID   string                     `json:"node_id"`
	BootID   string                     `json:"boot_id"`
	Revision uint64                     `json:"revision"`
	Hash     string                     `json:"hash"`
	Records  []ConfinementBindingRecord `json:"records"`
}
type ConfinementLaunchEvidenceV2 struct {
	ParentProcess      workloadidentity.ProcessRef `json:"parent_process"`
	ParentStartTicks   uint64                      `json:"parent_start_ticks"`
	WatchdogProcess    workloadidentity.ProcessRef `json:"watchdog_process"`
	WatchdogStartTicks uint64                      `json:"watchdog_start_ticks"`
	WatchdogExeDevice  uint64                      `json:"watchdog_exe_device"`
	WatchdogExeInode   uint64                      `json:"watchdog_exe_inode"`
	FloorDigest        string                      `json:"floor_digest"`
	BindingDigest      string                      `json:"binding_digest"`
	SessionNonce       string                      `json:"session_nonce"`
	HelperSHA256       string                      `json:"helper_sha256"`
	AppSHA256          string                      `json:"app_sha256"`
	ExeDevice          uint64                      `json:"exe_device"`
	ExeInode           uint64                      `json:"exe_inode"`
	RealUID            uint32                      `json:"real_uid"`
	EffectiveUID       uint32                      `json:"effective_uid"`
	SavedUID           uint32                      `json:"saved_uid"`
	FilesystemUID      uint32                      `json:"filesystem_uid"`
	RealGID            uint32                      `json:"real_gid"`
	EffectiveGID       uint32                      `json:"effective_gid"`
	SavedGID           uint32                      `json:"saved_gid"`
	FilesystemGID      uint32                      `json:"filesystem_gid"`
	NoNewPrivileges    bool                        `json:"no_new_privileges"`
	CapEffective       uint64                      `json:"cap_effective"`
	CapPermitted       uint64                      `json:"cap_permitted"`
	CapInheritable     uint64                      `json:"cap_inheritable"`
	CapAmbient         uint64                      `json:"cap_ambient"`
	CapBounding        uint64                      `json:"cap_bounding"`
	ExecMethod         string                      `json:"exec_method"`
}

func ConfinementRoleFloorDigest(p ConfinementRoleFloor) string {
	h := sha256.Sum256(confinementPayload("xhelix.confinement.role-floor.v2", p))
	return hex.EncodeToString(h[:])
}
func ConfinementBindingDigest(p SignedConfinementBinding) string {
	h := sha256.Sum256(confinementPayload("xhelix.confinement.binding-digest.v2", p))
	return hex.EncodeToString(h[:])
}
func SignConfinementRoleFloor(p ConfinementRoleFloor, signer string, key ed25519.PrivateKey) (SignedConfinementRoleFloor, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedConfinementRoleFloor{}, fmt.Errorf("explicit role-floor signer required")
	}
	p.Version = 2
	s := SignedConfinementRoleFloor{Floor: p, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, confinementPayload("xhelix.confinement.role-floor-signature.v2", s)))
	return s, nil
}
func SignConfinementBinding(p ConfinementBindingApproval, signer string, key ed25519.PrivateKey) (SignedConfinementBinding, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedConfinementBinding{}, fmt.Errorf("explicit independent binding signer required")
	}
	p.Version = 2
	s := SignedConfinementBinding{Approval: p, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, confinementPayload("xhelix.confinement.binding-signature.v2", s)))
	return s, nil
}
func SignConfinementRetirement(p ConfinementRetirement, signer string, key ed25519.PrivateKey) (SignedConfinementRetirement, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedConfinementRetirement{}, fmt.Errorf("explicit independent retirement signer required")
	}
	p.Version = 2
	s := SignedConfinementRetirement{Retirement: p, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, confinementPayload("xhelix.confinement.retirement-signature.v2", s)))
	return s, nil
}
func floorRoleBinding(f ConfinementRoleFloor, manifest string) ConfinementBinding {
	return ConfinementBinding{NodeID: f.Role.NodeID, BootID: f.Role.BootID, Scope: f.Role.Scope, Generation: f.Role.Generation, DeploymentDigest: f.Role.DeploymentDigest, ManifestHash: manifest, UID: f.Role.UID}
}
func VerifyConfinementRoleFloor(s SignedConfinementRoleFloor, keys map[string]ed25519.PublicKey, at time.Time) error {
	p := s.Floor
	b := floorRoleBinding(p, "0000000000000000000000000000000000000000000000000000000000000000")
	if p.Version != 2 || !b.valid() || p.Role.GID == 0 || !confinementComponent(p.Profile) || p.Profile == "unconfined" || !confinementComponent(p.ProfileDirectory) || !hexValue(p.KernelSHA256, 64) || !hexValue(p.HelperSHA256, 64) || !hexValue(p.AppSHA256, 64) || !bounded(p.LauncherSigner, 128) || p.Contract != AppArmorInheritanceContract || p.IssuedAt.IsZero() || at.Before(p.IssuedAt) || !at.Before(p.ExpiresAt) {
		return fmt.Errorf("invalid or expired independent role floor")
	}
	sig := s.Signature
	s.Signature = ""
	return verifyConfinementSignature("xhelix.confinement.role-floor-signature.v2", s, s.Signer, sig, keys)
}
func VerifyConfinementBinding(s SignedConfinementBinding, keys map[string]ed25519.PublicKey, at time.Time) error {
	a := s.Approval
	if a.Version != 2 || !a.Binding.valid() || !hexValue(a.FloorDigest, 64) || !hexValue(a.SessionNonce, 64) || a.Process.PID <= 1 || a.Process.PID > 1<<31-1 || a.Process.StartBootNS == 0 || a.Process.CgroupID == 0 || a.StartTicks == 0 || a.ExpectedRevision == 0 || !hexValue(a.ExpectedHash, 64) || a.IssuedAt.IsZero() || at.Before(a.IssuedAt) || !at.Before(a.ExpiresAt) || a.ExpiresAt.Sub(a.IssuedAt) > 24*time.Hour {
		return fmt.Errorf("invalid or expired exact confinement binding")
	}
	sig := s.Signature
	s.Signature = ""
	return verifyConfinementSignature("xhelix.confinement.binding-signature.v2", s, s.Signer, sig, keys)
}
func verifyConfinementRetirement(s SignedConfinementRetirement, keys map[string]ed25519.PublicKey, at time.Time) error {
	a := s.Retirement
	if a.Version != 2 || !bounded(a.NodeID, 128) || !validBoot(a.BootID) || !hexValue(a.FloorDigest, 64) || !hexValue(a.SessionNonce, 64) || a.Process.PID <= 1 || a.Process.StartBootNS == 0 || a.Process.CgroupID == 0 || a.ExpectedRevision == 0 || !hexValue(a.ExpectedHash, 64) || !bounded(a.Reason, 1024) || a.IssuedAt.IsZero() || at.Before(a.IssuedAt) || !at.Before(a.ExpiresAt) || a.ExpiresAt.Sub(a.IssuedAt) > 15*time.Minute {
		return fmt.Errorf("invalid exact binding retirement")
	}
	sig := s.Signature
	s.Signature = ""
	return verifyConfinementSignature("xhelix.confinement.retirement-signature.v2", s, s.Signer, sig, keys)
}
func (c *AppArmorConfinement) MeasuredConfinementProvider() *AppArmorConfinement { return c }
func (c *AppArmorConfinement) GetRoleFloor(digest string) (ConfinementRoleFloor, bool) {
	if c == nil || c.closing.Load() {
		return ConfinementRoleFloor{}, false
	}
	for _, p := range c.cfg.RoleFloors {
		if ConfinementRoleFloorDigest(p.Floor) == digest {
			return p.Floor, true
		}
	}
	return ConfinementRoleFloor{}, false
}

func cloneBindingState(s ConfinementBindingState) ConfinementBindingState {
	raw, _ := json.Marshal(s)
	var out ConfinementBindingState
	json.Unmarshal(raw, &out)
	return out
}
func bindingStateHash(s ConfinementBindingState) string {
	s.Hash = ""
	h := sha256.Sum256(confinementPayload("xhelix.confinement.binding-state.v2", s))
	return hex.EncodeToString(h[:])
}

type confinementBindingDisk interface {
	write(ConfinementBindingState) error
	check() error
	fail()
	close() error
}

// CheckMeasuredBinding proves the exact active admitted process/manifest and v2
// parent receipt under an independently approved floor. It never falls back to
// legacy external-trusted v1 receipts and does not hold a lock across Gate entry.
func (c *AppArmorConfinement) CheckMeasuredBinding(id workloadidentity.ObservedProcess, g Grant, floorDigest string) error {
	return c.CheckMeasuredBindingContext(context.Background(), id, g, floorDigest)
}
func (c *AppArmorConfinement) CheckMeasuredBindingContext(caller context.Context, id workloadidentity.ObservedProcess, g Grant, floorDigest string) error {
	if c == nil {
		return fmt.Errorf("measured confinement unavailable")
	}
	if caller == nil {
		return fmt.Errorf("measured admission context required")
	}
	ctx, cancel := context.WithDeadline(caller, g.ExpiresAt)
	defer cancel()
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	stageConfinementAudit(ctx, "measured_binding_health")
	if err := c.checkLockedContext(ctx); err != nil {
		return err
	}
	unlockBindings, err := c.lockBindingsContext(ctx)
	if err != nil {
		return err
	}
	defer unlockBindings()
	_, _, err = c.measuredBindingLocked(ctx, id, g, floorDigest)
	return err
}

// ConfinementBindingStateHash is the public deterministic snapshot checksum.
// It is not a signature, an external rollback anchor or current admission proof.
func ConfinementBindingStateHash(s ConfinementBindingState) string { return bindingStateHash(s) }

// ValidateConfinementBindingStateSnapshot checks only bounded structural/checksum
// consistency. A launcher must additionally authenticate the actual daemon and
// find its exact independently signed, non-retired approval. The provider's
// private validation also verifies every signature and transition under config.
func ValidateConfinementBindingStateSnapshot(s ConfinementBindingState) error {
	if s.Version != 2 || !hexValue(s.Instance, 64) || !bounded(s.NodeID, 128) || !validBoot(s.BootID) || s.Revision == 0 || s.Records == nil || len(s.Records) > maxConfinementBindings || s.Hash != bindingStateHash(s) {
		return fmt.Errorf("invalid binding snapshot structure or checksum")
	}
	seen := map[string]bool{}
	for _, r := range s.Records {
		a := r.Admission.Approval
		if a.Version != 2 || !hexValue(a.FloorDigest, 64) || !hexValue(a.SessionNonce, 64) || seen[a.SessionNonce] || r.AdmittedRevision < 2 || r.AdmittedRevision > s.Revision || a.ExpectedRevision+1 != r.AdmittedRevision || r.AdmittedAt.IsZero() || (r.Retirement == nil) != (r.RetiredRevision == 0) || (r.Retirement == nil) != (r.RetiredAt.IsZero()) || (r.AdmissionTransaction != "" && r.AdmissionTransaction != workloadidentity.NativeAdmissionTransactionID(a.Binding.ManifestHash, ConfinementBindingDigest(r.Admission))) {
			return fmt.Errorf("invalid binding snapshot record")
		}
		seen[a.SessionNonce] = true
		if r.Retirement != nil && (r.RetiredRevision <= r.AdmittedRevision || r.RetiredRevision > s.Revision || r.Retirement.Retirement.ExpectedRevision+1 != r.RetiredRevision) {
			return fmt.Errorf("invalid binding snapshot retirement")
		}
	}
	return nil
}
