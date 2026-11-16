package secretrelease

// V3 origin/admission codecs represent independently signed assertions. They
// supply no kernel provenance, current replica eligibility or release permission.
// The native provider must independently join protected policy and current
// replica state to fresh kernel and supervised-launch evidence before use.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const MaxReplicaOriginV3Bytes = 32 << 10
const MaxReplicaOriginV3Lifetime = 24 * time.Hour
const replicaOriginV3Domain = "xhelix.confinement.replica-launch-origin.v3\x00"
const replicaAdmissionV3Domain = "xhelix.confinement.replica-confinement-admission.v3\x00"

// ReplicaNativeIdentityV3 is exact immutable lifetime/generation identity.
// ConfinementFloorDigest may name a separately approved existing immutable
// compiled role floor. No legacy ManifestHash field is reused or reinterpreted.
type ReplicaNativeIdentityV3 struct {
	Target                   workloadidentity.ReplicaTarget `json:"target"`
	RoleEpoch                uint64                         `json:"role_epoch"`
	Generation               uint64                         `json:"generation"`
	GenerationApprovalDigest string                         `json:"generation_approval_digest"`
	DeploymentDigest         string                         `json:"deployment_digest"`
	BindingID                string                         `json:"binding_id"`
	LifetimeAdmissionDigest  string                         `json:"lifetime_admission_digest"`
	Process                  workloadidentity.ProcessRef    `json:"process"`
	StartTicks               uint64                         `json:"start_ticks"`
	SessionNonce             string                         `json:"session_nonce"`
	UID                      uint32                         `json:"uid"`
	GID                      uint32                         `json:"gid"`
	ConfinementFloorDigest   string                         `json:"confinement_floor_digest"`
}

// ReplicaConfinementAdmissionV3 is independent pre-exec intent. The origin
// references its signed digest; admission does not reference the future origin,
// avoiding circular signing/provisioning. Fence belongs to the native store.
type ReplicaConfinementAdmissionV3 struct {
	Version   int                           `json:"version"`
	Identity  ReplicaNativeIdentityV3       `json:"identity"`
	Fence     workloadidentity.ReplicaFence `json:"fence"`
	IssuedAt  time.Time                     `json:"issued_at"`
	ExpiresAt time.Time                     `json:"expires_at"`
}
type SignedReplicaConfinementAdmissionV3 struct {
	Admission ReplicaConfinementAdmissionV3 `json:"admission"`
	Signer    string                        `json:"signer"`
	Signature string                        `json:"signature"`
}

// ReplicaLaunchEvidenceV3 records assertions from the protected launcher. Even
// plausible root credentials, namespaces and hashes are not proof from JSON.
// Recheck real kernel objects and approved floor semantics before native use.
type ReplicaLaunchEvidenceV3 struct {
	HelperSHA256        string                      `json:"helper_sha256"`
	AppSHA256           string                      `json:"app_sha256"`
	ExeDevice           uint64                      `json:"exe_device"`
	ExeInode            uint64                      `json:"exe_inode"`
	ParentProcess       workloadidentity.ProcessRef `json:"parent_process"`
	ParentStartTicks    uint64                      `json:"parent_start_ticks"`
	WatchdogProcess     workloadidentity.ProcessRef `json:"watchdog_process"`
	WatchdogStartTicks  uint64                      `json:"watchdog_start_ticks"`
	WatchdogExeDevice   uint64                      `json:"watchdog_exe_device"`
	WatchdogExeInode    uint64                      `json:"watchdog_exe_inode"`
	HostNamespaces      HostNamespaces              `json:"host_namespaces"`
	RealUID             uint32                      `json:"real_uid"`
	EffectiveUID        uint32                      `json:"effective_uid"`
	SavedUID            uint32                      `json:"saved_uid"`
	FilesystemUID       uint32                      `json:"filesystem_uid"`
	RealGID             uint32                      `json:"real_gid"`
	EffectiveGID        uint32                      `json:"effective_gid"`
	SavedGID            uint32                      `json:"saved_gid"`
	FilesystemGID       uint32                      `json:"filesystem_gid"`
	SupplementaryGroups []uint32                    `json:"supplementary_groups"`
	NoNewPrivileges     bool                        `json:"no_new_privileges"`
	CapEffective        uint64                      `json:"cap_effective"`
	CapPermitted        uint64                      `json:"cap_permitted"`
	CapInheritable      uint64                      `json:"cap_inheritable"`
	CapAmbient          uint64                      `json:"cap_ambient"`
	CapBounding         uint64                      `json:"cap_bounding"`
	ExecMethod          string                      `json:"exec_method"`
}

// ReplicaLaunchOriginV3 is historical origin evidence at accepted time. Current
// authorization requires separate bounded leases and every prerequisite signing
// authority still eligible now. Expired V1/V2 receipts cannot be promoted here.
type ReplicaLaunchOriginV3 struct {
	Version         int                     `json:"version"`
	Identity        ReplicaNativeIdentityV3 `json:"identity"`
	AdmissionDigest string                  `json:"admission_digest"`
	Evidence        ReplicaLaunchEvidenceV3 `json:"evidence"`
	IssuedAt        time.Time               `json:"issued_at"`
	ExpiresAt       time.Time               `json:"expires_at"`
}
type SignedReplicaLaunchOriginV3 struct {
	Origin    ReplicaLaunchOriginV3 `json:"origin"`
	Signer    string                `json:"signer"`
	Signature string                `json:"signature"`
}

func replicaOriginV3Times(issued, expires, at time.Time) bool {
	_, i := issued.Zone()
	_, e := expires.Zone()
	_, a := at.Zone()
	return !issued.IsZero() && !expires.IsZero() && !at.IsZero() && i == 0 && e == 0 && a == 0 && !at.Before(issued) && at.Before(expires) && expires.After(issued) && expires.Sub(issued) <= MaxReplicaOriginV3Lifetime
}
func (id ReplicaNativeIdentityV3) validate() error {
	target, scope := id.Target, id.Target.Scope
	if !nativeGrantV3Text(target.NodeID, 128) || !validBoot(target.BootID) || !nativeGrantV3Text(scope.Organization, 256) || !nativeGrantV3Text(scope.Tenant, 256) || !nativeGrantV3Text(scope.Application, 256) || !nativeGrantV3Text(scope.Role, 128) || id.RoleEpoch == 0 || id.Generation == 0 || !strings.HasPrefix(id.DeploymentDigest, "sha256:") || !hexValue(strings.TrimPrefix(id.DeploymentDigest, "sha256:"), 64) || !hexValue(id.GenerationApprovalDigest, 64) || !hexValue(id.BindingID, 64) || !hexValue(id.LifetimeAdmissionDigest, 64) || id.Process.PID <= 1 || id.Process.PID > math.MaxInt32 || id.Process.StartBootNS == 0 || id.Process.CgroupID == 0 || id.UID == 0 {
		return fmt.Errorf("invalid exact native replica identity")
	}
	if id.StartTicks == 0 || id.GID == 0 || !hexValue(id.SessionNonce, 64) || !hexValue(id.ConfinementFloorDigest, 64) {
		return fmt.Errorf("exact native process launch coordinates required")
	}
	return nil
}
func (p ReplicaConfinementAdmissionV3) validate(at time.Time) error {
	if p.Version != 3 || p.Identity.validate() != nil || !hexValue(p.Fence.StoreInstance, 64) || p.Fence.ExpectedRevision == 0 || p.Fence.ExpectedRevision == math.MaxUint64 || !hexValue(p.Fence.ExpectedHash, 64) || !replicaOriginV3Times(p.IssuedAt, p.ExpiresAt, at) {
		return fmt.Errorf("invalid or inactive native V3 confinement admission")
	}
	return nil
}
func (p ReplicaLaunchOriginV3) validate(at time.Time) error {
	if p.Version != 3 || p.Identity.validate() != nil || !hexValue(p.AdmissionDigest, 64) || !replicaOriginV3Times(p.IssuedAt, p.ExpiresAt, at) {
		return fmt.Errorf("invalid or inactive native V3 launch origin")
	}
	e := p.Evidence
	id := p.Identity
	if !hexValue(e.HelperSHA256, 64) || !hexValue(e.AppSHA256, 64) || e.ExeInode == 0 || e.HostNamespaces.PID == 0 || e.HostNamespaces.Cgroup == 0 || e.HostNamespaces.User == 0 || e.HostNamespaces.Mount == 0 || e.RealUID != id.UID || e.EffectiveUID != id.UID || e.SavedUID != id.UID || e.FilesystemUID != id.UID || e.RealGID != id.GID || e.EffectiveGID != id.GID || e.SavedGID != id.GID || e.FilesystemGID != id.GID || e.SupplementaryGroups == nil || len(e.SupplementaryGroups) != 0 || !e.NoNewPrivileges || e.CapEffective|e.CapPermitted|e.CapInheritable|e.CapAmbient|e.CapBounding != 0 || e.ExecMethod != ConfinementPinnedExecMethod {
		return fmt.Errorf("incomplete or unsupported native V3 launch evidence")
	}
	// These are the same PID/birth/cgroup supervisor shape predicates, not a
	// conversion of a V2 receipt or its legacy binding/manifest authority.
	facts := &ConfinementLaunchEvidenceV2{ParentProcess: e.ParentProcess, ParentStartTicks: e.ParentStartTicks, WatchdogProcess: e.WatchdogProcess, WatchdogStartTicks: e.WatchdogStartTicks, WatchdogExeDevice: e.WatchdogExeDevice, WatchdogExeInode: e.WatchdogExeInode}
	return validateConfinementSupervisors(facts, id.Process)
}

func replicaOriginV3Payload(domain string, value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw)+base64.StdEncoding.EncodedLen(ed25519.SignatureSize) > MaxReplicaOriginV3Bytes {
		return nil, fmt.Errorf("native V3 origin/admission exceeds budget")
	}
	return append([]byte(domain), raw...), nil
}
func replicaOriginV3Verify(domain string, value any, signer, signature string, key ed25519.PublicKey) error {
	if !nativeGrantV3Text(signer, 128) || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("explicit native V3 origin/admission key required")
	}
	sig, err := nativeGrantV3Signature(signature)
	if err != nil {
		return err
	}
	raw, err := replicaOriginV3Payload(domain, value)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, raw, sig) {
		return fmt.Errorf("invalid native V3 origin/admission signature")
	}
	return nil
}
func replicaOriginV3Hash(domain string, value any, signature string) string {
	if _, err := nativeGrantV3Signature(signature); err != nil {
		return ""
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > MaxReplicaOriginV3Bytes {
		return ""
	}
	sum := sha256.Sum256(append([]byte(domain), raw...))
	return hex.EncodeToString(sum[:])
}

func SignReplicaConfinementAdmissionV3(p ReplicaConfinementAdmissionV3, signer string, key ed25519.PrivateKey) (SignedReplicaConfinementAdmissionV3, error) {
	if err := p.validate(p.IssuedAt); err != nil {
		return SignedReplicaConfinementAdmissionV3{}, err
	}
	if !nativeGrantV3Text(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return SignedReplicaConfinementAdmissionV3{}, fmt.Errorf("explicit V3 admission signer required")
	}
	s := SignedReplicaConfinementAdmissionV3{Admission: p, Signer: signer}
	raw, err := replicaOriginV3Payload(replicaAdmissionV3Domain, s)
	if err != nil {
		return s, err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return s, nil
}
func VerifyReplicaConfinementAdmissionV3(s SignedReplicaConfinementAdmissionV3, key ed25519.PublicKey, at time.Time) error {
	if err := s.Admission.validate(at); err != nil {
		return err
	}
	signature := s.Signature
	s.Signature = ""
	return replicaOriginV3Verify(replicaAdmissionV3Domain, s, s.Signer, signature, key)
}
func HashReplicaConfinementAdmissionV3(s SignedReplicaConfinementAdmissionV3) string {
	if s.Admission.validate(s.Admission.IssuedAt) != nil || !nativeGrantV3Text(s.Signer, 128) {
		return ""
	}
	return replicaOriginV3Hash("xhelix.confinement.replica-confinement-admission-digest.v3\x00", s, s.Signature)
}
func DecodeReplicaConfinementAdmissionV3(raw []byte) (SignedReplicaConfinementAdmissionV3, error) {
	var s SignedReplicaConfinementAdmissionV3
	if len(raw) == 0 || len(raw) > MaxReplicaOriginV3Bytes {
		return s, fmt.Errorf("bounded V3 admission required")
	}
	if err := strictBootstrapJSON(raw, &s); err != nil {
		return s, err
	}
	if err := s.Admission.validate(s.Admission.IssuedAt); err != nil {
		return s, err
	}
	if !nativeGrantV3Text(s.Signer, 128) {
		return s, fmt.Errorf("V3 admission signer required")
	}
	_, err := nativeGrantV3Signature(s.Signature)
	return s, err
}
func SignReplicaLaunchOriginV3(p ReplicaLaunchOriginV3, signer string, key ed25519.PrivateKey) (SignedReplicaLaunchOriginV3, error) {
	if err := p.validate(p.IssuedAt); err != nil {
		return SignedReplicaLaunchOriginV3{}, err
	}
	if !nativeGrantV3Text(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return SignedReplicaLaunchOriginV3{}, fmt.Errorf("explicit V3 launcher signer required")
	}
	p.Evidence.SupplementaryGroups = append([]uint32{}, p.Evidence.SupplementaryGroups...)
	s := SignedReplicaLaunchOriginV3{Origin: p, Signer: signer}
	raw, err := replicaOriginV3Payload(replicaOriginV3Domain, s)
	if err != nil {
		return s, err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return s, nil
}
func VerifyReplicaLaunchOriginV3(s SignedReplicaLaunchOriginV3, key ed25519.PublicKey, at time.Time) error {
	if err := s.Origin.validate(at); err != nil {
		return err
	}
	signature := s.Signature
	s.Signature = ""
	return replicaOriginV3Verify(replicaOriginV3Domain, s, s.Signer, signature, key)
}
func HashReplicaLaunchOriginV3(s SignedReplicaLaunchOriginV3) string {
	if s.Origin.validate(s.Origin.IssuedAt) != nil || !nativeGrantV3Text(s.Signer, 128) {
		return ""
	}
	return replicaOriginV3Hash("xhelix.confinement.replica-launch-origin-digest.v3\x00", s, s.Signature)
}
func DecodeReplicaLaunchOriginV3(raw []byte) (SignedReplicaLaunchOriginV3, error) {
	var s SignedReplicaLaunchOriginV3
	if len(raw) == 0 || len(raw) > MaxReplicaOriginV3Bytes {
		return s, fmt.Errorf("bounded V3 launch origin required")
	}
	if err := strictBootstrapJSON(raw, &s); err != nil {
		return s, err
	}
	if err := s.Origin.validate(s.Origin.IssuedAt); err != nil {
		return s, err
	}
	if !nativeGrantV3Text(s.Signer, 128) {
		return s, fmt.Errorf("V3 launcher signer required")
	}
	_, err := nativeGrantV3Signature(s.Signature)
	return s, err
}

// MatchReplicaOriginAdmissionV3 checks structural congruence only. It does not
// verify keys, native-store admission, origin evidence or current leases.
func MatchReplicaOriginAdmissionV3(origin SignedReplicaLaunchOriginV3, admission SignedReplicaConfinementAdmissionV3) error {
	o, a := origin.Origin, admission.Admission
	if o.validate(o.IssuedAt) != nil || a.validate(a.IssuedAt) != nil || o.Identity != a.Identity || o.AdmissionDigest == "" || o.AdmissionDigest != HashReplicaConfinementAdmissionV3(admission) || o.IssuedAt.Before(a.IssuedAt) || !o.IssuedAt.Before(a.ExpiresAt) || o.ExpiresAt.After(a.ExpiresAt) {
		return fmt.Errorf("native V3 launch origin and independent admission differ")
	}
	return nil
}

// VerifyReplicaOriginAdmissionV3 checks two distinct provided-key signatures and
// exact congruence at trusted acceptance time. Protected authority delegation,
// current key withdrawal, live kernel measurement and leases remain mandatory
// independent prerequisites; this helper grants no runtime authority.
func VerifyReplicaOriginAdmissionV3(origin SignedReplicaLaunchOriginV3, admission SignedReplicaConfinementAdmissionV3, launcherKey, admissionKey ed25519.PublicKey, at time.Time) error {
	if origin.Signer == admission.Signer || bytes.Equal(launcherKey, admissionKey) {
		return fmt.Errorf("independent V3 launcher and admission authorities required")
	}
	if err := VerifyReplicaLaunchOriginV3(origin, launcherKey, at); err != nil {
		return err
	}
	if err := VerifyReplicaConfinementAdmissionV3(admission, admissionKey, at); err != nil {
		return err
	}
	return MatchReplicaOriginAdmissionV3(origin, admission)
}
