package secretrelease

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const NativeGrantV3Version = 3
const MaxNativeGrantV3Bytes = 16 << 10
const MaxNativeGrantV3Lifetime = 15 * time.Minute
const nativeGrantV3Domain = "xhelix.secret.release-grant.v3\x00"

// NativeGrantV3 is independently signed exact replica/resource intent. Its
// fields, including VerifiedOriginDigest, are assertions until a composed gate
// independently joins current mode, ledger, launcher, kernel, resource, incident,
// health and ownership evidence. A valid signature alone permits no release.
// Legacy Grant and its V1/V2 encodings are deliberately unchanged.
type NativeGrantV3 struct {
	Version                  int                            `json:"version"`
	Target                   workloadidentity.ReplicaTarget `json:"target"`
	RoleEpoch                uint64                         `json:"role_epoch"`
	Generation               uint64                         `json:"generation"`
	DeploymentDigest         string                         `json:"deployment_digest"`
	GenerationApprovalDigest string                         `json:"generation_approval_digest"`
	ConfinementFloorDigest   string                         `json:"confinement_floor_digest"`
	BindingID                string                         `json:"binding_id"`
	LifetimeAdmissionDigest  string                         `json:"lifetime_admission_digest"`
	VerifiedOriginDigest     string                         `json:"verified_origin_digest"`
	Process                  workloadidentity.ProcessRef    `json:"process"`
	UID                      uint32                         `json:"uid"`
	SecretID                 string                         `json:"secret_id"`
	Purpose                  string                         `json:"purpose"`
	ObjectHash               string                         `json:"object_hash"`
	Nonce                    string                         `json:"nonce"`
	IssuedAt                 time.Time                      `json:"issued_at"`
	ExpiresAt                time.Time                      `json:"expires_at"`
}
type SignedNativeGrantV3 struct {
	Grant     NativeGrantV3 `json:"grant"`
	Signer    string        `json:"signer"`
	Signature string        `json:"signature"`
}

func nativeGrantV3Text(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0 && !strings.ContainsAny(v, "*?")
}
func (g NativeGrantV3) validate(at time.Time) error {
	t := g.Target
	s := t.Scope
	_, issuedOffset := g.IssuedAt.Zone()
	_, expiresOffset := g.ExpiresAt.Zone()
	_, atOffset := at.Zone()
	if g.Version != 3 || !nativeGrantV3Text(t.NodeID, 128) || !validBoot(t.BootID) || !nativeGrantV3Text(s.Organization, 256) || !nativeGrantV3Text(s.Tenant, 256) || !nativeGrantV3Text(s.Application, 256) || !nativeGrantV3Text(s.Role, 128) || g.RoleEpoch == 0 || g.Generation == 0 || !strings.HasPrefix(g.DeploymentDigest, "sha256:") || !hexValue(strings.TrimPrefix(g.DeploymentDigest, "sha256:"), 64) || !hexValue(g.GenerationApprovalDigest, 64) || !hexValue(g.ConfinementFloorDigest, 64) || !hexValue(g.BindingID, 64) || !hexValue(g.LifetimeAdmissionDigest, 64) || !hexValue(g.VerifiedOriginDigest, 64) || g.Process.PID <= 1 || g.Process.PID > 1<<31-1 || g.Process.StartBootNS == 0 || g.Process.CgroupID == 0 || g.UID == 0 || !nativeGrantV3Text(g.SecretID, 256) || !nativeGrantV3Text(g.Purpose, 256) || !hexValue(g.ObjectHash, 64) || !hexValue(g.Nonce, 32) || g.IssuedAt.IsZero() || g.ExpiresAt.IsZero() || at.IsZero() || issuedOffset != 0 || expiresOffset != 0 || atOffset != 0 || at.Before(g.IssuedAt) || !at.Before(g.ExpiresAt) || !g.ExpiresAt.After(g.IssuedAt) || g.ExpiresAt.Sub(g.IssuedAt) > MaxNativeGrantV3Lifetime {
		return fmt.Errorf("invalid or inactive exact native V3 grant")
	}
	return nil
}
func nativeGrantV3Payload(s SignedNativeGrantV3) ([]byte, error) {
	s.Signature = ""
	raw, err := json.Marshal(s)
	if err != nil || len(raw)+base64.StdEncoding.EncodedLen(ed25519.SignatureSize) > MaxNativeGrantV3Bytes {
		return nil, fmt.Errorf("native V3 grant exceeds byte budget")
	}
	return append([]byte(nativeGrantV3Domain), raw...), nil
}
func nativeGrantV3Signature(v string) ([]byte, error) {
	sig, err := base64.StdEncoding.Strict().DecodeString(v)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != v {
		return nil, fmt.Errorf("canonical native V3 signature required")
	}
	return sig, nil
}

// SignNativeGrantV3 signs exact intent, never measured provenance or current
// admission. Callers must explicitly choose version 3; no version is rewritten.
func SignNativeGrantV3(g NativeGrantV3, signer string, key ed25519.PrivateKey) (SignedNativeGrantV3, error) {
	if err := g.validate(g.IssuedAt); err != nil {
		return SignedNativeGrantV3{}, err
	}
	if !nativeGrantV3Text(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return SignedNativeGrantV3{}, fmt.Errorf("explicit native V3 signing key required")
	}
	s := SignedNativeGrantV3{Grant: g, Signer: signer}
	raw, err := nativeGrantV3Payload(s)
	if err != nil {
		return SignedNativeGrantV3{}, err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return s, nil
}

// VerifyNativeGrantV3 checks only structure, time and the exact provided key.
// The caller must independently authorize that key, all exact resource floors
// and every current replica/native prerequisite. This function is not a gate.
func VerifyNativeGrantV3(s SignedNativeGrantV3, key ed25519.PublicKey, at time.Time) error {
	if err := s.Grant.validate(at); err != nil {
		return err
	}
	if !nativeGrantV3Text(s.Signer, 128) || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("explicit native V3 verification key required")
	}
	sig, err := nativeGrantV3Signature(s.Signature)
	if err != nil {
		return err
	}
	raw, err := nativeGrantV3Payload(s)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, raw, sig) {
		return fmt.Errorf("invalid native V3 signature")
	}
	return nil
}

// DecodeNativeGrantV3 rejects unknown/duplicate/case-aliased fields, malformed
// identities and oversized input. It does not verify signer authority or current
// validity; verification and composed admission are separate mandatory steps.
func DecodeNativeGrantV3(raw []byte) (SignedNativeGrantV3, error) {
	var s SignedNativeGrantV3
	if len(raw) == 0 || len(raw) > MaxNativeGrantV3Bytes {
		return s, fmt.Errorf("bounded native V3 grant required")
	}
	if err := strictBootstrapJSON(raw, &s); err != nil {
		return s, err
	}
	if err := s.Grant.validate(s.Grant.IssuedAt); err != nil {
		return s, err
	}
	if !nativeGrantV3Text(s.Signer, 128) {
		return s, fmt.Errorf("native V3 signer required")
	}
	_, err := nativeGrantV3Signature(s.Signature)
	return s, err
}

// NativeGrantV3ID deliberately reuses the exact legacy consumption namespace:
// node/boot/signer/nonce. Version, replica and resource changes cannot create a
// new use of the same consumed capability. An ID is a hash, not authorization.
func NativeGrantV3ID(s SignedNativeGrantV3) string {
	return ID(SignedGrant{Grant: Grant{Binding: Binding{NodeID: s.Grant.Target.NodeID, BootID: s.Grant.Target.BootID}, Nonce: s.Grant.Nonce}, Signer: s.Signer})
}
