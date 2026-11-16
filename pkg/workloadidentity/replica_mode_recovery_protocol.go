package workloadidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"
)

const ReplicaPurposeModeRecovery ReplicaPurpose = "mode_recovery"
const MaxReplicaModeRecoveryLifetime = 15 * time.Minute
const replicaModeRecoveryDomain = "xhelix.workload.mode_recovery.v2\x00"

// ReplicaModeRecoveryV2 independently reviews a fresh ledger CAS for one exact
// pending legacy withdrawal. It cannot alter that withdrawal or itself activate
// identity mode, import a lifetime, grant access, or authorize baseline learning.
// The actual registry/ledger coordinator must compare every bound fact while
// retaining both owners' locks and reject recovery after any migration commit.
type ReplicaModeRecoveryV2 struct {
	Version               int           `json:"version"`
	Target                ReplicaTarget `json:"target"`
	RoleEpoch             uint64        `json:"role_epoch"`
	PriorTransitionDigest string        `json:"prior_transition_digest"`
	LegacyHash            string        `json:"legacy_hash"`
	WithdrawalDigest      string        `json:"withdrawal_digest"`
	Fence                 ReplicaFence  `json:"fence"`
	IssuedAt              time.Time     `json:"issued_at"`
	ExpiresAt             time.Time     `json:"expires_at"`
}
type SignedReplicaModeRecoveryV2 struct {
	Payload   ReplicaModeRecoveryV2 `json:"payload"`
	Signer    string                `json:"signer"`
	Signature string                `json:"signature"`
}

func boundedRecoveryTarget(t ReplicaTarget) bool {
	// Bound first, before legacy Scope.validate scans whitespace on strings
	// supplied by typed callers. The JSON path has its separate byte budget.
	return len(t.NodeID) <= 128 && len(t.Scope.Organization) <= 256 && len(t.Scope.Tenant) <= 256 && len(t.Scope.Application) <= 256 && len(t.Scope.Role) <= 128 && replicaProtocolTarget(t)
}
func validateReplicaModeRecoveryV2(p ReplicaModeRecoveryV2, at time.Time) error {
	if p.Version != 2 || !boundedRecoveryTarget(p.Target) || p.RoleEpoch == 0 || !replicaProtocolHex(p.PriorTransitionDigest) || !replicaProtocolHex(p.LegacyHash) || !replicaProtocolHex(p.WithdrawalDigest) || !replicaProtocolFence(p.Fence) || !replicaProtocolTime(p.IssuedAt, p.ExpiresAt, at) || p.ExpiresAt.Sub(p.IssuedAt) > MaxReplicaModeRecoveryLifetime {
		return fmt.Errorf("exact bounded current pending-mode recovery required")
	}
	return nil
}
func replicaModeRecoveryPayload(p ReplicaModeRecoveryV2, signer string) ([]byte, error) {
	if !replicaProtocolText(signer, 128) {
		return nil, fmt.Errorf("explicit recovery signer required")
	}
	raw, e := replicaProtocolMarshalSigned(SignedReplicaModeRecoveryV2{Payload: p, Signer: signer})
	if e != nil {
		return nil, e
	}
	return append([]byte(replicaModeRecoveryDomain), raw...), nil
}

// ReplicaModeTransitionEnvelopeDigestV2 binds the full canonical signed Mode,
// including its canonical signature. It checks historical message shape only;
// the actual coordinator must authenticate the retained Mode at acceptance.
// Expiry/retirement today must not erase an already authenticated withdrawal.
func ReplicaModeTransitionEnvelopeDigestV2(s SignedReplicaModeTransitionV2) (string, error) {
	if !boundedRecoveryTarget(s.Payload.Target) || len(s.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return "", fmt.Errorf("bounded prior Mode signature required")
	}
	if e := replicaProtocolDecoded(s.Payload, s.Signer, s.Signature); e != nil {
		return "", e
	}
	raw, e := replicaProtocolMarshalSigned(s)
	if e != nil {
		return "", e
	}
	canonical, e := DecodeReplicaModeTransitionV2(raw)
	if e != nil {
		return "", e
	}
	raw, e = json.Marshal(canonical)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(append([]byte("xhelix.workload.mode_transition-envelope-digest.v2\x00"), raw...))
	return hex.EncodeToString(h[:]), nil
}

func SignReplicaModeRecoveryV2(p ReplicaModeRecoveryV2, signer string, key ed25519.PrivateKey) (SignedReplicaModeRecoveryV2, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedReplicaModeRecoveryV2{}, fmt.Errorf("explicit independent recovery key required")
	}
	if e := validateReplicaModeRecoveryV2(p, p.IssuedAt); e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	raw, e := replicaModeRecoveryPayload(p, signer)
	if e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	s := SignedReplicaModeRecoveryV2{Payload: p, Signer: signer, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))}
	encoded, e := replicaProtocolMarshalSigned(s)
	if e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	return DecodeReplicaModeRecoveryV2(encoded)
}
func DecodeReplicaModeRecoveryV2(raw []byte) (SignedReplicaModeRecoveryV2, error) {
	var s SignedReplicaModeRecoveryV2
	if len(raw) == 0 || len(raw) > MaxReplicaProtocolBytes || !utf8.Valid(raw) {
		return s, fmt.Errorf("bounded UTF-8 recovery JSON required")
	}
	if e := replicaProtocolDecode(raw, &s); e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	if !replicaProtocolText(s.Signer, 128) {
		return SignedReplicaModeRecoveryV2{}, fmt.Errorf("recovery signer required")
	}
	if len(s.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return SignedReplicaModeRecoveryV2{}, fmt.Errorf("bounded recovery signature required")
	}
	if _, e := replicaProtocolSignature(s.Signature); e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	if e := validateReplicaModeRecoveryV2(s.Payload, s.Payload.IssuedAt); e != nil {
		return SignedReplicaModeRecoveryV2{}, e
	}
	return s, nil
}
func HashReplicaModeRecoveryV2(s SignedReplicaModeRecoveryV2) string {
	if e := validateReplicaModeRecoveryV2(s.Payload, s.Payload.IssuedAt); e != nil {
		return ""
	}
	raw, e := replicaModeRecoveryPayload(s.Payload, s.Signer)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// VerifyReplicaModeRecoveryV2 authenticates current exact local delegation and
// the independent recovery signature, never the truth of a supplied head/hash.
// First durable append must verify at its actual time as well as at retained
// registry acceptance time; historical replay uses those original timestamps.
func VerifyReplicaModeRecoveryV2(s SignedReplicaModeRecoveryV2, p ReplicaTrustPolicy, at time.Time) error {
	if len(s.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return fmt.Errorf("bounded recovery signature required")
	}
	if e := validateReplicaModeRecoveryV2(s.Payload, at); e != nil {
		return e
	}
	if e := ReplicaAuthorityCurrent(p, s.Signer, ReplicaPurposeModeRecovery, s.Payload.Target, s.Payload.RoleEpoch, "", at); e != nil {
		return e
	}
	g := p.Keys[s.Signer]
	if s.Payload.ExpiresAt.Sub(s.Payload.IssuedAt) > g.MaxValidity || s.Payload.IssuedAt.Before(g.NotBefore) {
		return fmt.Errorf("recovery exceeds delegated signing lifetime")
	}
	sig, e := replicaProtocolSignature(s.Signature)
	if e != nil {
		return e
	}
	raw, e := replicaModeRecoveryPayload(s.Payload, s.Signer)
	if e != nil {
		return e
	}
	if !ed25519.Verify(g.PublicKey, raw, sig) {
		return fmt.Errorf("independent recovery signature invalid")
	}
	return nil
}
