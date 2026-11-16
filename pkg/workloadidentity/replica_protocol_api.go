package workloadidentity

import (
	"crypto/ed25519"
	"time"
)

// SignRoleStateV2 signs intent only; it does not establish current ledger or kernel authority.
func SignRoleStateV2(p RoleStateV2, signer string, key ed25519.PrivateKey) (SignedRoleStateV2, error) {
	s := SignedRoleStateV2{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeRole, p, signer, key)
	if err != nil {
		return SignedRoleStateV2{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedRoleStateV2{}, err
	}
	return DecodeRoleStateV2(raw)
}
func HashRoleStateV2(s SignedRoleStateV2) string {
	return replicaProtocolHash(ReplicaPurposeRole, s.Payload, s.Signer)
}
func VerifyRoleStateV2(s SignedRoleStateV2, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeRole, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeRoleStateV2 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeRoleStateV2(raw []byte) (SignedRoleStateV2, error) {
	var s SignedRoleStateV2
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}

// SignGenerationApprovalV2 signs intent only; it does not establish current ledger or kernel authority.
func SignGenerationApprovalV2(p GenerationApprovalV2, signer string, key ed25519.PrivateKey) (SignedGenerationApprovalV2, error) {
	s := SignedGenerationApprovalV2{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeGeneration, p, signer, key)
	if err != nil {
		return SignedGenerationApprovalV2{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedGenerationApprovalV2{}, err
	}
	return DecodeGenerationApprovalV2(raw)
}
func HashGenerationApprovalV2(s SignedGenerationApprovalV2) string {
	return replicaProtocolHash(ReplicaPurposeGeneration, s.Payload, s.Signer)
}
func VerifyGenerationApprovalV2(s SignedGenerationApprovalV2, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeGeneration, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeGenerationApprovalV2 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeGenerationApprovalV2(raw []byte) (SignedGenerationApprovalV2, error) {
	var s SignedGenerationApprovalV2
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}

// SignLifetimeBindingV2 signs intent only; it does not establish current ledger or kernel authority.
func SignLifetimeBindingV2(p LifetimeBindingV2, signer string, key ed25519.PrivateKey) (SignedLifetimeBindingV2, error) {
	s := SignedLifetimeBindingV2{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeBinding, p, signer, key)
	if err != nil {
		return SignedLifetimeBindingV2{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedLifetimeBindingV2{}, err
	}
	return DecodeLifetimeBindingV2(raw)
}
func HashLifetimeBindingV2(s SignedLifetimeBindingV2) string {
	return replicaProtocolHash(ReplicaPurposeBinding, s.Payload, s.Signer)
}
func VerifyLifetimeBindingV2(s SignedLifetimeBindingV2, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeBinding, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeLifetimeBindingV2 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeLifetimeBindingV2(raw []byte) (SignedLifetimeBindingV2, error) {
	var s SignedLifetimeBindingV2
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}

// SignReplicaModeTransitionV2 signs intent only; it does not establish current ledger or kernel authority.
func SignReplicaModeTransitionV2(p ReplicaModeTransitionV2, signer string, key ed25519.PrivateKey) (SignedReplicaModeTransitionV2, error) {
	s := SignedReplicaModeTransitionV2{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeMode, p, signer, key)
	if err != nil {
		return SignedReplicaModeTransitionV2{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedReplicaModeTransitionV2{}, err
	}
	return DecodeReplicaModeTransitionV2(raw)
}
func HashReplicaModeTransitionV2(s SignedReplicaModeTransitionV2) string {
	return replicaProtocolHash(ReplicaPurposeMode, s.Payload, s.Signer)
}
func VerifyReplicaModeTransitionV2(s SignedReplicaModeTransitionV2, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeMode, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeReplicaModeTransitionV2 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeReplicaModeTransitionV2(raw []byte) (SignedReplicaModeTransitionV2, error) {
	var s SignedReplicaModeTransitionV2
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}

// SignReplicaAuthorizationLeaseV3 signs intent only; it does not establish current ledger or kernel authority.
func SignReplicaAuthorizationLeaseV3(p ReplicaAuthorizationLeaseV3, signer string, key ed25519.PrivateKey) (SignedReplicaAuthorizationLeaseV3, error) {
	s := SignedReplicaAuthorizationLeaseV3{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeLease, p, signer, key)
	if err != nil {
		return SignedReplicaAuthorizationLeaseV3{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedReplicaAuthorizationLeaseV3{}, err
	}
	return DecodeReplicaAuthorizationLeaseV3(raw)
}
func HashReplicaAuthorizationLeaseV3(s SignedReplicaAuthorizationLeaseV3) string {
	return replicaProtocolHash(ReplicaPurposeLease, s.Payload, s.Signer)
}
func VerifyReplicaAuthorizationLeaseV3(s SignedReplicaAuthorizationLeaseV3, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeLease, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeReplicaAuthorizationLeaseV3 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeReplicaAuthorizationLeaseV3(raw []byte) (SignedReplicaAuthorizationLeaseV3, error) {
	var s SignedReplicaAuthorizationLeaseV3
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}

// SignRoleAuthorizationLeaseV2 signs intent only; it does not establish current ledger or kernel authority.
func SignRoleAuthorizationLeaseV2(p RoleAuthorizationLeaseV2, signer string, key ed25519.PrivateKey) (SignedRoleAuthorizationLeaseV2, error) {
	s := SignedRoleAuthorizationLeaseV2{Payload: p, Signer: signer}
	signature, err := replicaProtocolSign(ReplicaPurposeRoleLease, p, signer, key)
	if err != nil {
		return SignedRoleAuthorizationLeaseV2{}, err
	}
	s.Signature = signature
	// Clone slices so mutating caller-owned input cannot change the returned message.
	raw, err := replicaProtocolMarshalSigned(s)
	if err != nil {
		return SignedRoleAuthorizationLeaseV2{}, err
	}
	return DecodeRoleAuthorizationLeaseV2(raw)
}
func HashRoleAuthorizationLeaseV2(s SignedRoleAuthorizationLeaseV2) string {
	return replicaProtocolHash(ReplicaPurposeRoleLease, s.Payload, s.Signer)
}
func VerifyRoleAuthorizationLeaseV2(s SignedRoleAuthorizationLeaseV2, p ReplicaTrustPolicy, at time.Time) error {
	return replicaProtocolVerify(ReplicaPurposeRoleLease, s.Payload, s.Signer, s.Signature, p, at)
}

// DecodeRoleAuthorizationLeaseV2 validates bounded unambiguous syntax and shape, not signature authority.
func DecodeRoleAuthorizationLeaseV2(raw []byte) (SignedRoleAuthorizationLeaseV2, error) {
	var s SignedRoleAuthorizationLeaseV2
	if err := replicaProtocolDecode(raw, &s); err != nil {
		return s, err
	}
	return s, replicaProtocolDecoded(s.Payload, s.Signer, s.Signature)
}
