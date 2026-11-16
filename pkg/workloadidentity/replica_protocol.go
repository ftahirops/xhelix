package workloadidentity

// Replica protocol messages authenticate independently approved intent only.
// Signature verification does not establish kernel provenance, current ledger
// authority, operation permission, or eligibility for normal-baseline learning.

import (
	"crypto/ed25519"
	"time"
)

const (
	ReplicaProtocolVersion     = 2
	ReplicaLeaseVersion        = 3
	MaxReplicaProtocolBytes    = 64 << 10
	MaxReplicaTrustPolicyBytes = 1 << 20
	MaxReplicaGenerations      = 2
	MaxReplicaCgroups          = 256
	MaxReplicaTrustKeys        = 64
	MaxReplicaTrustFloors      = 1024
	MaxReplicaTrustGenerations = 256
	MaxReplicaTrustCgroups     = 16384
	MaxReplicaMessageLifetime  = 24 * time.Hour
)

type ReplicaPurpose string

const (
	ReplicaPurposeRole       ReplicaPurpose = "role_state"
	ReplicaPurposeGeneration ReplicaPurpose = "generation_approval"
	ReplicaPurposeBinding    ReplicaPurpose = "lifetime_binding"
	ReplicaPurposeMode       ReplicaPurpose = "mode_transition"
	ReplicaPurposeLease      ReplicaPurpose = "replica_lease"
	ReplicaPurposeRoleLease  ReplicaPurpose = "role_lease"
)

type ReplicaTarget struct {
	NodeID string `json:"node_id"`
	BootID string `json:"boot_id"`
	Scope  Scope  `json:"scope"`
}
type ReplicaFence struct {
	StoreInstance    string `json:"store_instance"`
	ExpectedRevision uint64 `json:"expected_revision"`
	ExpectedHash     string `json:"expected_hash"`
}
type ReplicaGenerationRef struct {
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
}
type RoleStateV2 struct {
	Version             int                    `json:"version"`
	Target              ReplicaTarget          `json:"target"`
	RoleEpoch           uint64                 `json:"role_epoch"`
	Sequence            uint64                 `json:"sequence"`
	PreviousHash        string                 `json:"previous_hash"`
	Action              string                 `json:"action"` // allow or revoke; ledger enforces epoch transitions.
	GenerationHighWater uint64                 `json:"generation_high_water"`
	AllowedGenerations  []ReplicaGenerationRef `json:"allowed_generations"`
	OverlapExpiresAt    time.Time              `json:"overlap_expires_at"`
	Fence               ReplicaFence           `json:"fence"`
	IssuedAt            time.Time              `json:"issued_at"`
	ExpiresAt           time.Time              `json:"expires_at"`
}
type SignedRoleStateV2 struct {
	Payload   RoleStateV2 `json:"payload"`
	Signer    string      `json:"signer"`
	Signature string      `json:"signature"`
}
type GenerationApprovalV2 struct {
	Version                int           `json:"version"`
	Target                 ReplicaTarget `json:"target"`
	RoleEpoch              uint64        `json:"role_epoch"`
	Generation             uint64        `json:"generation"`
	DeploymentDigest       string        `json:"deployment_digest"`
	UID                    uint32        `json:"uid"`
	GID                    uint32        `json:"gid"`
	ConfinementFloorDigest string        `json:"confinement_floor_digest"`
	HelperSHA256           string        `json:"helper_sha256"`
	AppSHA256              string        `json:"app_sha256"`
	CgroupIDs              []uint64      `json:"cgroup_ids"`
	IssuedAt               time.Time     `json:"issued_at"`
	ExpiresAt              time.Time     `json:"expires_at"`
}
type SignedGenerationApprovalV2 struct {
	Payload   GenerationApprovalV2 `json:"payload"`
	Signer    string               `json:"signer"`
	Signature string               `json:"signature"`
}
type LifetimeBindingV2 struct {
	Version          int           `json:"version"`
	Target           ReplicaTarget `json:"target"`
	RoleEpoch        uint64        `json:"role_epoch"`
	BindingID        string        `json:"binding_id"`
	Generation       uint64        `json:"generation"`
	GenerationDigest string        `json:"generation_digest"`
	DeploymentDigest string        `json:"deployment_digest"`
	Process          ProcessRef    `json:"process"`
	StartTicks       uint64        `json:"start_ticks"`
	UID              uint32        `json:"uid"`
	GID              uint32        `json:"gid"`
	SessionNonce     string        `json:"session_nonce"`
	Sequence         uint64        `json:"sequence"`
	PreviousHash     string        `json:"previous_hash"`
	Action           string        `json:"action"` // bind sequence 1 or terminal revoke.
	InitialDigest    string        `json:"initial_digest"`
	Fence            ReplicaFence  `json:"fence"`
	IssuedAt         time.Time     `json:"issued_at"`
	ExpiresAt        time.Time     `json:"expires_at"`
}
type SignedLifetimeBindingV2 struct {
	Payload   LifetimeBindingV2 `json:"payload"`
	Signer    string            `json:"signer"`
	Signature string            `json:"signature"`
}
type ReplicaModeTransitionV2 struct {
	Version    int           `json:"version"`
	Target     ReplicaTarget `json:"target"`
	RoleEpoch  uint64        `json:"role_epoch"`
	From       string        `json:"from"`
	To         string        `json:"to"`
	LegacyHash string        `json:"legacy_hash"`
	Fence      ReplicaFence  `json:"fence"`
	IssuedAt   time.Time     `json:"issued_at"`
	ExpiresAt  time.Time     `json:"expires_at"`
}
type SignedReplicaModeTransitionV2 struct {
	Payload   ReplicaModeTransitionV2 `json:"payload"`
	Signer    string                  `json:"signer"`
	Signature string                  `json:"signature"`
}
type ReplicaAuthorizationLeaseV3 struct {
	Version           int           `json:"version"`
	Target            ReplicaTarget `json:"target"`
	RoleEpoch         uint64        `json:"role_epoch"`
	BindingID         string        `json:"binding_id"`
	Generation        uint64        `json:"generation"`
	GenerationDigest  string        `json:"generation_digest"`
	LifetimeDigest    string        `json:"lifetime_digest"`
	OriginDigest      string        `json:"origin_digest"`
	Process           ProcessRef    `json:"process"`
	SessionNonce      string        `json:"session_nonce"`
	LeaseSequence     uint64        `json:"lease_sequence"`
	PreviousLeaseHash string        `json:"previous_lease_hash"`
	Fence             ReplicaFence  `json:"fence"`
	IssuedAt          time.Time     `json:"issued_at"`
	NotBefore         time.Time     `json:"not_before"`
	ExpiresAt         time.Time     `json:"expires_at"`
}
type SignedReplicaAuthorizationLeaseV3 struct {
	Payload   ReplicaAuthorizationLeaseV3 `json:"payload"`
	Signer    string                      `json:"signer"`
	Signature string                      `json:"signature"`
}
type RoleAuthorizationLeaseV2 struct {
	Version             int                    `json:"version"`
	Target              ReplicaTarget          `json:"target"`
	RoleEpoch           uint64                 `json:"role_epoch"`
	RoleStateHash       string                 `json:"role_state_hash"`
	RoleStateSequence   uint64                 `json:"role_state_sequence"`
	GenerationHighWater uint64                 `json:"generation_high_water"`
	AllowedGenerations  []ReplicaGenerationRef `json:"allowed_generations"`
	LeaseSequence       uint64                 `json:"lease_sequence"`
	PreviousLeaseHash   string                 `json:"previous_lease_hash"`
	Fence               ReplicaFence           `json:"fence"`
	IssuedAt            time.Time              `json:"issued_at"`
	NotBefore           time.Time              `json:"not_before"`
	ExpiresAt           time.Time              `json:"expires_at"`
}
type SignedRoleAuthorizationLeaseV2 struct {
	Payload   RoleAuthorizationLeaseV2 `json:"payload"`
	Signer    string                   `json:"signer"`
	Signature string                   `json:"signature"`
}

// All trust dimensions are exact. An absent generation, purpose or cgroup
// delegation denies; empty fields never mean wildcard authority.
type ReplicaGenerationFloor struct {
	Generation             uint64   `json:"generation"`
	GenerationDigest       string   `json:"generation_digest"`
	DeploymentDigest       string   `json:"deployment_digest"`
	UID                    uint32   `json:"uid"`
	GID                    uint32   `json:"gid"`
	ConfinementFloorDigest string   `json:"confinement_floor_digest"`
	HelperSHA256           string   `json:"helper_sha256"`
	AppSHA256              string   `json:"app_sha256"`
	CgroupIDs              []uint64 `json:"cgroup_ids"`
}
type ReplicaTrustFloor struct {
	Target      ReplicaTarget            `json:"target"`
	RoleEpoch   uint64                   `json:"role_epoch"`
	Generations []ReplicaGenerationFloor `json:"generations"`
}
type ReplicaTrustGrant struct {
	PublicKey   ed25519.PublicKey   `json:"public_key"`
	Purposes    []ReplicaPurpose    `json:"purposes"`
	Floors      []ReplicaTrustFloor `json:"floors"`
	MaxValidity time.Duration       `json:"max_validity"`
	NotBefore   time.Time           `json:"not_before"`
	NotAfter    time.Time           `json:"not_after"`
	RetiredAt   time.Time           `json:"retired_at"`
}
type ReplicaTrustPolicy struct {
	Version int                          `json:"version"`
	Keys    map[string]ReplicaTrustGrant `json:"keys"`
}
