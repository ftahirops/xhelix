package cagepolicy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// Phase P5 additions to the gate report: the evidence the shadow soak
// produced and the daemon's attestation of it.
//
// HONEST LIMIT of the attestation: it proves only that THIS daemon (the
// holder of the attestation key) computed the report from its own shadow
// record. It does not prove the shadow saw everything, and root on the host
// can read the key and forge a report. Detection of such a forgery is a
// follow-up (mirror the shadow record / report hash into the chain mirror).

// GateAttestation values of GateReport.Attestation.
const (
	AttestationHashOnly = "daemon-hash-only" // test fixtures only
	AttestationEd25519  = "daemon-ed25519"
)

// GateAttest is the daemon's signature over a gate report's Hash.
type GateAttest struct {
	Alg   string `json:"alg"`    // "ed25519"
	KeyID string `json:"key_id"` // first 16 hex of sha256(pub)
	Pub   string `json:"pub"`    // hex ed25519 public key
	Sig   string `json:"sig"`    // hex signature over attestMessage(Hash)
}

// ShadowBlock is one distinct behaviour the shadow evaluation would have
// blocked (or did, as an owner-rejected item).
type ShadowBlock struct {
	Kind   string    `json:"kind"`
	Key    string    `json:"key"` // same canonical key forms as the review items / cagepolicy.Compile
	Proto  string    `json:"proto,omitempty"`
	Marker string    `json:"marker,omitempty"` // explicit_deny (expected) | learn_block (deferred: NOT expected) | "" (unlisted)
	Count  uint64    `json:"count"`
	First  time.Time `json:"first_seen"`
	Last   time.Time `json:"last_seen"`
}

// ShadowLoss totals sensor loss over the windows of the soak run.
type ShadowLoss struct {
	HighPriority    uint64 `json:"high_priority_drops"`
	Decode          uint64 `json:"decode_drops"`
	ForkRateLimited uint64 `json:"fork_rate_limited"`
	LowShed         uint64 `json:"low_priority_shed"`
	FloodAlarms     uint64 `json:"flood_alarms"`
	ArgvUnavailable uint64 `json:"spawn_argv_unavailable"` // informational: policy evaluation does not use argv
}

// ShadowEvidence is what the shadow record says, bound into the report hash.
type ShadowEvidence struct {
	RecordID   string `json:"record_id"`
	RecordHead string `json:"record_head"` // hash of the last shadow window (chain head)
	AuditHead  string `json:"audit_head"`  // hash of the last shadow audit-log entry

	WindowsTotal      int `json:"windows_total"`
	WindowsComplete   int `json:"windows_complete"`
	WindowsDegraded   int `json:"windows_degraded"`
	WindowsIncomplete int `json:"windows_incomplete"`
	RunWindows        int `json:"run_windows"` // consecutive complete windows ending at the latest one
	ActiveDays        int `json:"active_days"` // distinct UTC days of the run with traffic for the unit

	Loss ShadowLoss `json:"loss"`

	Evaluated        map[string]uint64 `json:"evaluated"` // events evaluated by kind
	Allowed          uint64            `json:"allowed"`
	AmbiguousProto   uint64            `json:"ambiguous_proto_allowed"` // NOT included in Allowed since gate schema 2 (legacy reports included it)
	ExpectedBlocks   uint64            `json:"expected_blocks"`         // matched an explicit_deny item
	UnexpectedBlocks uint64            `json:"unexpected_blocks"`       // anything else not allowed (default deny)
	Unattributed     uint64            `json:"unattributed"`            // never counted as allowed or blocked
	ChildExecs       uint64            `json:"child_exec_not_evaluated"`

	Expected            []ShadowBlock `json:"expected,omitempty"`
	Unexpected          []ShadowBlock `json:"unexpected,omitempty"`
	UnexpectedTruncated bool          `json:"unexpected_truncated,omitempty"`
	CannotShadow        []string      `json:"cannot_shadow,omitempty"`
	Notes               []string      `json:"notes,omitempty"`
	// MinEventsPerActiveDay is the liveness threshold the report was
	// computed with (F4): a day counts as active only with at least this
	// many evaluated events.
	MinEventsPerActiveDay int `json:"min_events_per_active_day,omitempty"`
}

func attestMessage(hash string) []byte {
	return append([]byte("xhelix.cage.gate.attest.v1\x00"), hash...)
}

// GateKeyID is the short id of an attestation public key.
func GateKeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// GateSigner is the daemon attestation key behind an interface so tests
// inject a temporary key and production can later swap a hardware-backed one.
type GateSigner interface {
	Public() ed25519.PublicKey
	Sign(msg []byte) ([]byte, error)
}

// KeySigner is the in-memory GateSigner.
type KeySigner struct{ Priv ed25519.PrivateKey }

// Public returns the public key.
func (k KeySigner) Public() ed25519.PublicKey { return k.Priv.Public().(ed25519.PublicKey) }

// Sign signs msg.
func (k KeySigner) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(k.Priv, msg), nil }

// AttestGate seals g and signs its hash. The report must not be modified
// afterwards (any change breaks Hash and the signature).
func AttestGate(g *GateReport, s GateSigner) error {
	if s == nil || len(s.Public()) != ed25519.PublicKeySize {
		return fmt.Errorf("no gate attestation key")
	}
	g.Attestation = AttestationEd25519
	g.Attest = nil
	g.Seal()
	sig, err := s.Sign(attestMessage(g.Hash))
	if err != nil {
		return err
	}
	pub := s.Public()
	g.Attest = &GateAttest{Alg: "ed25519", KeyID: GateKeyID(pub), Pub: hex.EncodeToString(pub), Sig: hex.EncodeToString(sig)}
	return nil
}

// VerifyGateAttest checks a report's attestation against the trusted public
// key (never against the key the report carries: that would prove nothing)
// and, when machine is not empty, its machine binding. A report without a
// valid daemon attestation (including every fixture-format report) fails.
func VerifyGateAttest(g GateReport, trusted ed25519.PublicKey, machine string) error {
	if len(trusted) != ed25519.PublicKeySize {
		return fmt.Errorf("no trusted gate attestation key")
	}
	if g.Attestation != AttestationEd25519 || g.Attest == nil || g.Attest.Alg != "ed25519" {
		return fmt.Errorf("gate report is not attested by the daemon (attestation %q)", review.CleanText(g.Attestation, 24))
	}
	if g.Hash == "" || g.Hash != g.ComputeHash() {
		return fmt.Errorf("gate report hash mismatch")
	}
	if g.Shadow == nil {
		return fmt.Errorf("gate report carries no shadow evidence")
	}
	pub, err := hex.DecodeString(g.Attest.Pub)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.PublicKey(pub).Equal(trusted) {
		return fmt.Errorf("gate report is signed by a key that is not the trusted attestation key")
	}
	sig, err := hex.DecodeString(g.Attest.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(trusted, attestMessage(g.Hash), sig) {
		return fmt.Errorf("gate report attestation signature does not verify")
	}
	if g.Attest.KeyID != GateKeyID(trusted) {
		return fmt.Errorf("gate report key id mismatch")
	}
	if machine != "" && g.MachineID != machine {
		return fmt.Errorf("gate report is bound to a different machine")
	}
	return nil
}

// GateAttestVerifier returns a function usable as Config.GateAttest /
// VerifyCtx.GateAttest for one trusted key and machine.
func GateAttestVerifier(trusted ed25519.PublicKey, machine string) func(GateReport) error {
	return func(g GateReport) error { return VerifyGateAttest(g, trusted, machine) }
}

// BehaviourOf exposes the normalised behaviour identity of an item key (the
// same function the compiler uses for deny-wins): two keys with the same
// (class, id[, peer]) describe the same behaviour however they are spelled.
func BehaviourOf(key string) (class, id, peer string) {
	b := behaviourOf(key)
	return b.class, b.id, b.peer
}
