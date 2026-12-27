// Package cagepolicy is Phase P4 of the learn -> review -> policy line: it
// compiles a signed, verified REVIEW CANDIDATE (pkg/review, P3) into an
// immutable, versioned, hash-chained cage POLICY, and records a SEPARATE
// signed ACTIVATION that makes one policy version live.
//
// Owner decision (binding): the signed review candidate IS the owner's
// approval of CONTENT. Compilation is a pure, deterministic function of that
// candidate; it adds nothing and widens nothing. Making a version live is a
// second, separate act (an Ed25519-signed activation record) that needs a
// daemon-attested shadow-gate report (P5, pkg/shadowgate; without one the gate refuses).
//
// NOTHING here touches the kernel, cgroups, BPF, /etc or any service unit.
// The package only reads candidates and writes policy / activation files
// under its own directory. P6 will consume Active() and Policy.EgressEndpoints.
//
// Honest limits are listed in docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND
// section 8.20. In short: this is the DETECTION/AUDIT side of policy
// lifecycle (tamper is detected by hashes, recompilation and signatures);
// PREVENTION only starts when P6 enforces an active policy in the kernel.
package cagepolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

const (
	// PolicyFormat identifies a compiled policy document.
	PolicyFormat = "xhelix.cage.policy"
	// FormatVersion is the on-disk document version.
	FormatVersion = 1
	// CompilerVersion names the compile function; a policy records it and is
	// verified by re-running exactly that compiler.
	CompilerVersion = "cagepolicy.compile.v2"

	// MaxEntries bounds the number of items a policy may carry (equal to the
	// review's per-review item cap).
	MaxEntries = review.MaxItemsPerReview
	// MaxPolicyBytes bounds a stored or verified policy file. It is chosen so
	// that the COMPACT policy.show / policy.active reply of a maximal policy
	// (never larger than its indented file plus a few KiB of envelope) stays
	// well under localapi.ContextResponseLimit (8 MiB); a test in cmd/xhelix
	// keeps the two in step.
	MaxPolicyBytes = 6 << 20
	// MaxReasonBytes bounds an activation reason.
	MaxReasonBytes = 512
)

// Marker values for items that are NOT allowed.
const (
	MarkerExplicitDeny = "explicit_deny" // owner rejected the item
	MarkerLearnBlock   = "learn_block"   // owner deferred: denied, re-proposed by a later review
)

// Source binds a policy to the exact signed candidate it was compiled from.
type Source struct {
	CandidateHash string    `json:"candidate_hash"`
	Revision      int       `json:"candidate_revision"`
	Signer        string    `json:"candidate_signer"`
	MachineID     string    `json:"machine_id"`
	ReviewID      string    `json:"review_id"`
	PreparedAt    time.Time `json:"candidate_prepared_at"`
}

// Basis records WHY an entry is allowed: the item, its tier, how the owner
// accepted it and the owner's written reason. WARN and NEUTRAL entries are
// allowed only because the owner explicitly ticked them; this is the audit
// trail for that.
type Basis struct {
	ItemID       string        `json:"item_id"`
	Key          string        `json:"key"`
	Tier         tier.Tier     `json:"tier"`
	Mode         review.Mode   `json:"mode"`
	Reason       string        `json:"owner_reason,omitempty"`
	DecidedBy    string        `json:"decided_by"`
	OwnerAdded   bool          `json:"owner_added,omitempty"`
	EvidenceHash string        `json:"evidence_hash"`
	TierReasons  []tier.Reason `json:"tier_reasons,omitempty"`
}

// EgressAllow is one exact outbound tuple: exactly what egressguard's
// Endpoint can enforce (a host IP, TCP/UDP, a port). Names and SNIs are
// display annotations only and never widen the tuple.
type EgressAllow struct {
	IP    string   `json:"dst_ip"`
	Port  uint16   `json:"port"`
	Proto string   `json:"proto"`
	Names []string `json:"names,omitempty"`
	SNIs  []string `json:"snis,omitempty"`
	Basis []Basis  `json:"basis"`
	// Waiver, when set, is the owner's signed statement that this outbound
	// entry may legitimately go unexercised during the shadow soak. It relaxes
	// ONLY the gate's "must be exercised" requirement (see ExerciseWaiver).
	Waiver *ExerciseWaiver `json:"exercise_waiver,omitempty"`
}

// NamedAllow is an owner-added egress item keyed by a HOSTNAME (exact name,
// port, protocol). It is the SIGNED hostname allow list of a workload: part of
// the signed review candidate, hashed, shown in the review diff (kind
// "egress_named") and activated like every other egress entry. A name has no
// kernel tuple, so it contributes NOTHING to EgressEndpoints. It takes effect
// only through pkg/cagedns (daemon option cage.dns_refresh, default off),
// which resolves exactly these names and applies the validated addresses via
// the atomic allow-set replacement. The JSON key keeps its original name
// ("egress_named_not_enforceable") because renaming it would change the hash of
// every existing policy.
type NamedAllow struct {
	Name   string          `json:"name"`
	Port   uint16          `json:"port"`
	Proto  string          `json:"proto"`
	Basis  []Basis         `json:"basis"`
	Waiver *ExerciseWaiver `json:"exercise_waiver,omitempty"`
}

// ExecAllow allows spawning one binary identified by path AND sha256.
type ExecAllow struct {
	Path   string  `json:"path"`
	SHA256 string  `json:"sha256"`
	Basis  []Basis `json:"basis"`
}

// ListenAllow allows binding / accepting on one port and protocol. An
// inbound item learned for one peer class (loopback, lan, internet, ...)
// carries that class and is NEVER merged with another class or with the
// peer-less form; PeerClass "" means any peer. The P6 consumer can enforce
// only the peer-less form today (see ListenEndpoints).
type ListenAllow struct {
	Proto     string  `json:"proto"`
	Port      uint16  `json:"port"`
	PeerClass string  `json:"peer_class,omitempty"`
	Basis     []Basis `json:"basis"`
}

// FileAllow allows one file operation on a path or a path class (a class is
// writable but never executable; classes are resolved by the enforcer).
type FileAllow struct {
	Path  string  `json:"path,omitempty"`
	Class string  `json:"class,omitempty"`
	Op    string  `json:"op"` // read | write | any
	Basis []Basis `json:"basis"`
}

// RecordAllow is an accepted item of a kind with no enforcement hook yet
// (db, secret): recorded for audit; it enforces nothing in v1.
type RecordAllow struct {
	Kind  tier.Kind `json:"kind"`
	Key   string    `json:"key"`
	Basis []Basis   `json:"basis"`
}

// Unmapped is an ACCEPTED item that could not be expressed as an exact,
// enforceable entry (for example a learned egress with no protocol). It is
// NOT allowed: default deny stays. It is listed so the owner sees it.
type Unmapped struct {
	ItemID string    `json:"item_id"`
	Kind   tier.Kind `json:"kind"`
	Key    string    `json:"key"`
	Tier   tier.Tier `json:"tier"`
	Why    string    `json:"why"`
}

// Denied is an item that is not allowed, with its marker.
type Denied struct {
	ItemID    string    `json:"item_id"`
	Kind      tier.Kind `json:"kind"`
	Key       string    `json:"key"`
	Tier      tier.Tier `json:"tier"`
	Marker    string    `json:"marker"`
	Reason    string    `json:"owner_reason,omitempty"`
	DecidedBy string    `json:"decided_by"`
}

// Defaults are the policy-wide defaults. Fixed: default deny is the engine's
// behaviour for everything not listed.
type Defaults struct {
	Egress string `json:"egress"`
	Exec   string `json:"exec"`
	Listen string `json:"listen"`
}

// Policy is one immutable compiled version. Hash covers every field except
// Hash itself; there is no signature: the content is approved by the signed
// source candidate and a policy is verified by RECOMPILING that candidate.
type Policy struct {
	Format        string `json:"format"`
	FormatVersion int    `json:"format_version"`
	PolicyVersion int    `json:"policy_version"`
	Unit          string `json:"unit"`
	SHA256        string `json:"sha256"`
	Rubric        string `json:"rubric"`
	Source        Source `json:"source"`

	Defaults Defaults `json:"defaults"`

	Egress      []EgressAllow `json:"egress_allow"`
	EgressNamed []NamedAllow  `json:"egress_named_not_enforceable"`
	Exec        []ExecAllow   `json:"exec_allow"`
	Listen      []ListenAllow `json:"listen_allow"`
	Files       []FileAllow   `json:"file_allow"`
	Records     []RecordAllow `json:"record_only"`

	Unmapped           []Unmapped `json:"accepted_but_unmapped_not_allowed"`
	NotAllowed         []Denied   `json:"not_allowed"`
	DeferredNotAllowed []Denied   `json:"deferred_not_allowed"`

	CandidateCounts map[string]int `json:"candidate_counts"`
	AllowedByTier   map[string]int `json:"allowed_by_tier"`
	AllowedByKind   map[string]int `json:"allowed_by_kind"`

	CompilerVersion string    `json:"compiler_version"`
	CreatedAt       time.Time `json:"created_at"` // carried from the candidate (prepared_at)
	PreviousHash    string    `json:"previous_hash,omitempty"`

	Hash string `json:"hash"`
}

func (p Policy) canonical() ([]byte, error) {
	p.Hash = ""
	return json.Marshal(p)
}

// ComputeHash is the policy hash ("" when it cannot be encoded).
func (p Policy) ComputeHash() string {
	raw, err := p.canonical()
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("xhelix.cage.policy.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// VerifyHash checks structure and hash.
func (p Policy) VerifyHash() error {
	if p.Format != PolicyFormat || p.FormatVersion != FormatVersion {
		return fmt.Errorf("not a v%d %s document", FormatVersion, PolicyFormat)
	}
	if p.Hash == "" || p.Hash != p.ComputeHash() {
		return fmt.Errorf("policy hash mismatch (modified)")
	}
	return nil
}

// Encode returns the canonical bytes stored on disk (indented, trailing
// newline). Encoding is deterministic: struct order, sorted map keys.
func (p Policy) Encode() ([]byte, error) {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy exceeds %d bytes", MaxPolicyBytes)
	}
	return append(raw, '\n'), nil
}

// ParsePolicy decodes a policy strictly and boundedly: duplicate or
// case-variant keys, unknown fields, trailing data and any document that is
// not exactly what Encode writes are refused.
func ParsePolicy(r io.Reader) (Policy, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxPolicyBytes+1))
	if err != nil {
		return Policy{}, err
	}
	if len(raw) > MaxPolicyBytes {
		return Policy{}, fmt.Errorf("policy exceeds %d bytes", MaxPolicyBytes)
	}
	if err := review.RejectDuplicateKeys(raw); err != nil {
		return Policy{}, fmt.Errorf("policy decode: %w", err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Policy{}, fmt.Errorf("trailing data after policy")
	}
	enc, err := json.Marshal(p)
	if err != nil {
		return Policy{}, fmt.Errorf("policy re-encode: %w", err)
	}
	var a, b any
	if json.Unmarshal(raw, &a) != nil || json.Unmarshal(enc, &b) != nil || !reflect.DeepEqual(a, b) {
		return Policy{}, fmt.Errorf("policy is not in canonical form (case-variant, missing or altered keys)")
	}
	return p, nil
}

// EntryCount is the number of allow entries the kernel cage can act on
// (egress, exec, listen, file). Named (domain) egress entries and
// record-only entries allow NOTHING today and are not counted; see
// NamedNotEnforced and RecordOnly.
func (p Policy) EntryCount() int {
	return len(p.Egress) + len(p.Exec) + len(p.Listen) + len(p.Files)
}

// NamedNotEnforced is the number of signed hostname allows. They have no
// kernel tuple: they allow nothing by themselves and only take effect when
// pkg/cagedns resolves them (cage.dns_refresh).
func (p Policy) NamedNotEnforced() int { return len(p.EgressNamed) }

// RecordOnly is the number of accepted db/secret items (audit only).
func (p Policy) RecordOnly() int { return len(p.Records) }

// ListenEndpoints returns the listen entries a consumer can enforce
// faithfully today (any-peer entries) and the number of peer-scoped entries
// it cannot: those must NOT be loaded as a port allow (that would widen
// them to every peer) and are reported, never silently dropped.
func (p Policy) ListenEndpoints() (enforceable []ListenAllow, peerScopedNotEnforced int) {
	for _, l := range p.Listen {
		if l.PeerClass == "" {
			enforceable = append(enforceable, l)
		} else {
			peerScopedNotEnforced++
		}
	}
	return enforceable, peerScopedNotEnforced
}

// EgressEndpoints is the exact kernel allow list P6 loads: one
// egressguard.Endpoint per (host IP, protocol, port). Names, SNIs and named
// (domain) entries contribute nothing. The policy hash is verified first
// and every tuple is re-validated defensively (canonical host IP, no
// unspecified or multicast destination); ANY doubt is an ERROR and the
// consumer must keep its last loaded state, never treat it as "no cage".
func (p Policy) EgressEndpoints() ([]egressguard.Endpoint, error) {
	if err := p.VerifyHash(); err != nil {
		return nil, fmt.Errorf("policy does not verify: %w", err)
	}
	out := make([]egressguard.Endpoint, 0, len(p.Egress))
	for _, e := range p.Egress {
		ip, err := netip.ParseAddr(e.IP)
		if err != nil {
			return nil, fmt.Errorf("egress %q: %w", e.IP, err)
		}
		if ip.Is4In6() || ip.Zone() != "" || ip.String() != e.IP || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, fmt.Errorf("egress %q: not a canonical unicast host address", e.IP)
		}
		if e.Port == 0 {
			return nil, fmt.Errorf("egress %s: port 0", e.IP)
		}
		var proto uint8
		switch e.Proto {
		case "tcp":
			proto = 6
		case "udp":
			proto = 17
		default:
			return nil, fmt.Errorf("egress %s: protocol %q", e.IP, e.Proto)
		}
		ep := egressguard.Endpoint{IP: ip, Protocol: proto, Port: e.Port}
		if err := ep.Validate(); err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, nil
}
