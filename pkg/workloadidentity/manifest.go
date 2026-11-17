// Package workloadidentity authenticates deployment intent independently of
// behavior approval. It never grants an operation or attests application code.
package workloadidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Scope struct {
	Organization string `json:"organization"`
	Tenant       string `json:"tenant"`
	Application  string `json:"application"`
	// Role partitions concurrent bindings. Empty preserves the legacy one-binding
	// application scope; explicit roles require an exactly matching trust floor.
	Role string `json:"role,omitempty"`
}

func (s Scope) validate() error {
	if s.Role != "" && (strings.TrimSpace(s.Role) == "" || len(s.Role) > 128 || strings.ContainsAny(s.Role, "\x00\n\r")) {
		return fmt.Errorf("invalid role partition")
	}
	for _, v := range []string{s.Organization, s.Tenant, s.Application} {
		if strings.TrimSpace(v) == "" || len(v) > 256 || strings.ContainsAny(v, "\x00\n\r") {
			return fmt.Errorf("explicit bounded organization, tenant and application required")
		}
	}
	return nil
}
func (s Scope) key() string {
	raw, _ := json.Marshal(s)
	return base64.RawURLEncoding.EncodeToString(raw)
}

type ProcessRef struct {
	PID         uint32 `json:"pid"` // host TGID, not a PID supplied in a trace header
	StartBootNS uint64 `json:"process_start_boot_ns"`
	CgroupID    uint64 `json:"cgroup_id"`
}

type Manifest struct {
	Version            int          `json:"version"`
	NodeID             string       `json:"node_id"`
	BootID             string       `json:"boot_id"`
	Scope              Scope        `json:"scope"`
	Generation         uint64       `json:"generation"`
	DeploymentDigest   string       `json:"deployment_digest"`
	Role               string       `json:"role"`
	Action             string       `json:"action"` // bind or revoke
	Sequence           uint64       `json:"sequence"`
	PreviousHash       string       `json:"previous_hash,omitempty"`
	IssuedAt           time.Time    `json:"issued_at"`
	ExpiresAt          time.Time    `json:"expires_at"`
	Processes          []ProcessRef `json:"processes"`
	EgressPolicySHA256 string       `json:"egress_policy_sha256,omitempty"`
}

type SignedManifest struct {
	Manifest  Manifest `json:"manifest"`
	Signer    string   `json:"signer"`
	Signature string   `json:"signature"`
}

// Floor is local security authority. A deployment signer cannot broaden its
// application/tenant, boot, or cgroup scope by changing a signed manifest.
type Floor struct {
	Scope     Scope    `json:"scope"`
	BootID    string   `json:"boot_id"`
	CgroupIDs []uint64 `json:"cgroup_ids"`
}
type TrustGrant struct {
	PublicKey ed25519.PublicKey `json:"public_key"`
	Floors    []Floor           `json:"floors"`
}
type Policy struct {
	Version int                   `json:"version"`
	Signers map[string]TrustGrant `json:"signers"`
}

func validBootID(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	return err == nil && len(raw) == 16 && id == strings.ToLower(id)
}
func validDigest(d string) bool {
	if !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
		return false
	}
	_, err := hex.DecodeString(d[7:])
	return err == nil && d == strings.ToLower(d)
}

func (m Manifest) validate(at time.Time) error {
	if m.Version != 1 || m.NodeID == "" || len(m.NodeID) > 128 || !validBootID(m.BootID) || m.Scope.validate() != nil || m.Generation == 0 || !validDigest(m.DeploymentDigest) || strings.TrimSpace(m.Role) == "" || len(m.Role) > 128 || m.Sequence == 0 || (m.EgressPolicySHA256 != "" && !replicaProtocolHex(m.EgressPolicySHA256)) {
		return fmt.Errorf("invalid workload manifest identity")
	}
	if m.Scope.Role != "" && m.Scope.Role != m.Role {
		return fmt.Errorf("binding role must equal manifest role")
	}
	if (m.Sequence == 1 && m.PreviousHash != "") || (m.Sequence > 1 && len(m.PreviousHash) != 64) {
		return fmt.Errorf("manifest sequence/hash invalid")
	}
	if m.Action != "bind" && m.Action != "revoke" {
		return fmt.Errorf("unsupported manifest action")
	}
	if m.Action == "bind" && (len(m.Processes) == 0 || len(m.Processes) > 256) || m.Action == "revoke" && len(m.Processes) != 0 {
		return fmt.Errorf("invalid manifest process set")
	}
	seen := map[struct {
		PID   uint32
		Start uint64
	}]bool{}
	for _, p := range m.Processes {
		if p.PID <= 1 || p.PID > 1<<31-1 || p.StartBootNS == 0 || p.CgroupID == 0 || seen[struct {
			PID   uint32
			Start uint64
		}{p.PID, p.StartBootNS}] {
			return fmt.Errorf("invalid or duplicate process reference")
		}
		seen[struct {
			PID   uint32
			Start uint64
		}{p.PID, p.StartBootNS}] = true
	}
	if m.IssuedAt.IsZero() || at.Before(m.IssuedAt) || !at.Before(m.ExpiresAt) || m.ExpiresAt.Sub(m.IssuedAt) > 24*time.Hour {
		return fmt.Errorf("manifest outside bounded validity interval")
	}
	return nil
}

func payload(s SignedManifest) []byte {
	s.Signature = ""
	raw, _ := json.Marshal(s)
	return append([]byte("xhelix.workload.intent.v1\x00"), raw...)
}
func Hash(s SignedManifest) string { h := sha256.Sum256(payload(s)); return hex.EncodeToString(h[:]) }

// NativeAdmissionTransactionID binds a signed workload manifest to the exact
// independently signed confinement binding. It identifies retry/recovery only;
// the registry and confinement provider still verify their own authorities.
func NativeAdmissionTransactionID(manifestHash, bindingDigest string) string {
	if !replicaProtocolHex(manifestHash) || !replicaProtocolHex(bindingDigest) {
		return ""
	}
	raw, _ := json.Marshal([]string{manifestHash, bindingDigest})
	h := sha256.Sum256(append([]byte("xhelix.native-admission.transaction.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

func Sign(m Manifest, signer string, key ed25519.PrivateKey) (SignedManifest, error) {
	m.Version = 1
	if len(key) != ed25519.PrivateKeySize || strings.TrimSpace(signer) == "" || len(signer) > 128 {
		return SignedManifest{}, fmt.Errorf("invalid intent signer")
	}
	if err := m.validate(m.IssuedAt); err != nil {
		return SignedManifest{}, err
	}
	m.Processes = append([]ProcessRef(nil), m.Processes...)
	s := SignedManifest{Manifest: m, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload(s)))
	return s, nil
}

func verify(s SignedManifest, p Policy, node string, at time.Time) error {
	m := s.Manifest
	if err := m.validate(at); err != nil {
		return err
	}
	if m.NodeID != node {
		return fmt.Errorf("manifest targets a different node")
	}
	grant, ok := p.Signers[s.Signer]
	if !ok {
		return fmt.Errorf("untrusted workload signer")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || !ed25519.Verify(grant.PublicKey, payload(s), sig) {
		return fmt.Errorf("workload signature invalid")
	}
	for _, f := range grant.Floors {
		if f.Scope != m.Scope || f.BootID != m.BootID {
			continue
		}
		allowed := map[uint64]bool{}
		for _, cg := range f.CgroupIDs {
			allowed[cg] = true
		}
		all := true
		for _, proc := range m.Processes {
			if !allowed[proc.CgroupID] {
				all = false
				break
			}
		}
		if all {
			return nil
		}
	}
	return fmt.Errorf("manifest exceeds local signer scope/cgroup floor")
}

func cloneSigned(s SignedManifest) SignedManifest {
	s.Manifest.Processes = append([]ProcessRef(nil), s.Manifest.Processes...)
	return s
}
