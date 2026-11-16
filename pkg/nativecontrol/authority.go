// Package nativecontrol fences cooperating native-release controllers. It does
// not attest confinement, revoke disclosed credentials, or configure a daemon.
package nativecontrol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type Subject struct {
	Organization string `json:"organization"`
	Tenant       string `json:"tenant"`
	Application  string `json:"application"`
	Role         string `json:"role,omitempty"`
}

// Scope deliberately spans process lifetimes, versions and deployment restarts.
// An empty application role restricts every role of the exact application.
type Scope struct {
	Kind string `json:"kind"` // host or application
	Subject
}

func (s Subject) valid(roleRequired bool) bool {
	return text(s.Organization, 256) && text(s.Tenant, 256) && text(s.Application, 256) && ((s.Role == "" && !roleRequired) || text(s.Role, 128))
}
func (s Scope) valid() bool {
	return s.Kind == "host" && s.Subject == (Subject{}) || s.Kind == "application" && s.Subject.valid(false)
}
func (s Scope) matches(subject Subject) bool {
	return s.Kind == "host" || s.Organization == subject.Organization && s.Tenant == subject.Tenant && s.Application == subject.Application && (s.Role == "" || s.Role == subject.Role)
}

type OwnershipAuthority struct {
	PublicKey   ed25519.PublicKey `json:"public_key"`
	Resources   []string          `json:"resources"`
	Controllers []string          `json:"controllers"`
}
type Config struct {
	Directory     string                        `json:"directory"`
	Target        string                        `json:"target"`
	BootID        string                        `json:"boot_id"`
	OwnershipKeys map[string]OwnershipAuthority `json:"ownership_keys"`
	RecoveryKeys  map[string]ed25519.PublicKey  `json:"recovery_keys"`
}

type Lease struct {
	Version          int       `json:"version"`
	Target           string    `json:"target"`
	BootID           string    `json:"boot_id"`
	Resource         string    `json:"resource"`
	ObjectHash       string    `json:"object_hash"`
	Controller       string    `json:"controller"`
	Instance         string    `json:"instance"`
	Generation       uint64    `json:"generation"`
	Epoch            uint64    `json:"epoch,omitempty"`
	ExpectedRevision uint64    `json:"expected_revision"`
	ExpectedHash     string    `json:"expected_hash"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Signer           string    `json:"signer"`
	Signature        string    `json:"signature"`
}
type Recovery struct {
	Version          int       `json:"version"`
	Target           string    `json:"target"`
	HoldID           string    `json:"hold_id"`
	ExpectedRevision uint64    `json:"expected_revision"`
	ExpectedHash     string    `json:"expected_hash"`
	Reason           string    `json:"reason"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Signer           string    `json:"signer"`
	Signature        string    `json:"signature"`
}
type Hold struct {
	ID         string    `json:"id"`
	Scope      Scope     `json:"scope"`
	Actor      string    `json:"actor"`
	Reason     string    `json:"reason"`
	EvidenceID string    `json:"evidence_id"`
	OpenedAt   time.Time `json:"opened_at"`
	ReleasedAt time.Time `json:"released_at,omitempty"`
	Recovery   *Recovery `json:"recovery,omitempty"`
}
type State struct {
	Version           int              `json:"version"`
	Target            string           `json:"target"`
	Revision          uint64           `json:"revision"`
	CheckedAt         time.Time        `json:"checked_at"`
	Epoch             uint64           `json:"epoch,omitempty"`
	SessionRecoveries []SessionReceipt `json:"session_recoveries,omitempty"`
	Owners            map[string]Lease `json:"owners"`
	Holds             []Hold           `json:"holds"`
	Hash              string           `json:"hash"`
}
type Expectation struct {
	Resource, ObjectHash, Controller, Instance string
}

func text(v string, max int) bool {
	return utf8.ValidString(v) && v == strings.TrimSpace(v) && v != "" && len(v) <= max && !strings.ContainsAny(v, "\x00\r\n")
}
func hexString(v string, n int) bool {
	if len(v) != n || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func bootID(v string) bool {
	return len(v) == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-' && hexString(strings.ReplaceAll(v, "-", ""), 32)
}
func window(issued, expires, at time.Time, max time.Duration) bool {
	return !issued.IsZero() && !at.Before(issued) && at.Before(expires) && expires.Sub(issued) <= max
}
func leaseBody(l Lease) []byte {
	l.Signature = ""
	b, _ := json.Marshal(l)
	return append([]byte("xhelix.native-control.ownership.v1\x00"), b...)
}
func recoveryBody(r Recovery) []byte {
	r.Signature = ""
	b, _ := json.Marshal(r)
	return append([]byte("xhelix.native-control.recovery.v1\x00"), b...)
}
func (l Lease) valid(at time.Time) bool {
	return l.Version == 1 && text(l.Target, 128) && bootID(l.BootID) && text(l.Resource, 256) && hexString(l.ObjectHash, 64) && text(l.Controller, 128) && hexString(l.Instance, 32) && l.Generation > 0 && l.ExpectedRevision > 0 && hexString(l.ExpectedHash, 64) && text(l.Signer, 128) && window(l.IssuedAt, l.ExpiresAt, at, time.Hour)
}
func (r Recovery) valid(at time.Time) bool {
	return r.Version == 1 && text(r.Target, 128) && hexString(r.HoldID, 32) && r.ExpectedRevision > 0 && hexString(r.ExpectedHash, 64) && text(r.Signer, 128) && text(r.Reason, 1024) && window(r.IssuedAt, r.ExpiresAt, at, 15*time.Minute)
}
func SignLease(l Lease, key ed25519.PrivateKey) (Lease, error) {
	l.Version = 1
	if !l.valid(l.IssuedAt) || len(key) != ed25519.PrivateKeySize {
		return Lease{}, fmt.Errorf("invalid ownership lease")
	}
	l.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, leaseBody(l)))
	return l, nil
}
func SignRecovery(r Recovery, key ed25519.PrivateKey) (Recovery, error) {
	r.Version = 1
	if !r.valid(r.IssuedAt) || len(key) != ed25519.PrivateKeySize {
		return Recovery{}, fmt.Errorf("invalid hold recovery")
	}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, recoveryBody(r)))
	return r, nil
}
func verify(key ed25519.PublicKey, signature string, body []byte) bool {
	if len(key) != ed25519.PublicKeySize || len(signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(key, body, sig)
}
func hashState(s State) string {
	s.Hash = ""
	b, _ := json.Marshal(s)
	h := sha256.Sum256(append([]byte("xhelix.native-control.state.v1\x00"), b...))
	return hex.EncodeToString(h[:])
}
func cloneState(s State) State {
	b, _ := json.Marshal(s)
	var out State
	_ = json.Unmarshal(b, &out)
	return out
}
