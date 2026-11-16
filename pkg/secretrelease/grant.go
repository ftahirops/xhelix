// Package secretrelease implements the internal signed authorization boundary
// for native secret release. Its caller must supply independently verified live
// peer identity, transactionally gated incident/health/ownership checks and an
// authenticated transport. It is not an application-facing endpoint by itself.
package secretrelease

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

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Binding is both a local authority floor and the exact resource/workload scope
// of a grant. No wildcard, ancestor match or observed normality grants access.
type Binding struct {
	NodeID           string                 `json:"node_id"`
	BootID           string                 `json:"boot_id"`
	Scope            workloadidentity.Scope `json:"scope"`
	DeploymentDigest string                 `json:"deployment_digest"`
	Generation       uint64                 `json:"generation"`
	ManifestHash     string                 `json:"manifest_hash"`
	UID              uint32                 `json:"uid"`
	SecretID         string                 `json:"secret_id"`
	Purpose          string                 `json:"purpose"`
	ObjectHash       string                 `json:"object_hash"`
}
type Grant struct {
	RoleFloorDigest string                      `json:"role_floor_digest,omitempty"`
	Version         int                         `json:"version"`
	Binding         Binding                     `json:"binding"`
	Process         workloadidentity.ProcessRef `json:"process"`
	Nonce           string                      `json:"nonce"`
	IssuedAt        time.Time                   `json:"issued_at"`
	ExpiresAt       time.Time                   `json:"expires_at"`
}
type SignedGrant struct {
	Grant     Grant  `json:"grant"`
	Signer    string `json:"signer"`
	Signature string `json:"signature"`
}
type Authority struct {
	PublicKey  ed25519.PublicKey  `json:"public_key"`
	Floors     []Binding          `json:"floors"`
	RoleFloors []RoleBindingFloor `json:"role_floors,omitempty"`
}

// RoleBindingFloor delegates one exact resource to an independently approved
// measured role floor. It excludes a future process/manifest only because v2
// admission must separately verify their exact signed dynamic binding. It is
// never usable with legacy grants or an arbitrary Gate implementation.
type RoleBindingFloor struct {
	FloorDigest string `json:"floor_digest"`
	SecretID    string `json:"secret_id"`
	Purpose     string `json:"purpose"`
	ObjectHash  string `json:"object_hash"`
}

func (f RoleBindingFloor) validate() error {
	if !hexValue(f.FloorDigest, 64) || !bounded(f.SecretID, 256) || !bounded(f.Purpose, 256) || !hexValue(f.ObjectHash, 64) {
		return fmt.Errorf("exact measured role/resource floor required")
	}
	return nil
}

type Policy struct {
	Version     int                  `json:"version"`
	Authorities map[string]Authority `json:"authorities"`
}

func bounded(v string, n int) bool {
	return utf8.ValidString(v) && strings.TrimSpace(v) != "" && len(v) <= n && !strings.ContainsAny(v, "\x00\r\n")
}
func hexValue(v string, n int) bool {
	if len(v) != n || v != strings.ToLower(v) {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func validBoot(v string) bool {
	return len(v) == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-' && hexValue(strings.ReplaceAll(v, "-", ""), 32)
}
func (b Binding) validate() error {
	if !bounded(b.NodeID, 128) || !validBoot(b.BootID) || !bounded(b.Scope.Organization, 256) || !bounded(b.Scope.Tenant, 256) || !bounded(b.Scope.Application, 256) || !bounded(b.Scope.Role, 128) || !strings.HasPrefix(b.DeploymentDigest, "sha256:") || !hexValue(strings.TrimPrefix(b.DeploymentDigest, "sha256:"), 64) || b.Generation == 0 || !hexValue(b.ManifestHash, 64) || !hexValue(b.ObjectHash, 64) || !bounded(b.SecretID, 256) || !bounded(b.Purpose, 256) {
		return fmt.Errorf("invalid exact secret/workload binding")
	}
	return nil
}
func (g Grant) validate(at time.Time) error {
	if g.Version != 1 && g.Version != 2 || g.Version == 1 && g.RoleFloorDigest != "" || g.Version == 2 && (!hexValue(g.RoleFloorDigest, 64) || g.Binding.UID == 0) || g.Binding.validate() != nil || g.Process.PID <= 1 || g.Process.PID > 1<<31-1 || g.Process.StartBootNS == 0 || g.Process.CgroupID == 0 || !hexValue(g.Nonce, 32) || g.IssuedAt.IsZero() || at.Before(g.IssuedAt) || !at.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > 15*time.Minute {
		return fmt.Errorf("invalid or expired bounded secret grant")
	}
	return nil
}
func payload(g SignedGrant) []byte {
	g.Signature = ""
	raw, _ := json.Marshal(g)
	domain := "xhelix.secret.release-grant.v1\x00"
	if g.Grant.Version == 2 {
		domain = "xhelix.secret.release-grant.v2\x00"
	}
	return append([]byte(domain), raw...)
}
func Sign(g Grant, signer string, key ed25519.PrivateKey) (SignedGrant, error) {
	if g.Version == 0 {
		g.Version = 1
	}
	if !bounded(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return SignedGrant{}, fmt.Errorf("invalid secret approval signer")
	}
	if err := g.validate(g.IssuedAt); err != nil {
		return SignedGrant{}, err
	}
	out := SignedGrant{Grant: g, Signer: signer}
	out.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload(out)))
	return out, nil
}

// ID is the single-use capability identity. Signing a different body with the
// same signer/node/boot/nonce cannot turn it into a second usable capability.
func ID(g SignedGrant) string {
	raw, _ := json.Marshal(struct{ Node, Boot, Signer, Nonce string }{g.Grant.Binding.NodeID, g.Grant.Binding.BootID, g.Signer, g.Grant.Nonce})
	h := sha256.Sum256(append([]byte("xhelix.secret.release-id.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// ObjectHash binds an immutable v2 envelope, including authenticated metadata.
// It is not authentication by itself: the broker must still verify AES-GCM.
func ObjectHash(sf *credbroker.SealedFile) (string, error) {
	if sf == nil || sf.Meta.Version != 2 || sf.Meta.Created.IsZero() || len(sf.Meta.Class) > 32 || len(sf.Meta.Purpose) > 256 || len(sf.Meta.Issuer) > 1024 || len(sf.Meta.OrigPath) > 4096 || !bounded(sf.Meta.KeyID, 256) || len(sf.Ciphertext) < 28 || len(sf.Ciphertext) > MaxPlaintext+28 {
		return "", fmt.Errorf("bounded version-2 native secret object required")
	}
	raw, err := json.Marshal(sf)
	if err != nil || len(raw) > 128<<10 {
		return "", fmt.Errorf("native sealed object exceeds budget")
	}
	h := sha256.Sum256(append([]byte("xhelix.secret.object.v1\x00"), raw...))
	return hex.EncodeToString(h[:]), nil
}
