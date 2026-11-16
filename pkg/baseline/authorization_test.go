package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedApprovalBindingAndPersistence(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := reviewedScorer(t)
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "test-host"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	now := time.Now().UTC()
	grant, err := SignAuthorization(Authorization{Target: "test-host", Hash: s.Review().Hash, Signer: "operator", Reason: "reviewed requests", Workflows: []string{"startup", "request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []func(*Authorization){
		func(a *Authorization) { a.Target = "another-host" },
		func(a *Authorization) { a.Reason = "changed" },
		func(a *Authorization) { a.Workflows = []string{"unreviewed"} },
		func(a *Authorization) { a.Signer = "unknown" },
		func(a *Authorization) { a.ExpiresAt = now.Add(-time.Second) },
	} {
		bad := grant
		mutation(&bad)
		if err := s.SealAuthorized(bad); err == nil {
			t.Fatal("altered authorization accepted")
		}
	}
	if err := s.SealApproved("root", "bypass"); err == nil {
		t.Fatal("unsigned bypass accepted")
	}
	if err := s.SealReviewed("root", "bypass", grant.Hash, grant.Workflows); err == nil {
		t.Fatal("unsigned review bypass accepted")
	}
	if err := s.SealAuthorized(grant); err != nil {
		t.Fatal(err)
	}
	if err := s.SealAuthorized(grant); err == nil {
		t.Fatal("replayed revision accepted")
	}
	restarted := NewScorer(s.cfg)
	if _, err := restarted.LoadBaseline(now.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}
	// Recomputing an ordinary content hash cannot forge signed permissions.
	path := filepath.Join(s.cfg.BaselineDir, "approved-profile.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var profile ApprovedProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	b := profile.Binaries["app"]
	b.Endpoints["attacker"] = struct{}{}
	profile.Binaries["app"] = b
	profile.Hash, err = profileHash(profile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScorer(s.cfg).LoadBaseline(now); err == nil {
		t.Fatal("forged permission accepted")
	}
}

func TestAuthorizationExpiryAndKeyIsolation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := SignAuthorization(Authorization{Target: "node", Hash: "candidate", Signer: "operator", Reason: "review", Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuthorization(a, map[string]ed25519.PublicKey{"operator": pub}, "node", now.Add(time.Minute)); err == nil {
		t.Fatal("expired grant accepted")
	}
	keys := map[string]ed25519.PublicKey{"operator": pub}
	s := NewScorer(ScorerConfig{ApprovalKeys: keys})
	pub[0] ^= 1
	if s.cfg.ApprovalKeys["operator"][0] == pub[0] {
		t.Fatal("caller can mutate trust key")
	}
}
