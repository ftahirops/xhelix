package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedChangesDoNotMutateBeforeApproval(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := reviewedScorer(t)
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "node"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	changes := []PermissionChange{{Binary: "app", Class: "endpoint", Value: "new-service:443", Operation: "allow"}}
	review, err := s.ReviewChanges(changes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.baselines["app"].endpoints["new-service:443"]; ok {
		t.Fatal("review granted permission")
	}
	approve := func(r Review, changes []PermissionChange) error {
		now := time.Now().UTC()
		a, err := SignAuthorization(Authorization{Changes: changes, Target: "node", Hash: r.Hash, Signer: "operator", Reason: "reviewed dependency change", Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, priv)
		if err != nil {
			return err
		}
		return s.SealAuthorized(a)
	}
	if err := approve(review, changes); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.baselines["app"].endpoints["new-service:443"]; !ok {
		t.Fatal("signed permission not applied")
	}
	previous := s.approvedHash
	changes[0].Operation = "remove"
	review, err = s.ReviewChanges(changes)
	if err != nil {
		t.Fatal(err)
	}
	if err := approve(review, changes); err != nil {
		t.Fatal(err)
	}
	if s.approvedRevision != 2 || s.approvedHash == previous {
		t.Fatal("change did not advance revision")
	}
	if _, ok := s.baselines["app"].endpoints["new-service:443"]; ok {
		t.Fatal("signed removal not applied")
	}
	restarted := NewScorer(s.cfg)
	if _, err := restarted.LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := restarted.baselines["app"].endpoints["new-service:443"]; ok {
		t.Fatal("removed permission returned after restart")
	}
}

func TestChangesFailWithoutPartialMutation(t *testing.T) {
	s := reviewedScorer(t)
	for _, changes := range [][]PermissionChange{
		{{Binary: "foreign", Class: "endpoint", Value: "peer", Operation: "allow"}},
		{{Binary: "app", Class: "unknown", Value: "peer", Operation: "allow"}},
		{{Binary: "app", Class: "endpoint", Value: "peer", Operation: "unexpected"}},
		{{Binary: "app", Class: "endpoint", Value: "peer", Operation: "remove"}},
		{{Binary: "app", Class: "endpoint", Value: "peer", Operation: "allow"}, {Binary: "app", Class: "endpoint", Value: "peer", Operation: "remove"}},
	} {
		if _, err := s.ReviewChanges(changes); err == nil {
			t.Fatal("invalid changes accepted")
		}
	}
	r, err := s.ReviewChanges([]PermissionChange{{Binary: "app", Class: "endpoint", Value: "peer", Operation: "allow"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.cfg.BaselineDir, "approved-profile.json"), 0700); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	err = s.commitReviewLocked(r, "operator", "review")
	s.mu.Unlock()
	if err == nil {
		t.Fatal("expected write failure")
	}
	if _, ok := s.baselines["app"].endpoints["peer"]; ok {
		t.Fatal("failed persistence expanded envelope")
	}
}
