package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceBlocksReviewAndUnsignedApproval(t *testing.T) {
	s := reviewedScorer(t)
	stamp := strings.Repeat("a", 64)
	failed := false
	s.cfg.EvidenceStamp = func() (string, error) {
		if failed {
			return "", fmt.Errorf("required source missing")
		}
		return stamp, nil
	}
	review := s.Review()
	if !review.Ready || review.EvidenceHash != stamp {
		t.Fatal("qualified evidence missing")
	}
	failed = true
	if s.Review().Ready {
		t.Fatal("unavailable evidence did not block review")
	}
	if err := s.SealApproved("root", "bypass"); err == nil {
		t.Fatal("direct approval bypassed missing source")
	}
	if err := s.SealReviewed("root", "review", review.Hash, []string{"request"}); err == nil {
		t.Fatal("review bypassed missing source")
	}
	failed = false
	stamp = strings.Repeat("b", 64)
	if err := s.SealReviewed("root", "review", review.Hash, []string{"request"}); err == nil {
		t.Fatal("stale evidence review accepted")
	}
	if err := s.SealReviewed("root", "review", s.Review().Hash, []string{"request"}); err != nil {
		t.Fatal(err)
	}
}
func TestSignedApprovalBindsEvidenceAndRejectsTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := reviewedScorer(t)
	stamp := strings.Repeat("a", 64)
	s.cfg.EvidenceStamp = func() (string, error) { return stamp, nil }
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "fixture"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	sign := func() Authorization {
		t.Helper()
		now := time.Now().UTC()
		a, err := SignAuthorization(Authorization{Target: "fixture", Signer: "operator", Reason: "review", Hash: s.Review().Hash, Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, priv)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	old := sign()
	stamp = strings.Repeat("b", 64)
	if err := s.SealAuthorized(old); err == nil {
		t.Fatal("signed old evidence accepted")
	}
	if err := s.SealAuthorized(sign()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.cfg.BaselineDir, "approved-profile.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p ApprovedProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.EvidenceHash != stamp {
		t.Fatal("evidence hash not persisted")
	}
	if _, err := NewScorer(s.cfg).LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	p.EvidenceHash = strings.Repeat("c", 64)
	p.Hash, err = profileHash(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScorer(s.cfg).LoadBaseline(time.Now()); err == nil {
		t.Fatal("ordinary rehash forged evidence binding")
	}
}
func TestEvidenceChangeBetweenReviewAndPersistence(t *testing.T) {
	for _, initial := range []string{"", strings.Repeat("a", 64)} {
		t.Run(fmt.Sprintf("empty=%t", initial == ""), func(t *testing.T) {
			s := reviewedScorer(t)
			s.cfg.EvidenceStamp = func() (string, error) { return initial, nil }
			r := s.Review()
			calls := 0
			s.cfg.EvidenceStamp = func() (string, error) {
				calls++
				if calls == 1 {
					return initial, nil
				}
				return strings.Repeat("b", 64), nil
			}
			if err := s.SealReviewed("root", "review", r.Hash, []string{"request"}); err == nil {
				t.Fatal("changed pre-persist evidence accepted")
			}
			if s.approvedRevision != 0 {
				t.Fatal("failed approval changed revision")
			}
			if _, err := os.Stat(s.approvedPath()); !os.IsNotExist(err) {
				t.Fatal("failed approval persisted state")
			}
		})
	}
}
