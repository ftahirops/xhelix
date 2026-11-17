package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApprovalReceiptIsAtomicAndValidatedOnReload(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	dir := t.TempDir()
	s := NewScorer(ScorerConfig{BaselineDir: dir, HysteresisN: 1})
	s.Score(&Window{Binary: "app", Hour: now, Endpoints: map[string]uint64{"peer": 1}}, now)
	if err := s.SealApproved("operator", "initial reviewed profile"); err != nil {
		t.Fatal(err)
	}
	if s.approvalReceipt == nil || s.approvalReceipt.Hash == "" || s.approvalReceipt.CandidateHash == "" {
		t.Fatal("seal did not publish a complete approval receipt")
	}
	var persisted ApprovedProfile
	raw, err := os.ReadFile(filepath.Join(dir, "approved-profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.Version != 2 || persisted.Receipt == nil || persisted.Receipt.Hash != s.approvalReceipt.Hash {
		t.Fatal("receipt was not stored in the approved checkpoint")
	}
	restarted := NewScorer(ScorerConfig{BaselineDir: dir, HysteresisN: 1})
	if _, err := restarted.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	if restarted.Review().ApprovalReceipt == nil || restarted.Review().ApprovalReceipt.Hash != persisted.Receipt.Hash {
		t.Fatal("reloaded review did not expose the durable receipt")
	}
	// Recomputing the unkeyed outer profile hash must not repair a modified
	// receipt: its own digest and candidate binding are checked independently.
	persisted.Receipt.Reason = "rewritten"
	persisted.Hash, err = profileHash(persisted)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approved-profile.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScorer(ScorerConfig{BaselineDir: dir, HysteresisN: 1}).LoadBaseline(now); err == nil {
		t.Fatal("tampered receipt accepted after outer profile rehash")
	}
}

func TestRemoteApprovalAnchorRequiredAndPersisted(t *testing.T) {
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1, RequireRemoteApprovalAnchor: true}
	s := NewScorer(cfg)
	now := time.Now().UTC().Truncate(time.Hour)
	s.Score(&Window{Binary: "app", Hour: now.Add(-2 * time.Hour), Endpoints: map[string]uint64{"approved": 1}}, now)
	s.Score(&Window{Binary: "app", Hour: now}, now)
	review := s.Review()
	if err := s.SealReviewed("operator", "reviewed", review.Hash, []string{"startup"}); err == nil {
		t.Fatal("required remote anchor was omitted")
	}
	if s.approvedRevision != 0 {
		t.Fatal("approval without required anchor was published")
	}
	anchor := RemoteApprovalAnchor{Version: 1, HostID: "host-a", Sequence: 19, TailHashHex: strings.Repeat("a", 64), StoredAt: time.Now().UTC()}
	if err := s.SealReviewedWithRemoteAnchor("operator", "reviewed", review.Hash, []string{"startup"}, &anchor); err != nil {
		t.Fatalf("valid anchored seal failed: %v", err)
	}
	if got := s.Review().ApprovalReceipt.RemoteApprovalAnchor; got == nil || *got != anchor {
		t.Fatalf("anchor not recorded in receipt: %+v", got)
	}
	restarted := NewScorer(cfg)
	if _, err := restarted.LoadBaseline(now); err != nil {
		t.Fatalf("valid anchored profile failed reload: %v", err)
	}
	if got := restarted.Review().ApprovalReceipt.RemoteApprovalAnchor; got == nil || *got != anchor {
		t.Fatalf("reloaded anchor mismatch: %+v", got)
	}

	path := filepath.Join(cfg.BaselineDir, "approved-profile.json")
	var persisted ApprovedProfile
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	persisted.Receipt.RemoteApprovalAnchor.TailHashHex = strings.Repeat("b", 64)
	persisted.Hash, err = profileHash(persisted) // outer hash must not repair receipt integrity
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScorer(cfg).LoadBaseline(now); err == nil {
		t.Fatal("tampered remote anchor accepted after outer profile rehash")
	}
}

func TestRemoteAnchorRequirementPreservesLegacyApprovalAndValidateReviewed(t *testing.T) {
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1}
	s := NewScorer(cfg)
	now := time.Now().UTC().Truncate(time.Hour)
	s.Score(&Window{Binary: "app", Hour: now.Add(-2 * time.Hour), Endpoints: map[string]uint64{"approved": 1}}, now)
	s.Score(&Window{Binary: "app", Hour: now}, now)
	r := s.Review()
	if err := s.ValidateReviewed("operator", "review", r.Hash, []string{"startup"}); err != nil {
		t.Fatalf("preflight rejected ready review: %v", err)
	}
	if err := s.SealReviewed("operator", "review", r.Hash, []string{"startup"}); err != nil {
		t.Fatal(err)
	}
	cfg.RequireRemoteApprovalAnchor = true
	if _, err := NewScorer(cfg).LoadBaseline(now); err != nil {
		t.Fatalf("legacy unanchored receipt must remain loadable: %v", err)
	}
}

func TestApprovedEnvelopeSurvivesRetentionAndRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	dir := t.TempDir()
	s := NewScorer(ScorerConfig{BaselineDir: dir, HysteresisN: 1})
	s.Score(&Window{Binary: "app", Hour: now, Endpoints: map[string]uint64{"approved": 1}}, now)
	if err := s.SealApproved("operator", "reviewed workflow"); err != nil {
		t.Fatal(err)
	}
	restarted := NewScorer(ScorerConfig{BaselineDir: dir, HysteresisN: 1})
	if _, err := restarted.LoadBaseline(now.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if restarted.Score(&Window{Binary: "app", Hour: now.Add(time.Hour), Endpoints: map[string]uint64{"attacker": 1}}, now) == nil {
		t.Fatal("sealed profile resumed warmup")
	}
	if restarted.Score(&Window{Binary: "foreign", Hour: now.Add(time.Hour), Endpoints: map[string]uint64{"attacker": 1}}, now) == nil {
		t.Fatal("unknown binary learned after seal")
	}
	if _, ok := restarted.baselines["foreign"]; ok {
		t.Fatal("foreign binary admitted")
	}
	if err := restarted.MarkBenign("app", "endpoint", "attacker"); err == nil {
		t.Fatal("sealed mutation did not report rejection")
	}
	if _, ok := restarted.baselines["app"].endpoints["attacker"]; ok {
		t.Fatal("legacy feedback expanded sealed profile")
	}
}

func TestCorruptApprovalDoesNotFallBackToHistory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "approved-profile.json"), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewScorer(ScorerConfig{BaselineDir: dir})
	if _, err := s.LoadBaseline(time.Now()); err == nil {
		t.Fatal("corrupt approval accepted")
	}
	now := time.Now()
	if s.Score(&Window{Binary: "app", Hour: now, Endpoints: map[string]uint64{"peer": 1}}, now) == nil {
		t.Fatal("invalid approval resumed learning")
	}
	if len(s.baselines) != 0 {
		t.Fatal("invalid approval admitted a new binary")
	}
}

func TestFailedApprovalDoesNotPublishSeal(t *testing.T) {
	now := time.Now()
	s := NewScorer(ScorerConfig{BaselineDir: filepath.Join(t.TempDir(), "missing")})
	s.Score(&Window{Binary: "app", Hour: now}, now)
	if err := s.SealApproved("operator", "review"); err == nil {
		t.Fatal("expected persistence failure")
	}
	if s.approvedRevision != 0 {
		t.Fatal("published failed seal")
	}
}
