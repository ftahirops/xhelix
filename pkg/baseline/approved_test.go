package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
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
