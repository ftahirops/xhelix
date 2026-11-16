package baseline

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func reviewedScorer(t *testing.T) *Scorer {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1})
	s.Score(&Window{Binary: "app", Hour: now.Add(-2 * time.Hour), Endpoints: map[string]uint64{"approved": 1}}, now)
	s.Score(&Window{Binary: "app", Hour: now}, now)
	return s
}

func TestReviewedSealRejectsStaleCandidateAndMissingCoverage(t *testing.T) {
	s := reviewedScorer(t)
	review := s.Review()
	if !review.Ready {
		t.Fatalf("unexpected blockers: %v", review.Blockers)
	}
	if err := s.SealReviewed("root", "review", review.Hash, nil); err == nil {
		t.Fatal("missing coverage accepted")
	}
	if err := s.MarkBenign("app", "endpoint", "reviewed-change"); err != nil {
		t.Fatal(err)
	}
	if err := s.SealReviewed("root", "review", review.Hash, []string{"startup"}); err == nil {
		t.Fatal("stale review accepted")
	}
	review = s.Review()
	if err := s.SealReviewed("root", "review", review.Hash, []string{"startup", "request"}); err != nil {
		t.Fatal(err)
	}
	restarted := NewScorer(s.cfg)
	if _, err := restarted.LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(restarted.approvedWorkflows) != 2 {
		t.Fatal("coverage attestation not persisted")
	}
}

func TestReviewCannotMutateLiveEnvelope(t *testing.T) {
	s := reviewedScorer(t)
	snapshot := s.Review()
	b := snapshot.Binaries["app"]
	b.Endpoints["injected"] = struct{}{}
	if _, ok := s.baselines["app"].endpoints["injected"]; ok {
		t.Fatal("review alias mutated trusted state")
	}
}

func TestApprovalRemovalBlocksRelearning(t *testing.T) {
	s := reviewedScorer(t)
	if err := s.SealReviewed("root", "review", s.Review().Hash, []string{"request"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.cfg.BaselineDir, "approved-profile.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadBaseline(time.Now()); err == nil {
		t.Fatal("missing approved state silently accepted")
	}
	if !s.Review().ApprovalBlocked {
		t.Fatal("invalid state not surfaced")
	}
}
