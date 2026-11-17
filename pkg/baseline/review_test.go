package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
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

func measuredWorkflowSubject() *Subject {
	return &Subject{AuthenticatedIntent: true, Organization: "org", Tenant: "tenant", Application: "shop", Version: "sha256:release", Generation: 7, Role: "web", IdentitySource: "signed_intent", Fidelity: "adapter_reported", AttributionConfidence: "reported_context", Module: "orders", Workflow: "GET /orders"}
}

func TestSignedSealRequiresMeasuredSuccessfulWorkflowWindowsAndPersistsThem(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1, RequireAuthenticatedIdentity: true, RequireSignedApprovals: true, ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"operator": pub}}
	s := NewScorer(cfg)
	for _, at := range []time.Time{now.Add(-3 * time.Hour), now.Add(-time.Hour)} {
		s.Score(&Window{Binary: "runtime-adapter:orders", Subject: measuredWorkflowSubject(), Hour: at, Events: 2, Endpoints: map[string]uint64{"tcp://db:5432": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, now)
	}
	review := s.Review()
	workflowID := ProfileKey(&Window{Binary: "runtime-adapter:orders", Subject: measuredWorkflowSubject()})
	measurement := review.WorkflowMeasurements[workflowID]
	if measurement.SuccessfulExecutions != 4 || measurement.SuccessfulWindows != 2 {
		t.Fatalf("review workflow measurement=%+v", measurement)
	}
	if !review.Ready {
		t.Fatalf("candidate not ready: %v", review.Blockers)
	}
	makeAuthorization := func(workflows []string) Authorization {
		t.Helper()
		issued := time.Now().UTC()
		a, err := SignAuthorization(Authorization{Target: review.Target, Hash: review.Hash, Signer: "operator", Reason: "reviewed workflow evidence", Workflows: workflows, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, priv)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if err := s.SealAuthorized(makeAuthorization([]string{"startup"})); err == nil {
		t.Fatal("unobserved workflow label was accepted")
	}
	if err := s.SealAuthorized(makeAuthorization([]string{workflowID})); err != nil {
		t.Fatal(err)
	}
	restarted := NewScorer(cfg)
	if _, err := restarted.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	got := restarted.Review().WorkflowMeasurements[workflowID]
	if got.SuccessfulExecutions != 4 || got.SuccessfulWindows != 2 {
		t.Fatalf("persisted workflow measurement=%+v", got)
	}
}

func TestWorkflowMeasurementExcludesRejectedWindowsAndRequiresMinimumSupport(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true})
	subject := measuredWorkflowSubject()
	workflowID := ProfileKey(&Window{Binary: "runtime-adapter:orders", Subject: subject})
	s.Score(&Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: now.Add(-3 * time.Hour), Events: 3, Endpoints: map[string]uint64{"tcp://db:5432": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 3, SuccessfulEnds: 3, Rejected: true}}, now)
	s.Score(&Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: now.Add(-time.Hour), Events: 1, Endpoints: map[string]uint64{"tcp://db:5432": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1}}, now)
	if review := s.Review(); review.Ready || !strings.Contains(strings.Join(review.Blockers, " "), "lacks measured support") {
		t.Fatalf("review reported readiness with weak workflow evidence: %+v", review)
	}
	if m := s.Review().WorkflowMeasurements[workflowID]; m.SuccessfulExecutions != 1 || m.SuccessfulWindows != 1 {
		t.Fatalf("rejected window contributed coverage: %+v", m)
	}
	if err := s.SealReviewed("operator", "review", s.Review().Hash, []string{workflowID}); err == nil {
		t.Fatal("one execution in one window satisfied measured coverage")
	}
	s.Score(&Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: now, Events: 2, Endpoints: map[string]uint64{"tcp://db:5432": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, now)
	if err := s.SealReviewed("operator", "review", s.Review().Hash, []string{workflowID}); err != nil {
		t.Fatalf("three clean executions in two windows rejected: %v", err)
	}
}

func TestDuplicatePreApprovalHistoryRowsDoNotInflateWorkflowCoverage(t *testing.T) {
	hour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	subject := measuredWorkflowSubject()
	window := &Window{
		Binary:          "runtime-adapter:orders",
		Subject:         subject,
		Hour:            hour,
		Events:          3,
		RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 3, SuccessfulEnds: 1},
	}
	dir := writeBaselineDir(t, []*Window{window, window, window})
	s := NewScorer(ScorerConfig{BaselineDir: dir, WarmupHours: 1, RequireAuthenticatedIdentity: true})
	if _, err := s.LoadBaseline(hour.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	profileID := ProfileKey(window)
	measurement := s.Review().WorkflowMeasurements[profileID]
	if measurement.SuccessfulExecutions != 1 || measurement.SuccessfulWindows != 1 {
		t.Fatalf("duplicated history rows inflated workflow coverage: %+v", measurement)
	}
}

func TestMeasuredWorkflowSupportDoesNotPoolAcrossVersions(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true})
	for _, version := range []string{"sha256:release-a", "sha256:release-b"} {
		subject := measuredWorkflowSubject()
		subject.Version = version
		w := &Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: now.Add(-2 * time.Hour), Events: 2, Endpoints: map[string]uint64{"tcp://db:5432": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}
		s.Score(w, now)
	}
	review := s.Review()
	if len(review.WorkflowMeasurements) != 2 {
		t.Fatalf("distinct versions collapsed into %d workflow profiles", len(review.WorkflowMeasurements))
	}
	ids := make([]string, 0, 2)
	for id := range review.WorkflowMeasurements {
		ids = append(ids, id)
	}
	if err := s.SealReviewed("operator", "review", review.Hash, ids); err == nil {
		t.Fatal("one clean window per version pooled to satisfy workflow coverage")
	}
}

func TestSignedSealCannotOmitAnObservedWorkflowProfile(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true, RequireSignedApprovals: true, ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"operator": pub}}
	s := NewScorer(cfg)
	profiles := []string{}
	for _, workflow := range []string{"GET /orders", "GET /admin"} {
		subject := measuredWorkflowSubject()
		subject.Workflow = workflow
		profileID := ProfileKey(&Window{Binary: "runtime-adapter:orders", Subject: subject})
		profiles = append(profiles, profileID)
		for _, at := range []time.Time{now.Add(-3 * time.Hour), now.Add(-time.Hour)} {
			s.Score(&Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: at, Events: 2, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, now)
		}
	}
	review := s.Review()
	if !review.Ready || len(review.WorkflowMeasurements) != 2 {
		t.Fatalf("unexpected candidate state: ready=%v workflows=%d blockers=%v", review.Ready, len(review.WorkflowMeasurements), review.Blockers)
	}
	makeAuthorization := func(workflows []string) Authorization {
		t.Helper()
		issued := time.Now().UTC()
		a, err := SignAuthorization(Authorization{Target: review.Target, Hash: review.Hash, Signer: "operator", Reason: "review all observed workflow profiles", Workflows: workflows, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, priv)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if err := s.SealAuthorized(makeAuthorization(profiles[:1])); err == nil {
		t.Fatal("signed seal omitted an observed workflow profile")
	}
	if err := s.SealAuthorized(makeAuthorization(profiles)); err != nil {
		t.Fatalf("signed seal with all observed profiles failed: %v", err)
	}
}

func TestPostApprovalWorkflowCoverageReplaysAcrossRestartAndDeduplicatesHours(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseHour := time.Now().UTC().Truncate(time.Hour)
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true, RequireSignedApprovals: true, ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"operator": pub}}
	s := NewScorer(cfg)
	subject := measuredWorkflowSubject()
	profileID := ProfileKey(&Window{Binary: "runtime-adapter:orders", Subject: subject})
	for _, at := range []time.Time{baseHour.Add(-3 * time.Hour), baseHour.Add(-time.Hour)} {
		s.Score(&Window{Binary: "runtime-adapter:orders", Subject: subject, Hour: at, Events: 2, Endpoints: map[string]uint64{"tcp://10.0.0.1:443": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, baseHour)
	}
	review := s.Review()
	issued := time.Now().UTC()
	authorization, err := SignAuthorization(Authorization{Target: review.Target, Hash: review.Hash, Signer: "operator", Reason: "review initial workflow support", Workflows: []string{profileID}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SealAuthorized(authorization); err != nil {
		t.Fatal(err)
	}
	sealedHash := s.approvedHash
	postSeal := []Window{
		{Binary: "runtime-adapter:orders", Subject: subject, Hour: baseHour.Add(time.Hour), Events: 2, Endpoints: map[string]uint64{"tcp://203.0.113.9:8443": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}},
		{Binary: "runtime-adapter:orders", Subject: subject, Hour: baseHour.Add(2 * time.Hour), Events: 2, Endpoints: map[string]uint64{"tcp://203.0.113.9:8443": 1}, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}},
	}
	for i := range postSeal {
		s.Score(&postSeal[i], baseHour.Add(3*time.Hour))
	}
	if got := s.Review().WorkflowMeasurements[profileID]; got.SuccessfulExecutions != 8 || got.SuccessfulWindows != 4 {
		t.Fatalf("live post-seal measurements=%+v", got)
	}
	if len(s.baselines[profileID].endpoints) != 1 {
		t.Fatal("post-seal observations changed approved permissions")
	}
	duplicated := append(append([]Window(nil), postSeal...), postSeal...)
	writeProposalHistory(t, cfg.BaselineDir, duplicated, false)

	restarted := NewScorer(cfg)
	if _, err := restarted.LoadBaseline(baseHour.Add(3 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	got := restarted.Review().WorkflowMeasurements[profileID]
	if got.SuccessfulExecutions != 8 || got.SuccessfulWindows != 4 {
		t.Fatalf("replayed post-seal measurements=%+v", got)
	}
	if restarted.approvedHash != sealedHash {
		t.Fatal("replay changed the signed active approval")
	}
	if len(restarted.baselines[profileID].endpoints) != 1 {
		t.Fatal("replay widened the approved permission envelope")
	}
	if _, err := restarted.LoadBaseline(baseHour.Add(3 * time.Hour)); err != nil {
		t.Fatalf("idempotent reload failed: %v", err)
	}
	if got := restarted.Review().WorkflowMeasurements[profileID]; got.SuccessfulExecutions != 8 || got.SuccessfulWindows != 4 {
		t.Fatalf("repeated history replay double-counted coverage: %+v", got)
	}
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
