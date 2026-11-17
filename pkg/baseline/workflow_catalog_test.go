package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func catalogSubject(workflow string) *Subject {
	s := measuredWorkflowSubject()
	s.Workflow = workflow
	return s
}

func signedCatalog(t *testing.T, key ed25519.PrivateKey, revision uint64, previous string, entries ...WorkflowCatalogEntry) SignedWorkflowCatalog {
	t.Helper()
	c, err := SignWorkflowCatalog(SignedWorkflowCatalog{Target: "machine:test", Revision: revision, Previous: previous, Signer: "catalog", Entries: entries}, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignedWorkflowCatalogBlocksOmittedAndUnobservedFlows(t *testing.T) {
	catalogPub, catalogPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	approverPub, approverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	appA, appB := catalogSubject("GET /orders"), catalogSubject("GET /admin")
	entry := func(subject *Subject) WorkflowCatalogEntry {
		w := &Window{Binary: "runtime-adapter:orders", Subject: subject}
		return WorkflowCatalogEntry{ProfileID: ProfileKey(w), Binary: w.Binary, Subject: subject}
	}
	entries := []WorkflowCatalogEntry{entry(appA), entry(appB)}
	catalog := signedCatalog(t, catalogPriv, 1, "", entries...)
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true, RequireSignedApprovals: true, RequireWorkflowCatalog: true, ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"approver": approverPub}, WorkflowCatalogKeys: map[string]ed25519.PublicKey{"catalog": catalogPub}, WorkflowCatalog: &catalog}
	s := NewScorer(cfg)
	for _, at := range []time.Time{now.Add(-3 * time.Hour), now.Add(-time.Hour)} {
		s.Score(&Window{Binary: "runtime-adapter:orders", Subject: appA, Hour: at, Events: 2, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, now)
	}
	review := s.Review()
	if review.Ready || !strings.Contains(strings.Join(review.Blockers, ";"), entries[1].ProfileID) {
		t.Fatalf("unobserved catalog workflow did not block review: %+v", review.Blockers)
	}
	for _, at := range []time.Time{now.Add(-3 * time.Hour), now.Add(-time.Hour)} {
		s.Score(&Window{Binary: "runtime-adapter:orders", Subject: appB, Hour: at, Events: 2, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 2, SuccessfulEnds: 2}}, now)
	}
	review = s.Review()
	if !review.Ready || review.WorkflowCatalogHash == "" || review.WorkflowCatalogRevision != 1 {
		t.Fatalf("complete signed catalog did not qualify: ready=%t blockers=%v", review.Ready, review.Blockers)
	}
	issued := time.Now().UTC()
	auth, err := SignAuthorization(Authorization{Target: review.Target, Hash: review.Hash, Signer: "approver", Reason: "approved all catalog workflows", Workflows: []string{entries[0].ProfileID, entries[1].ProfileID}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, approverPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SealAuthorized(auth); err != nil {
		t.Fatal(err)
	}
	if s.approvedWorkflowCatalogHash != review.WorkflowCatalogHash || s.approvedWorkflowCatalogRevision != 1 {
		t.Fatal("approved profile did not retain catalog revision and digest")
	}
	restarted := NewScorer(cfg)
	if _, err := restarted.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	if restarted.approvedWorkflowCatalogHash != review.WorkflowCatalogHash || restarted.approvedWorkflowCatalogRevision != 1 {
		t.Fatal("approved catalog binding did not survive restart")
	}
	conflict := signedCatalog(t, catalogPriv, 1, "", entries[:1]...)
	restarted.cfg.WorkflowCatalog = &conflict
	if review := restarted.Review(); review.Ready || !strings.Contains(strings.Join(review.Blockers, ";"), "revision conflict") {
		t.Fatalf("same-revision catalog replacement was not rejected: %v", review.Blockers)
	}
	next := signedCatalog(t, catalogPriv, 2, review.WorkflowCatalogHash, entries...)
	restarted.cfg.WorkflowCatalog = &next
	nextReview := restarted.Review()
	if !nextReview.Ready || nextReview.Hash == review.Hash || nextReview.WorkflowCatalogRevision != 2 {
		t.Fatalf("valid catalog successor was not reviewed as a new candidate: %+v", nextReview)
	}
	issued = time.Now().UTC()
	updatedAuth, err := SignAuthorization(Authorization{Target: nextReview.Target, Hash: nextReview.Hash, Signer: "approver", Reason: "approved catalog successor", Workflows: []string{entries[0].ProfileID, entries[1].ProfileID}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, approverPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.SealAuthorized(updatedAuth); err != nil {
		t.Fatalf("valid catalog successor was not sealable: %v", err)
	}
	if restarted.approvedWorkflowCatalogRevision != 2 || restarted.approvedWorkflowCatalogHash != nextReview.WorkflowCatalogHash {
		t.Fatal("catalog successor binding was not persisted")
	}
}

func TestWorkflowCatalogRequiresIndependentTrustedSignatureAndExactScope(t *testing.T) {
	trustedPub, trustedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := catalogSubject("GET /orders")
	w := &Window{Binary: "runtime-adapter:orders", Subject: subject}
	entry := WorkflowCatalogEntry{ProfileID: ProfileKey(w), Binary: w.Binary, Subject: subject}
	catalog := signedCatalog(t, trustedPriv, 1, "", entry)
	if err := VerifyWorkflowCatalog(catalog, map[string]ed25519.PublicKey{"catalog": wrongPub}, "machine:test"); err == nil {
		t.Fatal("catalog signed by an untrusted approval key was accepted")
	}
	changed := catalog
	changed.Entries = append([]WorkflowCatalogEntry(nil), catalog.Entries...)
	changed.Entries[0].Subject = cloneSubject(subject)
	changed.Entries[0].Subject.Tenant = "other-tenant"
	if err := VerifyWorkflowCatalog(changed, map[string]ed25519.PublicKey{"catalog": trustedPub}, "machine:test"); err == nil {
		t.Fatal("modified catalog signature was accepted")
	}
	bad := entry
	bad.Subject = cloneSubject(subject)
	bad.Subject.Application = "different-app"
	if _, err := SignWorkflowCatalog(SignedWorkflowCatalog{Target: "machine:test", Revision: 1, Signer: "catalog", Entries: []WorkflowCatalogEntry{bad}}, trustedPriv); err == nil {
		t.Fatal("catalog accepted a profile ID with mismatched workload scope")
	}
	scorer := NewScorer(ScorerConfig{RequireWorkflowCatalog: true, ApprovalTarget: "machine:test", WorkflowCatalog: &catalog, WorkflowCatalogKeys: map[string]ed25519.PublicKey{"catalog": trustedPub}, ApprovalKeys: map[string]ed25519.PublicKey{"catalog": trustedPub}})
	if review := scorer.Review(); review.Ready || !strings.Contains(strings.Join(review.Blockers, ";"), "independent") {
		t.Fatalf("shared catalog and approval trust key was not rejected: %v", review.Blockers)
	}
}
