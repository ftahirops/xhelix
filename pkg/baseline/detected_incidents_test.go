//go:build linux

package baseline

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func detectedSubject() *Subject {
	return &Subject{Organization: "org-a", Tenant: "tenant", Application: "shop", Version: "v1", Generation: 1, Module: "orders", Workflow: "GET /orders", Fidelity: "adapter_reported", AuthenticatedIntent: true}
}
func detectorEvidence(i int) string { return fmt.Sprintf("runtime-report:%064x", i) }
func TestDetectedRestrictionCoalescesAndReplayDoesNotReopenSignedRecovery(t *testing.T) {
	s, cfg, key := incidentFixture(t)
	subject := detectedSubject()
	now := time.Now().UTC()
	first, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(1), now)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := s.IncidentState()
	rev := state.Revision
	if replay, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(1), now); err != nil || replay.ID != first.ID {
		t.Fatal(replay, err)
	}
	state, _ = s.IncidentState()
	if state.Revision != rev || len(state.Records) != 1 {
		t.Fatal("replay changed restrictions", state)
	}
	stale := releaseFor(t, s, key, first.ID)
	second, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(2), now.Add(-time.Hour))
	if err != nil || second.ID != first.ID {
		t.Fatal(second, err)
	}
	if err := s.ReleaseLearningIncident(stale); err == nil {
		t.Fatal("new evidence did not invalidate stale recovery signature")
	}
	state, _ = s.IncidentState()
	state.Records[0].EvidenceIDs[0] = "mutated snapshot"
	authoritative, _ := s.IncidentState()
	if authoritative.Records[0].EvidenceIDs[0] != detectorEvidence(1) || len(authoritative.Records[0].EvidenceIDs) != 2 {
		t.Fatal("caller mutated durable evidence")
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, first.ID)); err != nil {
		t.Fatal(err)
	}
	restarted := NewScorer(cfg)
	if r, err := restarted.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(1), now); err != nil || r.ReleasedAt.IsZero() {
		t.Fatal("old evidence reopened released restriction", r, err)
	}
	if err := restarted.LearningAllowed(subject, time.Now()); err != nil {
		t.Fatal("replay refroze released scope", err)
	}
	third, err := restarted.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(3), time.Now())
	if err != nil || third.ID == first.ID {
		t.Fatal("new post-recovery evidence did not reopen separate restriction", third, err)
	}
}
func TestDetectedRestrictionOrganizationAndVersionScope(t *testing.T) {
	s, _, _ := incidentFixture(t)
	subject := detectedSubject()
	if _, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(1), time.Now()); err != nil {
		t.Fatal(err)
	}
	changed := *subject
	changed.Version = "v2"
	changed.Generation = 2
	if s.LearningAllowed(&changed, time.Now()) == nil {
		t.Fatal("deployment change cleared application incident")
	}
	changed.Organization = "org-b"
	if err := s.LearningAllowed(&changed, time.Now()); err != nil {
		t.Fatal("another known organization frozen", err)
	}
	changed.Organization = ""
	if s.LearningAllowed(&changed, time.Now()) == nil {
		t.Fatal("unknown organization treated as proof of separation")
	}
	unknown := *subject
	unknown.AuthenticatedIntent = false
	if _, err := s.RestrictDetectedBehavior(&unknown, "runtime.module_sensitive_access", detectorEvidence(2), time.Now()); err == nil {
		t.Fatal("unverified labels created automatic restriction")
	}
}
func TestDetectedEvidenceSaturationStaysScopedAndRequiresAuditedRecovery(t *testing.T) {
	s, _, key := incidentFixture(t)
	subject := detectedSubject()
	var incident LearningIncident
	for i := 0; i <= maxDetectedEvidence; i++ {
		r, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(i), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		incident = r
	}
	if !incident.EvidenceOverflow || len(incident.EvidenceIDs) != maxDetectedEvidence {
		t.Fatal("evidence budget failed", incident)
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, incident.ID)); err == nil {
		t.Fatal("incomplete saturated evidence silently released")
	}
	state, _ := s.IncidentState()
	rev := state.Revision
	s.checkpointWriter = func(string, []byte) error { t.Fatal("saturated flood performed another write"); return nil }
	if _, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", detectorEvidence(9999), time.Now()); err != nil {
		t.Fatal(err)
	}
	state, _ = s.IncidentState()
	if state.Revision != rev {
		t.Fatal("saturated flood inflated journal")
	}
	other := *subject
	other.Organization = "other"
	if err := s.LearningAllowed(&other, time.Now()); err != nil {
		t.Fatal("scope saturation froze unrelated organization", err)
	}
}
func TestDetectedRestrictionPersistenceFailureCannotLeaveLearningEnabled(t *testing.T) {
	s, _, _ := incidentFixture(t)
	subject := detectedSubject()
	s.checkpointWriter = func(string, []byte) error { return fmt.Errorf("disk full") }
	if _, err := s.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", "runtime-report:"+strings.Repeat("a", 64), time.Now()); err == nil {
		t.Fatal("persistence failure accepted")
	}
	if s.LearningAllowed(subject, time.Now()) == nil {
		t.Fatal("failed restriction left learning enabled")
	}
}
