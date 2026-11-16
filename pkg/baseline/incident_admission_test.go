//go:build linux

package baseline

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIncidentAdmissionSerializesRestrictionWithAction(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	subject := &Subject{Organization: "org", Tenant: "tenant", Application: "app"}
	entered, finish, ended := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		ended <- s.WithIncidentAdmission(context.Background(), subject, func(context.Context) error {
			close(entered)
			<-finish
			return nil
		})
	}()
	<-entered
	// The action owns the same serialization boundary as incident persistence.
	if s.mu.TryLock() {
		s.mu.Unlock()
		t.Fatal("action did not retain incident mutation boundary")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.WithIncidentAdmission(ctx, subject, func(context.Context) error {
		t.Fatal("canceled queued action ran")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("queued admission ignored cancellation: %v", err)
	}
	close(finish)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	_, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Organization: "org", Tenant: "tenant", Application: "app"}, "test", "detected deviation", "evidence")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WithIncidentAdmission(context.Background(), subject, func(context.Context) error {
		t.Fatal("restricted action ran")
		return nil
	}); err == nil {
		t.Fatal("retained restriction admitted action")
	}
	other := *subject
	other.Tenant = "other"
	if err := s.WithIncidentAdmission(context.Background(), &other, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("unrelated tenant blocked: %v", err)
	}
}

func TestIncidentAdmissionReloadsRestrictionFromOtherWriter(t *testing.T) {
	dir := t.TempDir()
	first := NewScorer(ScorerConfig{BaselineDir: dir})
	second := NewScorer(ScorerConfig{BaselineDir: dir})
	if _, err := first.IncidentState(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.OpenLearningIncident(IncidentScope{Kind: "application", Organization: "org", Tenant: "tenant", Application: "app"}, "other-writer", "new restriction", "other-evidence"); err != nil {
		t.Fatal(err)
	}
	err := first.WithIncidentAdmission(context.Background(), &Subject{Organization: "org", Tenant: "tenant", Application: "app"}, func(context.Context) error {
		t.Fatal("cached clean state bypassed persisted restriction")
		return nil
	})
	if err == nil {
		t.Fatal("other writer's restriction was ignored")
	}
}

func TestIncidentAdmissionRetainsCrossWriterCustody(t *testing.T) {
	dir := t.TempDir()
	first := NewScorer(ScorerConfig{BaselineDir: dir})
	second := NewScorer(ScorerConfig{BaselineDir: dir})
	subject := &Subject{Organization: "org", Tenant: "tenant", Application: "app"}
	err := first.WithIncidentAdmission(context.Background(), subject, func(context.Context) error {
		// Mutations deliberately use nonblocking cross-process custody. The
		// contender must fail rather than claim an incident was persisted while
		// the sensitive action still owns admission.
		if _, err := second.OpenLearningIncident(IncidentScope{Kind: "host"}, "other-writer", "concurrent restriction", "concurrent-evidence"); err == nil {
			t.Fatal("external writer committed during admitted action")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		third := NewScorer(ScorerConfig{BaselineDir: dir})
		if err := third.WithIncidentAdmission(ctx, subject, func(context.Context) error {
			t.Fatal("second admission bypassed held cross-writer custody")
			return nil
		}); err == nil {
			t.Fatal("busy cross-writer custody admitted action")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A fresh writer succeeds after custody ends. The failed contender retains
	// its existing sticky error policy; no failed write is called accepted.
	fresh := NewScorer(ScorerConfig{BaselineDir: dir})
	if _, err := fresh.OpenLearningIncident(IncidentScope{Kind: "host"}, "fresh-writer", "after action", "fresh-evidence"); err != nil {
		t.Fatalf("admission leaked cross-writer custody: %v", err)
	}
}

func TestIncidentAdmissionRejectsMalformedCheckpointAfterCachedClean(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	if _, err := s.IncidentState(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.incidentPath(), []byte(`{"version":1,"revision":1,"records":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.WithIncidentAdmission(context.Background(), &Subject{Organization: "org", Tenant: "tenant", Application: "app"}, func(context.Context) error {
		t.Fatal("malformed retained evidence admitted action")
		return nil
	}); err == nil {
		t.Fatal("malformed checkpoint ignored after cached clean state")
	}
}

func TestIncidentAdmissionStateIncludesFreshReleasedDetachedHistory(t *testing.T) {
	first, cfg, key := incidentFixture(t)
	if _, err := first.IncidentState(); err != nil {
		t.Fatal(err)
	}
	second := NewScorer(cfg)
	subject := &Subject{Organization: "org", Tenant: "tenant", Application: "app", Version: "v1", Generation: 1, Module: "orders", Workflow: "nightly", Fidelity: "adapter_reported", AuthenticatedIntent: true}
	evidence := "runtime-report:" + strings.Repeat("a", 64)
	incident, err := second.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", evidence, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := second.ReleaseLearningIncident(releaseFor(t, second, key, incident.ID)); err != nil {
		t.Fatal(err)
	}
	var retained IncidentState
	err = first.WithIncidentAdmissionState(context.Background(), subject, func(ctx context.Context, state IncidentState) error {
		if len(state.Records) != 1 || state.Records[0].ID != incident.ID || state.Records[0].ReleasedAt.IsZero() || state.Records[0].Release == nil || state.Records[0].EvidenceIDs[0] != evidence {
			t.Fatalf("fresh released history missing from admission: %+v", state)
		}
		// Both custody layers remain held while the supplied history is used.
		if first.mu.TryLock() {
			first.mu.Unlock()
			t.Fatal("snapshot callback lost scorer serialization")
		}
		retained = state
		state.Records[0].Reason = "caller mutation"
		state.Records[0].EvidenceIDs[0] = "caller mutation"
		state.Records[0].Release.Signature = "caller mutation"
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	// Mutation of a retained snapshot after callback return is also detached.
	retained.Records[0].Actor = "later mutation"
	current, err := first.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	r := current.Records[0]
	if r.Reason == "caller mutation" || r.Actor == "later mutation" || r.EvidenceIDs[0] != evidence || r.Release.Signature == "caller mutation" {
		t.Fatal("admission snapshot restored mutable authority")
	}
}

func TestIncidentAdmissionRejectsUnknownScopeAndExpiredWait(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	if err := s.WithIncidentAdmission(context.Background(), &Subject{Application: "app"}, func(context.Context) error { return nil }); err == nil {
		t.Fatal("unknown tenant admitted")
	}
	s.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err := s.WithIncidentAdmission(ctx, &Subject{Organization: "org", Tenant: "tenant", Application: "app"}, func(context.Context) error { t.Fatal("expired action ran"); return nil })
	s.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline not respected: %v", err)
	}
}
