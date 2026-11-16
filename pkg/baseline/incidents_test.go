//go:build linux

package baseline

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func incidentFixture(t *testing.T) (*Scorer, ScorerConfig, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub}, WarmupHours: 1, HysteresisN: 1}
	return NewScorer(cfg), cfg, key
}

func releaseFor(t *testing.T, s *Scorer, key ed25519.PrivateKey, id string) IncidentRelease {
	t.Helper()
	state, err := s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := SignIncidentRelease(IncidentRelease{Target: s.cfg.ApprovalTarget, IncidentID: id, Revision: state.Revision, Signer: "reviewer", Reason: "reviewed recovery", IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestIncidentSurvivesRestartAndApplicationVersionChange(t *testing.T) {
	s, cfg, key := incidentFixture(t)
	scope := IncidentScope{Kind: "application", Application: "checkout", Tenant: "tenant-a"}
	r, err := s.OpenLearningIncident(scope, "detector:test", "confirmed sensitive resource abuse", "alert:123")
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewScorer(cfg)
	for _, version := range []string{"release1", "release2"} {
		subject := &Subject{Application: scope.Application, Tenant: scope.Tenant, Version: version}
		if restarted.LearningAllowed(subject, time.Now()) == nil {
			t.Fatal("restart/version cleared freeze")
		}
		w := &Window{Binary: "nginx", Subject: subject, Hour: time.Now().UTC().Truncate(time.Hour), Peers: map[string]uint64{"tcp://203.0.113.1:443": 1}}
		v := restarted.Score(w, time.Now())
		if v == nil || !v.LearningFrozen || restarted.Stats(time.Now()).Binaries != 0 {
			t.Fatal("frozen observation became baseline")
		}
	}
	if restarted.LearningAllowed(&Subject{Application: scope.Application}, time.Now()) == nil {
		t.Fatal("missing tenant bypassed scoped incident")
	}
	if restarted.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("unattributed event bypassed incident")
	}
	if restarted.LearningAllowed(&Subject{Application: scope.Application, Tenant: "tenant-b"}, time.Now()) != nil {
		t.Fatal("scope leaked across tenant")
	}
	if err := restarted.ReleaseLearningIncident(releaseFor(t, restarted, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	subject := &Subject{Application: scope.Application, Tenant: scope.Tenant}
	if err := loaded.LearningAllowed(subject, time.Now()); err != nil {
		t.Fatal(err)
	}
	if loaded.WindowLearningAllowed(&Window{Binary: "nginx", Subject: subject, Hour: r.OpenedAt.Truncate(time.Hour)}) == nil {
		t.Fatal("released incident hour re-entered training")
	}
	if loaded.WindowLearningAllowed(&Window{Binary: "nginx", Subject: subject, Hour: r.OpenedAt.Add(time.Hour).Truncate(time.Hour)}) != nil {
		t.Fatal("clean future window remains frozen")
	}
}

func TestIncidentReleaseRejectsStaleReplayedTamperedAndWrongTarget(t *testing.T) {
	s, _, key := incidentFixture(t)
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "confirmed incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	a := releaseFor(t, s, key, r.ID)
	wrong := a
	wrong.Target = "machine:other"
	if s.ReleaseLearningIncident(wrong) == nil {
		t.Fatal("wrong target accepted")
	}
	wrong = a
	wrong.Reason = "silently changed"
	if s.ReleaseLearningIncident(wrong) == nil {
		t.Fatal("tampered grant accepted")
	}
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "new incident", "alert:2"); err != nil {
		t.Fatal(err)
	}
	if s.ReleaseLearningIncident(a) == nil {
		t.Fatal("stale revision accepted")
	}
	fresh := releaseFor(t, s, key, r.ID)
	if err := s.ReleaseLearningIncident(fresh); err != nil {
		t.Fatal(err)
	}
	if s.ReleaseLearningIncident(fresh) == nil {
		t.Fatal("release replay accepted")
	}
	if s.LearningAllowed(&Subject{Application: "any"}, time.Now()) == nil {
		t.Fatal("one release cleared a separate incident")
	}
}

func TestIncidentFailureAndCorruptionFailClosed(t *testing.T) {
	s, cfg, key := incidentFixture(t)
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "confirmed incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	a := releaseFor(t, s, key, r.ID)
	s.cfg.BaselineDir = filepath.Join(cfg.BaselineDir, "missing-mount")
	if s.ReleaseLearningIncident(a) == nil {
		t.Fatal("failed release reported success")
	}
	if s.LearningAllowed(nil, time.Now()) == nil || s.Review().Ready {
		t.Fatal("write failure allowed learning/approval")
	}
	restarted := NewScorer(cfg)
	if restarted.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("failed release removed persisted restriction")
	}
	if err := os.WriteFile(restarted.incidentPath(), []byte(`{"version":1,"revision":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	corrupt := NewScorer(cfg)
	if corrupt.LearningAllowed(nil, time.Now()) == nil || corrupt.Review().Ready {
		t.Fatal("corrupt state became permissive")
	}
	if _, err := corrupt.LoadBaseline(time.Now()); err == nil {
		t.Fatal("history rebuild ignored corrupt incident store")
	}
}

func TestIncidentOpeningFailureFreezesLearning(t *testing.T) {
	s, _, _ := incidentFixture(t)
	if err := os.Mkdir(s.incidentPath(), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "incident", "alert:1"); err == nil {
		t.Fatal("failed write reported success")
	}
	if s.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("failed restriction left training active")
	}
}

func TestIncidentHistoryExclusionAndDetachedState(t *testing.T) {
	s, cfg, key := incidentFixture(t)
	now := time.Now().UTC().Truncate(time.Hour)
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Application: "app"}, "root", "incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	state, err := s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	state.Records[0].Release.Reason = "caller mutated"
	state.Records[0].Scope.Application = "other"
	if _, err := NewScorer(cfg).IncidentState(); err != nil {
		t.Fatal("caller mutated persisted state", err)
	}
	file, err := os.Create(filepath.Join(cfg.BaselineDir, now.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(file)
	for _, w := range []*Window{
		{Binary: "nginx", Subject: &Subject{Application: "app"}, Hour: now, Peers: map[string]uint64{"attacker": 1}},
		{Binary: "nginx", Subject: &Subject{Application: "other"}, Hour: now, Peers: map[string]uint64{"normal": 1}},
	} {
		if err := enc.Encode(w); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	if n, err := loaded.LoadBaseline(now); err != nil || n != 1 {
		t.Fatalf("excluded incident history trained: n=%d err=%v", n, err)
	}
	if len(loaded.Review().Binaries) != 1 {
		t.Fatal("unexpected history admission")
	}
}

func TestIncidentRevisionInvalidatesPreIncidentApproval(t *testing.T) {
	s, _, key := incidentFixture(t)
	now := time.Now().UTC().Truncate(time.Hour)
	s.Score(&Window{Binary: "app", Hour: now.Add(-3 * time.Hour)}, now)
	s.Score(&Window{Binary: "app", Hour: now}, now)
	rv := s.Review()
	if err := s.SealReviewed("root", "initial review", rv.Hash, []string{"startup"}); err != nil {
		t.Fatal(err)
	}
	rv = s.Review()
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	if s.Review().Ready {
		t.Fatal("active incident did not block promotion")
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	if s.Review().Hash == rv.Hash {
		t.Fatal("pre-incident review hash remains valid")
	}
	a, err := SignAuthorization(Authorization{Target: s.cfg.ApprovalTarget, Hash: rv.Hash, Signer: "reviewer", Reason: "stale preincident review", Workflows: []string{"startup"}, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if s.SealAuthorized(a) == nil {
		t.Fatal("pre-incident approval replayed after release")
	}
}

func TestFrozenRateScoresWithoutChangingExpectations(t *testing.T) {
	d := NewRateDetector(RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, SigmaThreshold: 3})
	now := time.Now().UTC().Truncate(time.Hour)
	for i := 0; i < 4; i++ {
		d.Observe(&Window{Binary: "nginx", Hour: now.Add(time.Duration(i) * time.Hour), Events: 10})
	}
	before := *d.tracks["nginx"]
	for i := 0; i < 10; i++ {
		v := d.ScoreOnly(&Window{Binary: "nginx", Hour: now.Add(time.Duration(i+5) * time.Hour), Events: 1000, LearningExcluded: true})
		if v == nil {
			t.Fatal("frozen attack stopped being detectable")
		}
	}
	after := d.tracks["nginx"]
	if before.count != after.count || before.mean != after.mean || before.varEW != after.varEW || len(before.allHist) != len(after.allHist) {
		t.Fatal("incident activity trained expectations")
	}
}

func TestIncidentWritersCannotOverwriteAnUnseenRestriction(t *testing.T) {
	first, cfg, _ := incidentFixture(t)
	second := NewScorer(cfg)
	if _, err := first.OpenLearningIncident(IncidentScope{Kind: "application", Application: "one"}, "root", "incident one", "alert:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := second.OpenLearningIncident(IncidentScope{Kind: "application", Application: "two"}, "root", "incident two", "alert:2"); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	state, err := loaded.IncidentState()
	if err != nil || state.Revision != 2 || len(state.Records) != 2 {
		t.Fatalf("restriction lost to stale writer: %+v err=%v", state, err)
	}
}

func TestIncidentCheckpointRejectsDeletedHistory(t *testing.T) {
	s, cfg, key := incidentFixture(t)
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
	s.Score(&Window{Binary: "app", Hour: now}, now)
	s.Score(&Window{Binary: "app", Hour: now.Add(2 * time.Hour)}, now.Add(2*time.Hour))
	if err := s.SealReviewed("root", "clean reviewed training", s.Review().Hash, []string{"startup"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.incidentPath()); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	if _, err := loaded.LoadBaseline(now); err == nil {
		t.Fatal("approved incident checkpoint ignored deleted history")
	}
	if loaded.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("deleted incident history allowed learning")
	}
}

func TestIncidentKeepsApprovedDeviationDetectionWithoutLearningAttack(t *testing.T) {
	s, _, key := incidentFixture(t)
	now := time.Now().UTC().Truncate(time.Hour)
	subject := &Subject{Application: "nginx", Tenant: "tenant-a", Version: "release1"}
	for _, hour := range []time.Time{now.Add(-3 * time.Hour), now} {
		s.Score(&Window{Binary: "nginx", Subject: subject, Hour: hour, Peers: map[string]uint64{"tcp://203.0.113.1:443": 1}}, now)
	}
	if err := s.SealReviewed("root", "reviewed application", s.Review().Hash, []string{"startup", "request"}); err != nil {
		t.Fatal(err)
	}
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Application: "nginx", Tenant: "tenant-a"}, "root", "confirmed C2 attempt", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	attack := &Window{Binary: "nginx", Subject: subject, Hour: now, Peers: map[string]uint64{"tcp://198.51.100.9:443": 1}}
	v := s.Score(attack, now)
	if v == nil || !v.LearningFrozen || len(v.NewEndpoints) != 1 {
		t.Fatalf("freeze hid deviation: %+v", v)
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	attack.Hour = now.Add(2 * time.Hour)
	v = s.Score(attack, attack.Hour)
	if v == nil || v.LearningFrozen || len(v.NewEndpoints) != 1 {
		t.Fatalf("incident connection became normal after release: %+v", v)
	}
}
