package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func evidenceFixture(hour time.Time, policy string) *Window {
	return &Window{Binary: "app", Hour: hour, Events: 1, Endpoints: map[string]uint64{"safe": 1}, LearningEvidence: &LearningEvidenceCoverage{Version: 1, PolicyHash: policy, SourceHash: strings.Repeat("b", 64), Contributions: 1, First: hour, Last: hour}}
}
func TestWindowAdmissionProvenanceAndParentContributions(t *testing.T) {
	policy := strings.Repeat("a", 64)
	source := strings.Repeat("b", 64)
	now := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	a := NewAggregator(Config{RequiredEvidencePolicy: policy, Evidence: func(model.Event) (LearningEvidence, error) { return LearningEvidence{policy, source}, nil }})
	e := model.NewEvent("proc.exec", model.SeverityInfo)
	e.Time = now
	e.Image = "child"
	e.Comm = "child"
	e.Tags = map[string]string{"parent_comm": "parent", "learning_policy_hash": "forged"}
	a.Observe(e)
	e.Time = now.Add(time.Second)
	a.Observe(e)
	ws := a.FlushAll()
	if len(ws) != 2 {
		t.Fatal("missing parent attribution", len(ws))
	}
	for _, w := range ws {
		if !windowEvidenceEligible(w) || w.LearningEvidence.PolicyHash != policy || w.LearningEvidence.Contributions != 2 {
			t.Fatalf("missing contribution proof: %+v", w)
		}
	}
	if cohortWindows(ws)[0].LearningEvidence != nil {
		t.Fatal("local source policy leaked to fleet")
	}
}
func TestWindowAdmissionProvenanceCannotHealAfterFailure(t *testing.T) {
	for _, mode := range []string{"source-change", "policy-change", "failure", "missing-callback", "forged-tags", "budget"} {
		t.Run(mode, func(t *testing.T) {
			policy := strings.Repeat("a", 64)
			source := strings.Repeat("b", 64)
			fail := false
			cfg := Config{RequiredEvidencePolicy: policy, Evidence: func(model.Event) (LearningEvidence, error) {
				if fail {
					return LearningEvidence{}, errors.New("source failed")
				}
				return LearningEvidence{policy, source}, nil
			}}
			if mode == "missing-callback" || mode == "forged-tags" {
				cfg.Evidence = nil
			}
			a := NewAggregator(cfg)
			now := time.Now().UTC()
			e := model.NewEvent("net.connect", model.SeverityInfo)
			e.Time = now
			e.Image = "app"
			if mode == "forged-tags" {
				e.Tags = map[string]string{"learning_policy_hash": policy, "learning_source_hash": source}
			}
			a.Observe(e)
			switch mode {
			case "source-change":
				source = strings.Repeat("c", 64)
			case "policy-change":
				policy = strings.Repeat("c", 64)
			case "failure":
				fail = true
			case "budget":
				a.cfg.MaxBytes = int64(a.memoryBytes)
			}
			if mode == "budget" { // Exhaust the separate provenance allocation on a fresh window.
				e.Image = "other"
				a.cfg.MaxBytes = int64(a.memoryBytes + 1024 + uint64(2*len(e.Image)) + 128)
			}
			a.Observe(e)
			source = strings.Repeat("b", 64)
			policy = cfg.RequiredEvidencePolicy
			fail = false
			a.Observe(e)
			checked := 0
			for _, w := range a.FlushAll() {
				if mode == "budget" && w.Binary == "app" {
					continue
				}
				checked++
				if windowEvidenceEligible(w) {
					t.Fatalf("%s lost fail-closed provenance", mode)
				}
			}
			if checked == 0 {
				t.Fatal("no excluded window exercised")
			}
		})
	}
}
func TestHistoricalProvenanceEnforcedAfterRestart(t *testing.T) {
	policy := strings.Repeat("a", 64)
	now := time.Now().UTC().Truncate(time.Hour)
	for _, mode := range []string{"clean", "missing", "wrong-policy", "rejected", "short-count", "invalid-time", "bad-hash"} {
		t.Run(mode, func(t *testing.T) {
			cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1, MinFeatureClasses: 1, RequiredEvidencePolicy: policy, EvidenceStamp: func() (string, error) { return strings.Repeat("f", 64), nil }}
			h := now.Add(-3 * time.Hour)
			good := evidenceFixture(h, policy)
			bad := evidenceFixture(h.Add(time.Hour), policy)
			bad.Endpoints = map[string]uint64{"unqualified": 1}
			switch mode {
			case "missing":
				bad.LearningEvidence = nil
			case "wrong-policy":
				bad.LearningEvidence.PolicyHash = strings.Repeat("c", 64)
			case "rejected":
				bad.LearningEvidence.Rejected = true
			case "short-count":
				bad.Events = 2
			case "invalid-time":
				bad.LearningEvidence.Last = bad.Hour.Add(time.Hour)
			case "bad-hash":
				bad.LearningEvidence.SourceHash = "bad"
			}
			f, err := os.Create(filepath.Join(cfg.BaselineDir, h.Format("2006-01-02")+".jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			enc := json.NewEncoder(f)
			for _, w := range []*Window{good, bad} {
				if err := enc.Encode(w); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			s := NewScorer(cfg)
			if _, err := s.LoadBaseline(now); err != nil {
				t.Fatal(err)
			}
			b := s.baselines["app"]
			want := uint64(1)
			if mode == "clean" {
				want = 2
			}
			if b == nil || uint64(b.totalWindows) != want {
				t.Fatalf("%s restart admitted wrong support: %+v", mode, b)
			}
			if mode != "clean" {
				if s.WindowLearningAllowed(bad) == nil {
					t.Fatal("secondary learner bypass")
				}
				v := s.Score(bad, now)
				if v == nil || !v.LearningFrozen {
					t.Fatal("live scorer bypass", v)
				}
				if b.totalWindows != 1 || b.totalEvents != good.Events {
					t.Fatal("unqualified live window inflated support")
				}
				if _, ok := b.endpoints["unqualified"]; ok {
					t.Fatal("unqualified endpoint learned")
				}
			}
		})
	}
}
func TestRequiredPolicyWithoutEvidenceCannotReview(t *testing.T) {
	for _, callback := range []func() (string, error){nil, func() (string, error) { return "", nil }} {
		t.Run(fmt.Sprintf("nil=%t", callback == nil), func(t *testing.T) {
			s := reviewedScorer(t)
			s.cfg.RequiredEvidencePolicy = strings.Repeat("a", 64)
			s.cfg.EvidenceStamp = callback
			if s.Review().Ready {
				t.Fatal("required policy without source stamp approved")
			}
		})
	}
}
