package baseline

import (
	"errors"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestTypedAdmissionDenialKeepsObservationButNeverLearns(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = now
	e.Image = "/usr/sbin/nginx"
	e.Tags["learnable"] = "true" // workflow metadata cannot authorize this API
	e.Tags["dst_ip"] = "203.0.113.9"
	e.Tags["dst_port"] = "443"
	a.ObserveWithAdmission(e, LearningAdmission{Allowed: false, Reason: "operator learning hold"})

	windows := a.FlushAll()
	if len(windows) != 1 {
		t.Fatalf("observation was discarded: %+v", windows)
	}
	w := windows[0]
	if !w.LearningExcluded || w.LearningExclusionReason != "operator learning hold" || w.Events != 1 || len(w.Endpoints) != 1 {
		t.Fatalf("typed denial was not enforced while preserving evidence: %+v", w)
	}
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1})
	if v := s.Score(w, now.Add(time.Hour)); v == nil || !v.LearningFrozen || !v.ReferenceUnavailable {
		t.Fatalf("denied observation warmed baseline: %+v", v)
	}
	if len(s.baselines) != 0 {
		t.Fatal("denied observation created a baseline")
	}
}

func TestTypedAllowDoesNotOverrideIndependentExclusion(t *testing.T) {
	a := NewAggregator(Config{LearningGate: func(model.Event) error { return errors.New("independent policy hold") }})
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = time.Now().UTC()
	e.Image = "app"
	e.Tags["learning_exclusion"] = "raw event exclusion"
	a.ObserveWithAdmission(e, LearningAdmission{Allowed: true})
	w := a.FlushAll()[0]
	if !w.LearningExcluded || w.LearningExclusionReason != "raw event exclusion" {
		t.Fatalf("typed allow bypassed an independent exclusion: %+v", w)
	}
}
