package pipeline

import (
	"context"
	"fmt"
	"testing"

	"github.com/xhelix/xhelix/pkg/appident"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestBaselineReceivesResolvedApplicationBeforeAggregation(t *testing.T) {
	agg := baseline.NewAggregator(baseline.Config{})
	p := &Pipeline{AppIdent: appident.New([]appident.Declaration{{App: "site-a", Kind: appident.KindWeb, Match: appident.MatchRules{ExePath: []string{"/opt/site-a/php"}}}}), BaselineAgg: agg}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Image = "/opt/site-a/php"
	ev.Comm = "php"
	ev.CGroupID = 987654321
	ev.Tags["dst_ip"] = "127.0.0.1"
	ev.Tags["dst_port"] = "5432"
	p.Handle(context.Background(), ev)
	windows := agg.FlushAll()
	if len(windows) != 1 || windows[0].Subject == nil || windows[0].Subject.Application != "site-a" {
		t.Fatalf("aggregation lost app attribution: %+v", windows)
	}
	if len(windows[0].Peers) != 1 {
		t.Fatal("local database peer lost")
	}
}

func TestIncidentGatePreservesObservationButExcludesTraining(t *testing.T) {
	agg := baseline.NewAggregator(baseline.Config{LearningGate: func(model.Event) error { return fmt.Errorf("active learning incident") }})
	p := &Pipeline{BaselineAgg: agg}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Image = "nginx"
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "203.0.113.2", "443"
	p.Handle(context.Background(), ev)
	windows := agg.FlushAll()
	if len(windows) != 1 || !windows[0].LearningExcluded || len(windows[0].Peers) != 1 {
		t.Fatalf("freeze discarded evidence or admitted training: %+v", windows)
	}
	s := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir()})
	v := s.Score(windows[0], ev.Time)
	if v == nil || !v.LearningFrozen || s.Stats(ev.Time).Binaries != 0 {
		t.Fatal("excluded observation trained scorer")
	}
}
