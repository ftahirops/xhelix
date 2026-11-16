package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rules"
)

func TestIndependentAndAggregationAdmissionGatesBothApply(t *testing.T) {
	denied := errors.New("independent gate denied")
	aggDenied := errors.New("aggregator gate denied")
	p := &Pipeline{LearningGate: func(model.Event) error { return nil }, BaselineAgg: baseline.NewAggregator(baseline.Config{LearningGate: func(model.Event) error { return aggDenied }})}
	if !errors.Is(p.learningAllowed(model.Event{}), aggDenied) {
		t.Fatal("allowing independent gate bypassed aggregation gate")
	}
	p.LearningGate = func(model.Event) error { return denied }
	if !errors.Is(p.learningAllowed(model.Event{}), denied) {
		t.Fatal("aggregation bypassed independent gate")
	}
	p.BaselineAgg = nil
	if !errors.Is(p.learningAllowed(model.Event{}), denied) {
		t.Fatal("disabled aggregation bypassed independent gate")
	}
}

func TestFinalAdmissionFreezesLearningButRulesStillSeeEvent(t *testing.T) {
	alerts := 0
	ruleEngine, err := rules.NewEngine(func(model.Alert) { alerts++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := ruleEngine.Load([]model.Rule{{ID: "test.live_detection", Match: `event.sensor == "ebpf.net"`}}); err != nil {
		t.Fatal(err)
	}
	agg := baseline.NewAggregator(baseline.Config{})
	p := &Pipeline{
		Rules:        ruleEngine,
		BaselineAgg:  agg,
		LearningGate: func(model.Event) error { return errors.New("operator learning hold") },
	}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = time.Now().UTC()
	e.Image = "/usr/sbin/nginx"
	e.Tags["dst_ip"] = "203.0.113.9"
	e.Tags["dst_port"] = "443"
	p.Handle(context.Background(), e)

	if alerts == 0 {
		t.Fatal("learning hold suppressed live rule detection")
	}
	windows := agg.FlushAll()
	if len(windows) != 1 || !windows[0].LearningExcluded || windows[0].LearningExclusionReason != "operator learning hold" {
		t.Fatalf("final typed denial did not freeze baseline with reason: %+v", windows)
	}
	if windows[0].Events != 1 {
		t.Fatalf("excluded event disappeared instead of remaining observable: %+v", windows[0])
	}
}

func TestDatabaseFastAnomalyExcludesEventFromHourlyLearning(t *testing.T) {
	agg := baseline.NewAggregator(baseline.Config{})
	called := false
	p := &Pipeline{
		BaselineAgg: agg,
		DatabaseVolumeOperation: func(_ context.Context, ev model.Event) (bool, error) {
			called = ev.Sensor == "runtime.adapter"
			return true, nil
		},
	}
	e := model.NewEvent("runtime.adapter", model.SeverityInfo)
	e.Time = time.Now().UTC()
	p.Handle(context.Background(), e)
	if !called || e.Tags["database_volume_fast_anomaly"] != "true" || e.Tags["learning_exclusion"] != "database volume fast anomaly" {
		t.Fatalf("fast anomaly did not become a learning exclusion: called=%v tags=%v", called, e.Tags)
	}
	windows := agg.FlushAll()
	if len(windows) != 1 || !windows[0].LearningExcluded {
		t.Fatalf("fast-anomalous event entered hourly training: %+v", windows)
	}
}
