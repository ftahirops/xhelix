package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
)

func TestLossAlarmReachesBusAndEvidence(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ring := alert.NewRingSink(8)
	bus := alert.NewBus([]model.Sink{ring}, 8, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := telemetryhealth.New(telemetryhealth.Config{})
	var evidence []model.Event
	pollTelemetryHealth(ctx, time.Second, m, func() []telemetryhealth.Counter {
		cancel()
		return []telemetryhealth.Counter{{Name: "sensor:ebpf", Total: 90, Lost: 10}}
	}, bus, func(ev model.Event) error { evidence = append(evidence, ev); return nil }, log)
	if err := bus.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := ring.Snapshot()
	if len(events) != 1 || len(evidence) != 1 || events[0].Event.ID != evidence[0].ID {
		t.Fatalf("loss alarm/evidence missing: alerts=%v evidence=%v", events, evidence)
	}
	a := events[0]
	if !isTelemetryHealthAlert(a) || a.Mode != model.ModeDetect || a.Action != "log" || a.Event.PID != 0 || a.Class != 3 {
		t.Fatalf("operational alarm can request enforcement: %+v", a)
	}
	if a.Event.Tags["lost"] != "10" || a.Event.Tags["source"] != "sensor:ebpf" {
		t.Fatalf("missing loss context: %+v", a.Event.Tags)
	}
}

func TestRecoveryIsAnOperationalNotice(t *testing.T) {
	a := lossTransitionAlert(telemetryhealth.Transition{Kind: telemetryhealth.Recovered,
		Health: telemetryhealth.Health{Counter: telemetryhealth.Counter{Name: "store:hot"}, ObservedAt: time.Now(), Window: time.Second}})
	if a.Event.Severity != model.SeverityNotice || a.RuleID != "selfcheck.telemetry_recovered" || !isTelemetryHealthAlert(a) {
		t.Fatalf("recovery misclassified: %+v", a)
	}
	if isTelemetryHealthAlert(model.Alert{RuleID: a.RuleID, Event: model.Event{Sensor: "unrelated"}}) {
		t.Fatal("unrelated event gained operational routing")
	}
}

func TestRuntimeAbandonmentSurfacesAsQualifiedEvidenceLoss(t *testing.T) {
	a := baseline.NewAggregator(baseline.Config{})
	now := time.Now().UTC()
	a.Observe(model.Event{Image: "runtime-adapter:test", Sensor: "runtime.adapter", Time: now,
		Tags:      map[string]string{"app_id": "app", "learnable": "true"},
		Workload:  &model.WorkloadContext{Authenticated: true, Application: "app"},
		Execution: &model.ExecutionContext{Authenticated: true, LearningAllowed: true, Key: "request", Stage: "begin"}})
	a.FlushReady(now.Add(11 * time.Minute))
	counters := runtimeLossCounters(nil, nil, nil, nil, a)
	found := false
	for _, c := range counters {
		if c.Name == "baseline:runtime-executions" {
			found = true
			if c.Lost != 1 || c.Total != 0 {
				t.Fatal(c)
			}
		}
	}
	if !found {
		t.Fatal("runtime evidence loss not surfaced")
	}
}
