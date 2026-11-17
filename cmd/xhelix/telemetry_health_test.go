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
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/source"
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

func TestSecretTaintAdmissionLossAppearsInHealthCounters(t *testing.T) {
	store := secrettaint.NewStoreWithCapacity(0, 1)
	store.ObserveTouch(secrettaint.Touch{LineageID: 1, SecretClass: secrettaint.SecretMetadata})
	store.ObserveTouch(secrettaint.Touch{LineageID: 2, SecretClass: secrettaint.SecretCloudCreds})
	foundation := &foundationContext{SecretTaint: store}
	counters := runtimeLossCounters(nil, nil, nil, foundation)
	for _, counter := range counters {
		if counter.Name == "secret-taint:lineages" {
			if counter.Total != 2 || counter.Lost != 1 || counter.QueueDepth != 1 || counter.QueueCapacity != 1 {
				t.Fatalf("secret-taint capacity/loss evidence incorrect: %+v", counter)
			}
			return
		}
	}
	t.Fatal("secret-taint loss counter missing")
}

func TestFileTaintLossAppearsInPromotionHealthCounters(t *testing.T) {
	tracker := source.NewFileTaint(1, time.Hour)
	tracker.RecordWrite("/a", 1, source.NewCausalSet(1), time.Now())
	tracker.RecordWrite("/b", 2, source.NewCausalSet(2), time.Now())
	foundation := &foundationContext{FileTaint: tracker}
	counters := runtimeLossCounters(nil, nil, nil, foundation)
	var found *telemetryhealth.Counter
	for i := range counters {
		if counters[i].Name == "attribution:file-taint" {
			found = &counters[i]
			break
		}
	}
	if found == nil || found.Total != 2 || found.Lost != 1 || found.QueueDepth != 1 || found.QueueCapacity != 1 {
		t.Fatalf("file-taint loss not represented in promotion health: %+v", found)
	}
	transitions := telemetryhealth.New(telemetryhealth.Config{}).Observe(time.Now(), counters)
	if len(transitions) != 1 || transitions[0].Name != "attribution:file-taint" || transitions[0].Kind != telemetryhealth.Degraded {
		t.Fatalf("file-taint loss did not degrade telemetry health: %+v", transitions)
	}
}

func TestRateDetectorStaleWindowsAreVisibleInHealth(t *testing.T) {
	if got := rateDetectorHealth(nil); got != (baseline.RateDetectorStats{}) {
		t.Fatalf("disabled detector health = %+v", got)
	}
	d := baseline.NewRateDetector(baseline.RateConfig{MinHistory: 2, MinAbsoluteEvents: 1})
	hour := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	d.Observe(&baseline.Window{Binary: "worker", Hour: hour, Events: 1})
	d.Observe(&baseline.Window{Binary: "worker", Hour: hour, Events: 1000})
	if got := rateDetectorHealth(d); got.StaleWindows != 1 || got.Binaries != 1 {
		t.Fatalf("stale-rate evidence not surfaced: %+v", got)
	}
	counter := rateDetectorLossCounter(d)
	if counter.Total != 2 || counter.Lost != 1 {
		t.Fatalf("stale rate window not represented as cumulative loss: %+v", counter)
	}
	transitions := telemetryhealth.New(telemetryhealth.Config{}).Observe(time.Now(), []telemetryhealth.Counter{counter})
	if len(transitions) != 1 || transitions[0].Kind != telemetryhealth.Degraded {
		t.Fatalf("stale rate window did not degrade promotion health: %+v", transitions)
	}
	bounded := baseline.NewRateDetector(baseline.RateConfig{MaxProfiles: 1})
	bounded.Observe(&baseline.Window{Binary: "worker-a", Hour: hour, Events: 1})
	bounded.Observe(&baseline.Window{Binary: "worker-b", Hour: hour, Events: 1})
	if got := rateDetectorHealth(bounded); got.DroppedProfiles != 1 || got.Binaries != 1 {
		t.Fatalf("rate profile capacity loss not surfaced: %+v", got)
	}
}

func TestScorerCapacityHealthIsVisibleInDaemonTelemetry(t *testing.T) {
	if got := scorerTelemetryHealth(nil); got["enabled"] != false {
		t.Fatalf("disabled scorer health = %+v", got)
	}

	now := time.Now().UTC().Truncate(time.Hour)
	capacity := baseline.NewScorer(baseline.ScorerConfig{MaxProfiles: 1})
	capacity.Score(&baseline.Window{Binary: "app-a", Hour: now}, now)
	capacity.Score(&baseline.Window{Binary: "app-b", Hour: now}, now)
	health := scorerTelemetryHealth(capacity)
	stats, ok := health["stats"].(baseline.ScorerStats)
	if !ok || health["enabled"] != true || !stats.CapacityBlocked {
		t.Fatalf("scorer capacity health not exposed: %+v", health)
	}

	fleet := baseline.NewScorer(baseline.ScorerConfig{MaxProfiles: 1})
	if err := fleet.SetFleetRare("app-a", []string{"tcp://192.0.2.1:443"}); err != nil {
		t.Fatal(err)
	}
	if err := fleet.SetFleetRare("app-b", []string{"tcp://198.51.100.1:443"}); err == nil {
		t.Fatal("expected fleet-rare profile capacity rejection")
	}
	health = scorerTelemetryHealth(fleet)
	stats, ok = health["stats"].(baseline.ScorerStats)
	if !ok || !stats.FleetRareBlocked {
		t.Fatalf("fleet-rare capacity health not exposed: %+v", health)
	}
}
