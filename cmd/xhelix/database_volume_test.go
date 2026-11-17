package main

import (
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestAllowedResourceExtractionReachesAlertPathWithoutConnectionEvents(t *testing.T) {
	d, err := baseline.OpenDatabaseVolumeDetector(baseline.DatabaseVolumeConfig{WarmupHours: 4, Sigma: 3, MinRows: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	scorer := baseline.NewScorer(baseline.ScorerConfig{})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now().UTC().Truncate(time.Hour)
	var alerts []model.Alert
	resource := model.DatabaseMeasurement{System: "postgres", Database: "shop", Principal: "orders_reader", Object: "orders", Verb: "SELECT", RowsKind: "consumed"}
	for i, rows := range []uint64{80, 120, 80, 120, 10000} {
		w := &baseline.Window{Binary: "runtime-adapter:orders", Subject: &baseline.Subject{Organization: "org", Application: "shop", Tenant: "tenant", Version: "v1", Generation: 1, Module: "orders", Workflow: "GET /orders", AuthenticatedIntent: true, Fidelity: "adapter_reported"}, Hour: now.Add(time.Duration(i) * time.Hour), Events: 1, RuntimeCoverage: &baseline.RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1}, DatabaseUsage: map[string]*baseline.DatabaseUsage{resource.ResourceKey(): {Resource: resource, Results: 1, Rows: rows, UnknownBytes: 1}}}
		scoreOneWindow(log, scorer, nil, w, func(a model.Alert) { alerts = append(alerts, a) }, d)
	}
	found := 0
	for _, a := range alerts {
		if a.RuleID == "baseline.database_volume" {
			found++
			if a.Action != "log" || a.Mode != model.ModeDetect || a.Class != 2 || a.Event.PID != 0 || a.Event.Tags["fidelity"] != "adapter_reported" || a.Event.Tags["db_principal"] != "orders_reader" || a.Event.Tags["module_id"] != "orders" || a.Event.Tags["tenant_id"] != "tenant" || a.Event.Tags["observed"] == "" {
				t.Fatal("volume alert misattributed or presented as enforcement", a)
			}
		}
	}
	if found != 1 {
		t.Fatal("resource extraction did not reach alert path", alerts)
	}
}
