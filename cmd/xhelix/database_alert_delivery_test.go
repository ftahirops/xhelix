//go:build linux

package main

import (
	"context"
	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func queuedDatabaseDetector(t *testing.T) (*baseline.DatabaseVolumeDetector, baseline.DatabaseVolumeConfig, func(int, uint64) *baseline.Window) {
	t.Helper()
	cfg := baseline.DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "model.json"), WarmupHours: 4, Sigma: 3, MinRows: 100}
	d, err := baseline.OpenDatabaseVolumeDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	now := time.Now().UTC().Truncate(time.Hour)
	resource := model.DatabaseMeasurement{System: "postgres", Database: "shop", Principal: "reader", Object: "orders", Verb: "SELECT", RowsKind: "consumed"}
	window := func(hour int, rows uint64) *baseline.Window {
		return &baseline.Window{Binary: "runtime-adapter:orders", Subject: &baseline.Subject{Organization: "org", Application: "shop", Tenant: "t", Version: "v", Generation: 1, Module: "orders", Workflow: "GET /orders", Fidelity: "adapter_reported", AuthenticatedIntent: true}, Hour: now.Add(time.Duration(hour) * time.Hour), Events: 1, RuntimeCoverage: &baseline.RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1}, DatabaseUsage: map[string]*baseline.DatabaseUsage{resource.ResourceKey(): {Resource: resource, Results: 1, Rows: rows, UnknownBytes: 1}}}
	}
	for i, v := range []uint64{80, 120, 80, 120} {
		if _, err := d.Observe(window(i, v), true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Observe(window(4, 10000), true); err != nil {
		t.Fatal(err)
	}
	return d, cfg, window
}
func TestDatabaseDecisionCrashReplaysIntoDurableInboxAndOperatorAPI(t *testing.T) {
	d, cfg, _ := queuedDatabaseDetector(t)
	id := d.PendingAlerts(1)[0].DeliveryID()
	d.Close()
	d, err := baseline.OpenDatabaseVolumeDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	inbox, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.Close()
	sends := 0
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, func(a model.Alert) {
		sends++
		if a.Event.Tags["durable_alert_id"] != id {
			t.Fatal("unstable alert identity")
		}
	}, nil); err != nil {
		t.Fatal(err)
	}
	if d.Stats().Pending != 0 || inbox.Stats().Records != 1 || sends != 1 {
		t.Fatal("durable delivery did not acknowledge", d.Stats(), inbox.Stats(), sends)
	}
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, func(model.Alert) { sends++ }, nil); err != nil || sends != 1 {
		t.Fatal("empty replay duplicated fanout", err, sends)
	}
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerDurableAlertsAPI(server, inbox)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	c, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var response struct {
		Enabled bool
		Records []alert.DurableRecord
	}
	if err := c.Call("alerts.durable", map[string]int{"limit": 10}, &response); err != nil || !response.Enabled || len(response.Records) != 1 || response.Records[0].ID != id {
		t.Fatal("operator cannot read durably accepted evidence", response, err)
	}
}
func TestInboxFailureRetainsProducerOutboxAndPriorAcceptanceIsIdempotent(t *testing.T) {
	d, _, window := queuedDatabaseDetector(t)
	inbox, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite"), MaxRecords: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.Close()
	// Simulate crash after durable acceptance but before producer acknowledgement.
	pending := d.PendingAlerts(1)[0]
	if inserted, err := inbox.Accept(context.Background(), pending.DeliveryID(), pending.Alert()); err != nil || !inserted {
		t.Fatal(inserted, err)
	}
	sends := 0
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, func(model.Alert) { sends++ }, nil); err != nil || sends != 0 || d.Stats().Pending != 0 {
		t.Fatal("replay failed to verify receipt before ack", err, sends, d.Stats())
	}
	if _, err := d.Observe(window(5, 10000), true); err != nil {
		t.Fatal(err)
	}
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, nil, nil); err == nil || d.Stats().Pending != 1 {
		t.Fatal("full inbox silently acknowledged producer", err, d.Stats())
	}
}

func TestDatabaseAlertDecisionBeforeEmitterStartupRemainsPending(t *testing.T) {
	d, _, window := queuedDatabaseDetector(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	scoreOneWindow(log, nil, nil, window(5, 10000), nil, d)
	if d.Stats().Pending != 2 {
		t.Fatal("startup emitter gap discarded anomaly", d.Stats())
	}
}

func TestDurableDatabaseAlertAcknowledgementDoesNotReleaseLearningIncident(t *testing.T) {
	d, _, _ := queuedDatabaseDetector(t)
	control := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "node"})
	inbox, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.Close()
	subject := d.PendingAlerts(1)[0].Subject
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, nil, nil, control); err != nil {
		t.Fatal(err)
	}
	if d.Stats().Pending != 0 || inbox.Stats().Records != 1 {
		t.Fatal("durable delivery incomplete")
	}
	state, err := control.IncidentState()
	if err != nil || len(state.Records) != 1 || state.Records[0].DetectedRule != "baseline.database_volume" || !state.Records[0].ReleasedAt.IsZero() {
		t.Fatal("delivery changed recovery authority", state, err)
	}
	if control.LearningAllowed(subject, time.Now()) == nil {
		t.Fatal("delivery acknowledgement released learning restriction")
	}
	revision := state.Revision
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, nil, nil, control); err != nil {
		t.Fatal(err)
	}
	state, _ = control.IncidentState()
	if state.Revision != revision {
		t.Fatal("empty replay changed incident revision")
	}
}

func TestDatabaseQueryShapeNoveltyUsesDurableAlertAndIncidentPath(t *testing.T) {
	cfg := baseline.DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "db-shapes.json"), WarmupHours: 1, MinRows: 100}
	d, err := baseline.OpenDatabaseVolumeDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	now := time.Now().UTC().Truncate(time.Hour)
	shapeA, shapeB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	makeWindow := func(hour time.Time, shape string) *baseline.Window {
		resource := model.DatabaseMeasurement{System: "postgres", Database: "shop", Principal: "reader", Object: "orders", Verb: "SELECT", RowsKind: "consumed", StatementShape: shape}
		return &baseline.Window{
			Binary: "runtime-adapter:orders", Subject: &baseline.Subject{Organization: "org", Application: "shop", Tenant: "t", Version: "v", Generation: 1, Module: "orders", Workflow: "GET /orders", Fidelity: "adapter_reported", AuthenticatedIntent: true},
			Hour: hour, Events: 1, RuntimeCoverage: &baseline.RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1},
			DatabaseUsage: map[string]*baseline.DatabaseUsage{resource.ResourceKey(): {Resource: resource, Results: 1, Rows: 1, UnknownBytes: 1}},
		}
	}
	if verdicts, err := d.Observe(makeWindow(now, shapeA), true); err != nil || len(verdicts) != 0 {
		t.Fatalf("shape training failed: %+v %v", verdicts, err)
	}
	verdicts, err := d.Observe(makeWindow(now.Add(time.Hour), shapeB), false)
	if err != nil || len(verdicts) != 1 || verdicts[0].Detection != "query_shape_novelty" {
		t.Fatalf("new SQL shape did not produce the expected verdict: %+v %v", verdicts, err)
	}
	inbox, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.Close()
	control := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "node"})
	var emitted model.Alert
	if err := deliverDatabaseAlerts(context.Background(), d, inbox, func(a model.Alert) { emitted = a }, verdicts, control); err != nil {
		t.Fatal(err)
	}
	if inbox.Stats().Records != 1 || emitted.RuleID != "baseline.database_shape.novelty" || emitted.Event.Tags["db_query_fingerprint"] != "sql1:"+shapeB {
		t.Fatalf("query-shape signal did not reach the durable alert path: inbox=%+v alert=%+v", inbox.Stats(), emitted)
	}
	incidents, err := control.IncidentState()
	if err != nil || len(incidents.Records) != 1 || incidents.Records[0].DetectedRule != "baseline.database_shape.novelty" {
		t.Fatalf("query-shape signal did not create its learning restriction: %+v %v", incidents, err)
	}
}
