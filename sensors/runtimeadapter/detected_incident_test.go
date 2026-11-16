//go:build linux

package runtimeadapter

import (
	"context"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/recorder"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthenticatedRuntimeDeviationAutomaticallyFreezesLaterCleanExecutions(t *testing.T) {
	_, reporter, out, registry := transportFixture(t)
	control := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "node"})
	flag := recordwindow.New(filepath.Join(t.TempDir(), "record"))
	if err := flag.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	store, err := recorder.NewStore(recorder.Options{Path: filepath.Join(t.TempDir(), "rec.db")})
	if err != nil {
		t.Fatal(err)
	}
	acc := recorder.NewAccumulator(time.Minute)
	rec := recorder.New(acc, store)
	defer rec.Close()
	var alerts []model.Alert
	p := &pipeline.Pipeline{Workloads: registry, LearningGate: control.EventLearningAllowed, FreezeLearning: control.RestrictRuntimeViolation, RecordWindow: flag, Recorder: rec, Emit: func(a model.Alert) { alerts = append(alerts, a) }}
	receive := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			select {
			case e := <-out:
				p.Handle(context.Background(), e)
			case <-time.After(time.Second):
				t.Fatal("missing signed runtime report")
			}
		}
	}
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	_, err = reporter.ObserveSecret(ctx, runtimecontext.Secret{ID: "db/admin", Purpose: "dump", Provider: "broker"}, func(context.Context) ([]byte, error) { return []byte("private"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := reporter.End(ctx); err != nil {
		t.Fatal(err)
	}
	receive(4)
	state, err := control.IncidentState()
	if err != nil || len(state.Records) != 1 || len(state.Records[0].EvidenceIDs) != 2 {
		t.Fatal("deviation did not create one coalesced restriction", state, err)
	}
	r := state.Records[0]
	if r.Scope.Organization != "org" || r.Scope.Tenant != "tenant" || r.Scope.Application != "app" || r.DetectedRule != "runtime.module_sensitive_access" {
		t.Fatal("restriction attribution wrong", r)
	}
	if len(alerts) != 2 || alerts[0].Event.Tags["learning_incident_id"] != r.ID || alerts[1].Event.Tags["learning_incident_id"] != r.ID {
		t.Fatal("alert evidence lacks restriction link", alerts)
	}
	// A new ordinary request is still observed, but cannot reset the app's freeze.
	clean, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	_, err = reporter.ObserveSecret(clean, runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}, func(context.Context) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := reporter.End(clean); err != nil {
		t.Fatal(err)
	}
	receive(4)
	if chains := acc.FlushAll(); len(chains) != 0 {
		t.Fatal("later clean execution bypassed app incident", chains)
	}
	if err := control.LearningAllowed(&baseline.Subject{Organization: "other", Tenant: "tenant", Application: "app"}, time.Now()); err != nil {
		t.Fatal("another known organization was frozen", err)
	}
}
