package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestDaemonIntelligenceGateRequiredVersusOptional(t *testing.T) {
	optional, err := newBaselineIntelligenceGate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := optional.Check(); err != nil {
		t.Fatal("optional source required", err)
	}
	policy := []config.RequiredIntelligenceSource{{Name: "static:operator", MaxAge: time.Hour}}
	required, err := newBaselineIntelligenceGate(policy)
	if err != nil {
		t.Fatal(err)
	}
	policy[0].Name = "static:packaged"
	if err := required.Check(); err == nil {
		t.Fatal("missing manager allowed learning")
	}
	required.manager.Store(intel.NewManager(nil, "", nil))
	if err := required.Check(); err == nil {
		t.Fatal("empty manager allowed learning")
	}
	e := required.Evidence()
	if !e.Required || e.Ready || len(e.Sources) != 1 || e.Sources[0].Name != "static:operator" {
		t.Fatal("policy alias or misleading evidence", e)
	}
	if _, err := newBaselineIntelligenceGate([]config.RequiredIntelligenceSource{{Name: "feed:", MaxAge: time.Hour}}); err == nil {
		t.Fatal("invalid daemon policy accepted")
	}
}

func TestDaemonGateQualifiedStaticSourceAndFailure(t *testing.T) {
	policy := []config.RequiredIntelligenceSource{{Name: "static:operator", MaxAge: time.Hour}}
	gate, err := newBaselineIntelligenceGate(policy)
	if err != nil {
		t.Fatal(err)
	}
	m := intel.NewManager(nil, "", nil)
	gate.manager.Store(m)
	now := time.Now().UTC().Add(-time.Minute)
	path := filepath.Join(t.TempDir(), "iocs.yaml")
	body := fmt.Sprintf("version: 2\nrevision: 1\nreviewed_at: %s\nexpires_at: %s\nips: [203.0.113.7]\n", now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := intel.LoadStaticIndicators(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.ImportStaticIndicators("static:operator", doc); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(); err != nil {
		t.Fatal("qualified source blocked", err)
	}
	if hash, err := gate.Stamp(); err != nil || len(hash) != 64 {
		t.Fatal("missing review binding", hash, err)
	}
	if got := gate.PolicyHash(); len(got) != 64 {
		t.Fatal("missing stable policy hash")
	}
	before := model.NewEvent("fixture", model.SeverityInfo)
	before.Time = now
	if _, err := gate.ForEvent(before); err == nil {
		t.Fatal("new import retrospectively qualified old observation")
	}
	current := model.NewEvent("fixture", model.SeverityInfo)
	if got, err := gate.ForEvent(current); err != nil || got.PolicyHash != gate.PolicyHash() {
		t.Fatal("current qualified event denied", err)
	}
	current.Execution = &model.ExecutionContext{Authenticated: true, StartedAt: now}
	if _, err := gate.ForEvent(current); err == nil {
		t.Fatal("new import qualified already-running request")
	}
	current.Execution.StartedAt = current.Time
	if _, err := gate.ForEvent(current); err != nil {
		t.Fatal("qualified request rejected", err)
	}
	current.Time = time.Now().Add(time.Hour)
	if _, err := gate.ForEvent(current); err == nil {
		t.Fatal("future event learned")
	}
	queued := model.NewEvent("fixture", model.SeverityInfo)
	m.RecordSourceFailure("static:operator")
	if err := gate.Check(); err == nil {
		t.Fatal("required source failure allowed learning")
	}
	if _, _, err := m.ImportStaticIndicators("static:operator", doc); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.ForEvent(queued); err == nil {
		t.Fatal("requalified source retrospectively accepted queued evidence")
	}
}

func TestDaemonNegativeAdmissionRequiresBoundManager(t *testing.T) {
	gate, err := newBaselineIntelligenceGate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if gate.NegativeAdmission(baseline.AdmissionIndicators{}) == nil {
		t.Fatal("unbound negative catalog silently qualified history")
	}
	if _, err := gate.NegativeRevision(); err == nil {
		t.Fatal("unbound negative catalog supplied scan fence")
	}
	m := intel.NewManager(nil, "", nil)
	gate.manager.Store(m)
	if err := gate.NegativeAdmission(baseline.AdmissionIndicators{Destinations: []string{"203.0.113.7"}}); err != nil {
		t.Fatal(err)
	}
	m.AddStatic([]string{"203.0.113.7"})
	if err := gate.NegativeAdmission(baseline.AdmissionIndicators{Destinations: []string{"203.0.113.7"}}); err == nil {
		t.Fatal("daemon supplied a nonfunctional negative callback")
	}
}
