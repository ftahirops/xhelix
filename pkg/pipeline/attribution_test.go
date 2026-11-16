package pipeline

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestStrictPipelineKeepsUnknownObservationsWithoutLearningOrFamiliarity(t *testing.T) {
	legacy, err := autobaseline.New(autobaseline.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Image = "nginx"
	e.Tags["dst_ip"] = "203.0.113.7"
	e.Tags["dst_port"] = "443"
	e.Tags["kind"] = "net_connect"
	b, ok := autobaseline.EventToBehavior(e)
	if !ok {
		t.Fatal("fixture projection absent")
	}
	legacy.Observe(autobaseline.ImageKey(e), b)
	if err := legacy.ForceSeal(context.Background()); err != nil {
		t.Fatal(err)
	}
	agg := baseline.NewAggregator(baseline.Config{RequireAuthenticatedAttribution: true})
	p := &Pipeline{RequireAuthenticatedAttribution: true, AutoBaseline: legacy, BaselineAgg: agg, Emit: func(model.Alert) {}}
	e.Tags["baseline_known"] = "true"
	e.Tags["attribution_confidence"] = "process_bound"
	p.Handle(context.Background(), e)
	if e.Tags["baseline_known"] != "" || e.Tags["attribution_confidence"] != "unknown" || e.Tags["learnable"] != "false" || e.Tags["attribution_reason"] != "authenticated_workload_required" {
		t.Fatal("unknown tags became authority", e.Tags)
	}
	ws := agg.FlushAll()
	if len(ws) != 1 || !ws[0].LearningExcluded || ws[0].Events != 1 {
		t.Fatal("unknown observation discarded or learned")
	}
	if p.baselineFamiliarityAllowed(e) {
		t.Fatal("verifier bypassed admission")
	}
}
func TestRawFamiliarityTagsNeverAttenuateVerifierInput(t *testing.T) {
	p := &Pipeline{Emit: func(model.Alert) {}}
	e := model.NewEvent("fim", model.SeverityInfo)
	e.Tags["baseline_known"] = "true"
	e.Tags["baseline_observing"] = "true"
	p.Handle(context.Background(), e)
	if e.Tags["baseline_known"] != "" || e.Tags["baseline_observing"] != "" {
		t.Fatal("raw event asserted derived baseline authority")
	}
}

func TestAggregationAttributionGateCannotBeBypassedByPipelineDefaults(t *testing.T) {
	p := &Pipeline{BaselineAgg: baseline.NewAggregator(baseline.Config{RequireAuthenticatedAttribution: true})}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	if p.learningAllowed(e) == nil || p.baselineFamiliarityAllowed(e) {
		t.Fatal("aggregator attribution contract bypassed before Observe")
	}
}
