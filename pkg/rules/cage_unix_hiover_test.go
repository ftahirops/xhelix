package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// A refused host-authority look-alike report is its own critical alert, never
// folded into the ordinary flood rule.
func TestUnixHighRiskSuppressedRule(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	eng, err := NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	for _, r := range core {
		if r.ID == "workload_unix_highrisk_suppressed" && r.Category != model.CategoryHardDeny {
			t.Fatalf("category %v", r.Category)
		}
	}
	ev := model.NewEvent("ebpf.unix", model.SeverityCritical)
	ev.Tags["kind"], ev.Tags["cage_workload"] = "unix_hi_over_budget", "app1"
	eng.Eval(context.Background(), ev)
	if fired["workload_unix_highrisk_suppressed"] != 1 || fired["workload_unix_connect_flood"] != 0 {
		t.Fatalf("fired=%v", fired)
	}
	ev2 := model.NewEvent("ebpf.unix", model.SeverityHigh)
	ev2.Tags["kind"], ev2.Tags["cage_workload"] = "unix_over_budget", "app1"
	eng.Eval(context.Background(), ev2)
	if fired["workload_unix_highrisk_suppressed"] != 1 || fired["workload_unix_connect_flood"] != 1 {
		t.Fatalf("fired=%v", fired)
	}
}
