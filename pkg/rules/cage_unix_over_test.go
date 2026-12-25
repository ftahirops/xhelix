package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestUnixOverBudgetRule(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range core {
		if r.ID == "workload_unix_connect_flood" && r.Category != model.CategoryHardDeny {
			t.Fatalf("category = %v, want hard_deny", r.Category)
		}
	}
	fired := 0
	eng, err := NewEngine(func(a model.Alert) {
		if a.RuleID == "workload_unix_connect_flood" {
			fired++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	send := func(sensor, kind, wl string) {
		ev := model.NewEvent(sensor, model.SeverityHigh)
		ev.Tags["kind"] = kind
		if wl != "" {
			ev.Tags["cage_workload"] = wl
		}
		eng.Eval(context.Background(), ev)
	}
	send("ebpf.net", "unix_over_budget", "app1") // wrong sensor
	send("ebpf.unix", "unix_connect", "app1")    // wrong kind
	send("ebpf.unix", "unix_over_budget", "")    // slice not a registered workload
	if fired != 0 {
		t.Fatalf("fired on harmless events: %d", fired)
	}
	send("ebpf.unix", "unix_over_budget", "app1")
	if fired != 1 {
		t.Fatalf("did not fire: %d", fired)
	}
}
