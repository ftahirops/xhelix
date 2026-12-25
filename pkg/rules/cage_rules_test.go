package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The shipped cage rules fire on the verdict tags pkg/pipeline sets for a
// cgroup_move record, and only on those.
func TestCageRulesFireOnCgroupMoveVerdict(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatalf("load core ruleset: %v", err)
	}
	fired := map[string]int{}
	eng, err := NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatalf("compile core ruleset: %v", err)
	}
	send := func(sensor, kind, left string) {
		ev := model.NewEvent(sensor, model.SeverityWarn)
		ev.Tags["kind"] = kind
		if left != "" {
			ev.Tags["left_cage"] = left
		}
		eng.Eval(context.Background(), ev)
	}
	send("ebpf.cgroup", "cgroup_move", "false") // moved within its own slice
	send("ebpf.cgroup", "cgroup_move", "")      // not judged (no resolver)
	send("ebpf.spawn", "proc_spawn", "true")    // a forged tag on another event kind
	if len(fired) != 0 {
		t.Fatalf("cage rules fired on harmless events: %v", fired)
	}
	send("ebpf.cgroup", "cgroup_move", "true")
	if fired["workload_left_cage_slice"] != 1 || fired["workload_cgroup_move_unverified"] != 0 {
		t.Fatalf("after an escape: %v", fired)
	}
	send("ebpf.cgroup", "cgroup_move", "unknown")
	if fired["workload_cgroup_move_unverified"] != 1 || fired["workload_left_cage_slice"] != 1 {
		t.Fatalf("after an unverifiable move: %v", fired)
	}
}

// In the shipped default (detection.alert_mode: visibility) an incident-category
// rule with weight 50 only adds to a chain score and is swallowed below the
// threshold: a process leaving its cage slice raised NO alert on a real VM.
// A cage escape is a definitive fact, so it must be a hard_deny (emitted directly).
func TestCageEscapeRuleIsEmittedDirectly(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range core {
		if r.ID == "workload_left_cage_slice" {
			if r.Category != model.CategoryHardDeny {
				t.Fatalf("workload_left_cage_slice category = %v, want hard_deny", r.Category)
			}
			return
		}
	}
	t.Fatal("workload_left_cage_slice not found")
}

// Repeated cage denials fire only on the ledger's summary event, and only
// above the thresholds; a forged tag set on another sensor does nothing.
func TestCageRepeatedDenialsRule(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	fired := 0
	eng, err := NewEngine(func(a model.Alert) {
		if a.RuleID == "workload_cage_repeated_denials" {
			fired++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	send := func(sensor, kind, probing string) {
		ev := model.NewEvent(sensor, model.SeverityWarn)
		ev.Tags["kind"], ev.Tags["probing"] = kind, probing
		eng.Eval(context.Background(), ev)
	}
	send("cage.deny", "cage_deny_summary", "false") // a stray refusal
	send("cage.deny", "cage_deny_tuple", "true")    // per-destination record, not the summary
	send("ebpf.net", "cage_deny_summary", "true")   // forged on another sensor
	if fired != 0 {
		t.Fatalf("fired %d times on harmless input", fired)
	}
	send("cage.deny", "cage_deny_summary", "true")
	if fired != 1 {
		t.Fatalf("fired %d times, want 1", fired)
	}
}

// F14: UDP twin refusals alert only through their own kind, only from the
// cage.deny sensor, and one workload cannot flood the bus (per_key workload).
func TestCageTwinRefusalsRuleFiresAndIsRateLimitedPerWorkload(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	eng, err := NewEngine(func(a model.Alert) {
		if a.RuleID == "workload_cage_twin_refusals" {
			fired[a.Event.Tags["cage_workload"]]++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	send := func(sensor, kind, wl string) {
		ev := model.NewEvent(sensor, model.SeverityWarn)
		ev.Tags["kind"], ev.Tags["twin_probing"], ev.Tags["cage_workload"] = kind, "true", wl
		eng.Eval(context.Background(), ev)
	}
	send("cage.deny", "cage_deny_summary", "a") // wrong kind
	send("ebpf.net", "cage_twin_refusals", "a") // forged sensor
	if len(fired) != 0 {
		t.Fatalf("fired on harmless input: %v", fired)
	}
	for i := 0; i < 5; i++ {
		send("cage.deny", "cage_twin_refusals", "a")
	}
	send("cage.deny", "cage_twin_refusals", "b")
	if fired["a"] != 1 || fired["b"] != 1 {
		t.Fatalf("per-workload rate limit: %v", fired)
	}
}
