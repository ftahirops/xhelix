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
