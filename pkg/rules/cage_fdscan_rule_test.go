package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// workload_socket_not_in_policy fires only on the fd scanner's record, and is
// hard_deny so the default visibility mode emits it.
func TestSocketNotInPolicyRule(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range core {
		if r.ID == "workload_socket_not_in_policy" && r.Category != model.CategoryHardDeny {
			t.Fatalf("category = %v, want hard_deny", r.Category)
		}
	}
	fired := 0
	eng, err := NewEngine(func(a model.Alert) {
		if a.RuleID == "workload_socket_not_in_policy" {
			fired++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	send := func(sensor, kind string) {
		ev := model.NewEvent(sensor, model.SeverityHigh)
		ev.Tags["kind"] = kind
		eng.Eval(context.Background(), ev)
	}
	send("ebpf.net", "cage_fd_unallowed") // forged kind on another sensor
	send("cage.fdscan", "something_else") // wrong kind
	if fired != 0 {
		t.Fatalf("fired on harmless events: %d", fired)
	}
	send("cage.fdscan", "cage_fd_unallowed")
	if fired != 1 {
		t.Fatalf("did not fire on the scanner's record: %d", fired)
	}
}
