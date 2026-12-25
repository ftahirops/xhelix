package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func cageEngine(t *testing.T, fired map[string]int) *Engine {
	t.Helper()
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatalf("load core ruleset: %v", err)
	}
	eng, err := NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatalf("compile core ruleset: %v", err)
	}
	return eng
}

// workload_runs_as_root fires for uid 0 inside a workload slice, and only then.
func TestWorkloadRunsAsRootRule(t *testing.T) {
	fired := map[string]int{}
	eng := cageEngine(t, fired)
	send := func(uid uint32, workload string) {
		ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
		ev.PID, ev.UID = 4242, uid
		if workload != "" {
			ev.Tags["cage_workload"] = workload
		}
		eng.Eval(context.Background(), ev)
	}
	send(1001, "app1") // non-root workload process
	send(33, "app1")
	send(0, "") // root outside any workload (the host's own processes)
	if fired["workload_runs_as_root"] != 0 {
		t.Fatalf("fired for a harmless event: %v", fired)
	}
	send(0, "app1")
	if fired["workload_runs_as_root"] != 1 {
		t.Fatalf("a root process of a workload slice did not fire: %v", fired)
	}
}

// The unix-socket rules fire only on the verdict tags the pipeline derives.
func TestUnixConnectRules(t *testing.T) {
	fired := map[string]int{}
	eng := cageEngine(t, fired)
	send := func(sensor, connect, risk string) {
		ev := model.NewEvent(sensor, model.SeverityInfo)
		ev.PID = 77
		ev.Tags["unix_connect"] = connect
		if risk != "" {
			ev.Tags["unix_risk"] = risk
		}
		eng.Eval(context.Background(), ev)
	}
	send("ebpf.unix", "true", "")       // allowlisted: no risk tag
	send("ebpf.unix", "false", "high")  // not a unix connect
	send("ebpf.spawn", "true", "high") // wrong sensor
	if len(fired) != 0 {
		t.Fatalf("fired on harmless events: %v", fired)
	}
	send("ebpf.unix", "true", "unlisted")
	if fired["workload_unix_connect_unlisted"] != 1 || fired["workload_unix_connect_high_risk"] != 0 {
		t.Fatalf("after an unlisted socket: %v", fired)
	}
	send("ebpf.unix", "true", "high")
	if fired["workload_unix_connect_high_risk"] != 1 || fired["workload_unix_connect_unlisted"] != 1 {
		t.Fatalf("after a high-risk socket: %v", fired)
	}
}
