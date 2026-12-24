package rules

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The cage_pivot rules fire only on the verdict tags the pipeline derives.
func TestCagePivotRules(t *testing.T) {
	fired := map[string]int{}
	eng := cageEngine(t, fired)
	send := func(sensor string, tags map[string]string) {
		ev := model.NewEvent(sensor, model.SeverityInfo)
		ev.PID = 77
		for k, v := range tags {
			ev.Tags[k] = v
		}
		eng.Eval(context.Background(), ev)
	}

	// harmless events
	send("ebpf.net", map[string]string{"kind": "net_connect", "dst_ip": "127.0.0.1"})
	send("ebpf.proc", map[string]string{"kind": "proc_spawn", "persist_via": ""})
	send("ebpf.proc", map[string]string{"kind": "proc_spawn", "persist_via": "crontab"}) // no workload tag
	if fired["workload_connects_uncaged_local_listener"] != 0 || fired["workload_installs_scheduled_job"] != 0 {
		t.Fatalf("fired for harmless events: %v", fired)
	}

	send("ebpf.net", map[string]string{"kind": "net_connect", "pivot_listener": "uncaged", "cage_workload": "app1"})
	if fired["workload_connects_uncaged_local_listener"] != 1 {
		t.Fatalf("uncaged loopback listener did not fire: %v", fired)
	}
	send("ebpf.proc", map[string]string{"kind": "proc_spawn", "persist_via": "crontab", "cage_workload": "app1"})
	if fired["workload_installs_scheduled_job"] != 1 {
		t.Fatalf("scheduled-job install did not fire: %v", fired)
	}
}
