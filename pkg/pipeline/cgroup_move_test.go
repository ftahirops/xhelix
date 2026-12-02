package pipeline

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func moveEvent(slice, target string) model.Event {
	ev := model.NewEvent("ebpf.cgroup", model.SeverityWarn)
	ev.Tags["kind"], ev.Tags["src_slice_id"], ev.Tags["target_pid"] = "cgroup_move", slice, target
	ev.Tags["left_cage"], ev.Tags["dst_workload"] = "false", "forged" // must be discarded
	return ev
}

func TestEnrichCgroupMove(t *testing.T) {
	old := procCgroupPath
	defer func() { procCgroupPath = old }()
	paths := map[uint64]string{
		100: "/",                                                // escaped to the root cgroup
		101: "/system.slice/cron.service",                       // escaped to an unrelated unit
		102: "/xhelix.slice/xhelix-app1.slice/app1.service/sub", // moved within its own slice
		103: "/xhelix.slice/xhelix-app2.slice/app2.service",     // moved into ANOTHER workload
		104: "/xhelix.slice/xhelix-ghost.slice/x.service",       // under the cage root, no workload
	}
	procCgroupPath = func(pid uint64) (string, bool) { p, ok := paths[pid]; return p, ok }
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{
		ByCgroupPath: func(path string) (string, bool) {
			for _, n := range []string{"app1", "app2"} {
				s := "/xhelix.slice/xhelix-" + n + ".slice"
				if path == s || strings.HasPrefix(path, s+"/") {
					return n, true
				}
			}
			return "", false
		},
		BySliceID: func(id uint64) (string, bool) {
			if id == 46 {
				return "app1", true
			}
			return "", false
		},
	}}
	cases := []struct {
		name, slice, target string
		left, src, dst      string
		critical            bool
	}{
		{"escape to root", "46", "100", "true", "app1", "", true},
		{"escape to another unit", "46", "101", "true", "app1", "", true},
		{"move inside own slice", "46", "102", "false", "app1", "app1", false},
		{"move into another workload", "46", "103", "true", "app1", "app2", true},
		{"move into an unregistered cage slice", "46", "104", "true", "app1", "", true},
		{"target already gone", "46", "999", "unknown", "app1", "", false},
		{"mover slice not a workload", "77", "100", "unknown", "", "", false},
		{"malformed slice id", "x", "100", "unknown", "", "", false},
		{"zero target", "46", "0", "unknown", "", "", false},
	}
	for _, c := range cases {
		ev := moveEvent(c.slice, c.target)
		p.enrichCgroupMove(&ev)
		if ev.Tags["left_cage"] != c.left || ev.Tags["src_workload"] != c.src || ev.Tags["dst_workload"] != c.dst {
			t.Errorf("%s: left_cage=%q src=%q dst=%q, want %q %q %q", c.name, ev.Tags["left_cage"], ev.Tags["src_workload"], ev.Tags["dst_workload"], c.left, c.src, c.dst)
		}
		if (ev.Severity == model.SeverityCritical) != c.critical {
			t.Errorf("%s: severity=%v, critical wanted=%v", c.name, ev.Severity, c.critical)
		}
	}
	// Not a cgroup_move event: untouched.
	other := model.NewEvent("ebpf.spawn", model.SeverityInfo)
	other.Tags["kind"], other.Tags["left_cage"] = "proc_spawn", "x"
	p.enrichCgroupMove(&other)
	if other.Tags["left_cage"] != "x" {
		t.Error("an unrelated event was modified")
	}
	// No resolver: the forged tags are still removed, nothing is asserted.
	bare := &Pipeline{}
	ev := moveEvent("46", "100")
	bare.enrichCgroupMove(&ev)
	if _, ok := ev.Tags["left_cage"]; ok || ev.Tags["dst_workload"] != "" {
		t.Errorf("without a resolver the event kept sensor-supplied verdict tags: %v", ev.Tags)
	}
}
