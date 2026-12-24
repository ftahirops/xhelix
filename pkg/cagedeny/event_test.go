package cagedeny

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestToModelAttributesToTheWorkload(t *testing.T) {
	ev := ToModel(Event{Workload: "app1", Kind: "summary", Denied: 25, Tuples: 4, Novel: 1, Total: 99, Evicted: 3}, "h")
	if ev.Sensor != Sensor || ev.Comm != "app1" || ev.Tags["src_workload"] != "app1" || ev.Tags["kind"] != "cage_deny_summary" ||
		ev.Tags["denied"] != "25" || ev.Tags["denied_total"] != "99" || ev.Tags["evicted"] != "3" || ev.Severity != model.SeverityWarn {
		t.Fatalf("summary: %+v", ev)
	}
	if ev.Tags["probing"] != "true" {
		t.Fatal("25 refusals in one interval must be probing")
	}
	for _, c := range []struct {
		denied uint64
		novel  int
		want   string
	}{{19, 2, "false"}, {20, 0, "true"}, {1, 3, "true"}, {0, 0, "false"}} {
		if got := ToModel(Event{Workload: "a", Kind: "summary", Denied: c.denied, Novel: c.novel}, "h").Tags["probing"]; got != c.want {
			t.Errorf("denied=%d novel=%d probing=%s want %s", c.denied, c.novel, got, c.want)
		}
	}
	tup := ToModel(Event{Workload: "app1", Kind: "tuple", Denied: 2, Tuple: tup("1.0.0.1", 443, 2, 0)}, "h")
	if tup.Tags["denied_ip"] != "1.0.0.1" || tup.Tags["denied_port"] != "443" || tup.Tags["denied_proto"] != "tcp" || tup.Tags["probing"] != "" {
		t.Fatalf("tuple: %+v", tup.Tags)
	}
	// Never shaped like a flow: learning and egress consumers key on dst_*.
	if _, ok := tup.Tags["dst_ip"]; ok {
		t.Fatal("denied destination leaked into dst_ip")
	}
}
