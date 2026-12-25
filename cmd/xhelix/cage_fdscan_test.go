package main

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepivot"
)

func TestCageFDScanEventTags(t *testing.T) {
	ev := cageFDScanEvent(cagepivot.FDFinding{Workload: "app1", PID: 42, Comm: "worker",
		Local:  netip.MustParseAddrPort("10.0.0.5:40000"),
		Remote: netip.MustParseAddrPort("203.0.113.9:443")}, "h1")
	if ev.Sensor != "cage.fdscan" || ev.PID != 42 || ev.Tags["kind"] != "cage_fd_unallowed" ||
		ev.Tags["cage_workload"] != "app1" || ev.Tags["fd_remote"] != "203.0.113.9:443" || ev.Tags["dst_ip"] != "" {
		t.Fatalf("%+v", ev)
	}
}
