package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/beacon"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
)

func netEvent(kind, dst string) model.Event {
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Comm = 4242, "nginx"
	ev.Tags["kind"] = kind
	ev.Tags["dst_ip"] = dst
	ev.Tags["dst_port"] = "51515"
	ev.Tags["src_port"] = "443"
	if kind == "net_connect" {
		ev.Tags["outbound"] = "true"
		ev.Tags["dst_port"] = "443"
		delete(ev.Tags, "src_port")
	}
	return ev
}

// An accepted inbound connection names the REMOTE peer in dst_ip. An
// internet scanner on a threat feed connecting IN must not raise
// intel.bad_ip nor feed the (outbound) beacon detector; the same address as
// an outbound connect destination still does both.
func TestNetAcceptExcludedFromIntelAndBeacon(t *testing.T) {
	const scanner = "203.0.113.66"
	mgr := intel.NewManager(nil, "", nil)
	if mgr.AddStatic([]string{scanner}) != 1 {
		t.Fatal("seed bad ip")
	}
	det := beacon.New(beacon.Config{})
	var badIP int
	p := &Pipeline{IntelMgr: mgr, BeaconDet: det, Emit: func(a model.Alert) {
		if a.RuleID == "intel.bad_ip" {
			badIP++
		}
	}}
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		ev := netEvent("net_accept", scanner)
		ev.Tags["direction"] = "inbound"
		ev.Time = time.Unix(1_800_000_000+int64(i*60), 0)
		p.Handle(ctx, ev)
	}
	if badIP != 0 {
		t.Fatalf("inbound accept from scanner raised intel.bad_ip %d times", badIP)
	}
	if n := det.Stats().Observed; n != 0 {
		t.Fatalf("inbound accepts fed the beacon detector: observed=%d", n)
	}
	p.Handle(ctx, netEvent("net_connect", scanner))
	if badIP != 1 {
		t.Fatalf("outbound connect to bad ip: intel.bad_ip=%d want 1", badIP)
	}
	if n := det.Stats().Observed; n != 1 {
		t.Fatalf("outbound connect not observed by beacon detector: %d", n)
	}
}

// Fork-only records stay in the hot store and proctree but not in the cold
// archive (like ebpf.net); the exec record (ebpf.proc) still persists.
func TestShouldPersistColdExcludesFork(t *testing.T) {
	for sensor, want := range map[string]bool{
		"ebpf.fork": false, "ebpf.net": false, "heartbeat": false, "ebpf.self": false,
		"ebpf.proc": true, "ebpf.exit": true, "fim": true,
	} {
		if got := shouldPersistCold(model.Event{Sensor: sensor}); got != want {
			t.Errorf("shouldPersistCold(%s)=%v want %v", sensor, got, want)
		}
	}
}

// The fork record's header comm is the forking parent's, so the pipeline
// passes it to proctree: a bootstrap node whose comm differs (PID reused by
// another program) is not upgraded; a matching one is.
func TestForkRecordCommGuardsLegacyParentUpgrade(t *testing.T) {
	const parentStart = uint64(5_000_000_000)
	for _, tc := range []struct {
		forkComm    string
		wantUpgrade bool
	}{{"nginx", true}, {"xmrig", false}} {
		tree := proctree.New(100)
		tree.OnSpawn(proctree.Node{PID: 1, Comm: "systemd"})
		tree.OnSpawn(proctree.Node{PID: 100, PPID: 1, Comm: "nginx", Image: "/usr/sbin/nginx",
			BootstrapStartBootNS: parentStart, BootstrapStartTickNS: 10_000_000})
		p := &Pipeline{ProcTree: tree, Emit: func(model.Alert) {}}
		ev := model.NewEvent("ebpf.fork", model.SeverityInfo)
		ev.Tags["kind"] = "proc_fork"
		ev.PID, ev.TID, ev.ParentPID, ev.Comm, ev.CGroupID = 101, 101, 100, tc.forkComm, 7
		ev.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: parentStart + 9_000_000_000,
			EventBootNS: parentStart + 9_000_000_001, PIDNamespaceID: 4026531836,
			ParentStartBootNS: parentStart + 4_000_000, ParentPIDNamespaceID: 4026531836, ParentCGroupID: 7}
		p.Handle(context.Background(), ev)
		if got := tree.Stats().IdentityUpgrades == 1; got != tc.wantUpgrade {
			t.Fatalf("fork comm %q: upgraded=%v want %v", tc.forkComm, got, tc.wantUpgrade)
		}
	}
}
