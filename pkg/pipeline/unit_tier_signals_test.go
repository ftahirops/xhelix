package pipeline

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/snicheck"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L3: the no-SNI flag is decided at TCP close from connstate, only
// when snicheck AND the dpi SNI capture are active; otherwise the source is
// reported unavailable.
func TestUnitNoSNIFlagAtClose(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	p.SNICheck = snicheck.New(p.ConnTable, nil, snicheck.Config{})
	tup := connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 40010, DstAddr: netip.MustParseAddr("198.51.100.7"), DstPort: 443}
	connect := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "198.51.100.7", "dst_port": "443", "src_port": "40010"})
	feedConnstate(p.ConnTable, p.CGroupClassifier, connect)
	p.ConnTable.UpdateBytes(tup, 0, 600)
	closeEv := kev("ebpf.net", "net_close", 101, 200, map[string]string{"dst_ip": "198.51.100.7", "dst_port": "443", "src_port": "40010"})
	closeEv.Comm = "nginx"

	// dpi not running: flag never set, source unavailable.
	obs := p.unitObservation(closeEv)
	if obs.Signals&baseline.UnitSigTLSNoSNI != 0 || obs.SignalSources&baseline.UnitSigTLSNoSNI != 0 {
		t.Fatalf("no-SNI without SNI capture: %+v", obs)
	}
	p.UnitSNICapture = true
	p.UnitSNICaptureSince = connect.Time.Add(-time.Minute) // sniffer ran before the connect
	obs = p.unitObservation(closeEv)
	if obs.Signals&baseline.UnitSigTLSNoSNI == 0 || obs.SignalSources&baseline.UnitSigTLSNoSNI == 0 {
		t.Fatalf("no-SNI not flagged: signals=%b sources=%b", obs.Signals, obs.SignalSources)
	}
	// With an SNI attached it is not flagged.
	p.ConnTable.AttachSNI(tup, "api.example.com")
	if obs = p.unitObservation(closeEv); obs.Signals&baseline.UnitSigTLSNoSNI != 0 {
		t.Fatal("flagged despite SNI")
	}
	// Allowlisted comm (snicheck defaults) is not flagged.
	tup2 := connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 40011, DstAddr: netip.MustParseAddr("198.51.100.8"), DstPort: 443}
	c2 := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "198.51.100.8", "dst_port": "443", "src_port": "40011"})
	feedConnstate(p.ConnTable, p.CGroupClassifier, c2)
	p.ConnTable.UpdateBytes(tup2, 0, 600)
	cl2 := kev("ebpf.net", "net_close", 101, 200, map[string]string{"dst_ip": "198.51.100.8", "dst_port": "443", "src_port": "40011"})
	cl2.Comm = "apt"
	if obs = p.unitObservation(cl2); obs.Signals&baseline.UnitSigTLSNoSNI != 0 {
		t.Fatal("allowlisted comm flagged")
	}
	// Beacon off by default: not a source.
	if obs.SignalSources&baseline.UnitSigBeacon != 0 {
		t.Fatal("beacon reported as a source while disabled")
	}
}

// Handle threads a detector verdict (cloudmeta: shell-like caller of IMDS)
// into the unit window as a typed flag on that destination.
func TestHandleRecordsDetectorFlagPerDestination(t *testing.T) {
	p, img := unitPipelineFixture(t)
	var alerts []model.Alert
	p.Emit = func(a model.Alert) { alerts = append(alerts, a) }
	ev := kev("ebpf.net", "net_connect", 100, 100, map[string]string{"dst_ip": "169.254.169.254", "dst_port": "80", "src_port": "40020", "outbound": "true"})
	ev.Comm = "bash"
	// Forged flag-looking tags are ignored (flags are typed, not tags).
	ev.Tags["unit_signal"] = "beacon"
	p.Handle(context.Background(), ev)
	ws := p.UnitBaselineAgg.FlushAll()
	if len(ws) != 1 || ws[0].Subject.Version != img.SHA256 {
		t.Fatalf("windows %+v", ws)
	}
	d := ws[0].NetOut["169.254.169.254|80|tcp"]
	if d == nil || d.Signals[tier.FlagIMDSUnexpected] != 1 || d.Signals[tier.FlagBeacon] != 0 {
		t.Fatalf("dest %+v", d)
	}
	found := false
	for _, a := range alerts {
		found = found || a.RuleID == "metadata.access_by_unexpected"
	}
	if !found {
		t.Fatal("detector did not fire")
	}
	src := baseline.UnitSignalFromNames(ws[0].SignalSources)
	if src&baseline.UnitSigRecorded == 0 || src&baseline.UnitSigIMDSUnexpected == 0 || src&baseline.UnitSigBeacon != 0 {
		t.Fatalf("sources %v", ws[0].SignalSources)
	}
}
