package pipeline

import (
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/snicheck"
)

// Review fix 2: "no SNI" is observed only for a flow tracked from its
// connect while the dpi sniffer ran, on a port the sniffer captures;
// otherwise it is recorded as unobserved (never as no-SNI, never as clean).
func TestUnitNoSNIOnlyForTrackedCapturedFlows(t *testing.T) {
	type tc struct {
		name      string
		port      string
		connect   bool          // flow row created by connect (else by bytes)
		sinceSkew time.Duration // capture start relative to the connect
		wantNoSNI bool
	}
	for i, c := range []tc{
		{"tracked 443", "443", true, -time.Minute, true},
		{"connect before sniffer start", "443", true, time.Minute, false},
		{"joined mid-flow (no connect row)", "443", false, -time.Minute, false},
		{"port not captured by dpi (8443)", "8443", true, -time.Minute, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, _ := unitPipelineFixture(t)
			p.SNICheck = snicheck.New(p.ConnTable, nil, snicheck.Config{})
			p.UnitSNICapture = true
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)})
			var port uint16 = 443
			if c.port == "8443" {
				port = 8443
			}
			tags := map[string]string{"dst_ip": ip.String(), "dst_port": c.port, "src_port": "40100"}
			connect := kev("ebpf.net", "net_connect", 101, 200, tags)
			p.UnitSNICaptureSince = connect.Time.Add(c.sinceSkew)
			tup := connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 40100, DstAddr: ip, DstPort: port}
			if c.connect {
				feedConnstate(p.ConnTable, p.CGroupClassifier, connect)
				p.ConnTable.UpdateBytes(tup, 0, 600)
			} else {
				p.ConnTable.UpdateBytesAttributed(tup, 0, 600, connstate.ConnectEvent{Time: connect.Time, PID: 101, Comm: "nginx"})
			}
			closeEv := kev("ebpf.net", "net_close", 101, 200, tags)
			closeEv.Comm = "nginx"
			obs := p.unitObservation(closeEv)
			gotNoSNI := obs.Signals&baseline.UnitSigTLSNoSNI != 0
			gotUnobs := obs.Signals&baseline.UnitSigTLSSNIUnobserved != 0
			if gotNoSNI != c.wantNoSNI || gotUnobs == c.wantNoSNI {
				t.Fatalf("no_sni=%v unobserved=%v (want no_sni=%v)", gotNoSNI, gotUnobs, c.wantNoSNI)
			}
		})
	}
}

// Review fix 1: the dns_attribution source bit is only set through the
// PID-attributed DNS hook (nothing sets it today).
func TestUnitDNSAttributionSourceBit(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	ev := kev("ebpf.net", "net_connect", 101, 200, map[string]string{"dst_ip": "198.51.100.7", "dst_port": "443"})
	if obs := p.unitObservation(ev); obs.SignalSources&baseline.UnitSigDNSAttribution != 0 {
		t.Fatal("dns attribution reported without a PID-attributed DNS source")
	}
	p.UnitDNSAttribution = func(e model.Event) bool { return e.PID == 101 }
	if obs := p.unitObservation(ev); obs.SignalSources&baseline.UnitSigDNSAttribution == 0 {
		t.Fatal("hook not honoured")
	}
}
