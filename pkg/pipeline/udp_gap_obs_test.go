package pipeline

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

type obsCapture struct{ got []baseline.UnitObservation }

func (c *obsCapture) ObserveUnitEvent(_ model.Event, o baseline.UnitObservation) {
	c.got = append(c.got, o)
}

// UDPTAG (c): the shadow names a coverage gap for an unconnected UDP sendto
// only when the observation it is handed says the flow is a KNOWN outbound
// flow (pkg/shadowgate udpBytesDest). This drives the real pipeline path
// (observeNetFlow -> connstate -> unitFlowContext) with the kernel's actual
// record for sendto(sock, ..., dest): a net_bytes with udp_unconnected and a
// destination but no preceding connect. The first datagram of an unbound
// socket is a send, so connstate must call the flow outbound; a receive-first
// flow stays unknown and is not claimed.
func TestUnconnectedUDPSendReachesTheShadowAsKnownOutbound(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	cap := &obsCapture{}
	p.UnitShadow = cap
	send := kev("ebpf.net", "net_bytes", 101, 200, map[string]string{
		"dst_ip": "127.0.0.1", "dst_port": "41001", "src_port": "50321",
		"protocol": "udp", "udp_unconnected": "true", "dir": "out", "bytes": "5"})
	p.observeNetFlow(&send)
	p.observeUnitBaselineWithSignals(send, 0)
	if len(cap.got) != 1 {
		t.Fatalf("shadow sink saw %d observations, want 1", len(cap.got))
	}
	if o := cap.got[0]; !o.FlowKnown || o.FlowInbound {
		t.Fatalf("unconnected UDP first send is not a known outbound flow: FlowKnown=%v FlowInbound=%v (tags %v)", o.FlowKnown, o.FlowInbound, send.Tags)
	}
	recv := kev("ebpf.net", "net_bytes", 101, 200, map[string]string{
		"dst_ip": "127.0.0.1", "dst_port": "41099", "src_port": "50322",
		"protocol": "udp", "udp_unconnected": "true", "dir": "in", "bytes": "5"})
	p.observeNetFlow(&recv)
	p.observeUnitBaselineWithSignals(recv, 0)
	if o := cap.got[len(cap.got)-1]; o.FlowKnown && !o.FlowInbound {
		t.Fatalf("a receive-first unconnected UDP flow must not be claimed outbound")
	}
}

// The same through Handle with nothing but a connection table and the sink:
// this is what the tests/vm/kgate harness runs on the VM.
func TestHandleMinimalPipelineStampsUDPFlowForTheShadow(t *testing.T) {
	cap := &obsCapture{}
	p := &Pipeline{ConnTable: connstate.New(0), UnitShadow: cap}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = 4242
	e.Tags["kind"] = "net_bytes"
	for k, v := range map[string]string{"dst_ip": "127.0.0.1", "dst_port": "41001", "src_port": "50321",
		"protocol": "udp", "udp_unconnected": "true", "dir": "out", "bytes": "5"} {
		e.Tags[k] = v
	}
	p.Handle(context.Background(), e)
	if len(cap.got) != 1 || !cap.got[0].FlowKnown || cap.got[0].FlowInbound {
		t.Fatalf("observations %+v", cap.got)
	}
}
