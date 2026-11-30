package pipeline

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestFeedConnstateCloseTransitionsMatchingTCPFlow(t *testing.T) {
	tab := connstate.New(8)
	tup := connstate.Tuple{
		Proto: connstate.ProtoTCP, SrcPort: 51000,
		DstAddr: netip.MustParseAddr("2001:db8::1"), DstPort: 443,
	}
	now := time.Unix(456, 0)
	tab.OnConnect(connstate.ConnectEvent{Time: now.Add(-time.Second), PID: 9, Tuple: tup})
	ev := model.Event{Time: now, Sensor: "ebpf.net", Tags: map[string]string{
		"kind": "net_close", "dst_ip": "2001:db8::1", "dst_port": "443", "src_port": "51000", "protocol": "tcp",
	}}
	(&Pipeline{ConnTable: tab}).Handle(context.Background(), ev)
	got, ok := tab.Lookup(tup)
	if !ok || got.State != connstate.StateClosed || !got.ClosedAt.Equal(now) {
		t.Fatalf("close event did not transition flow: %+v, found=%v", got, ok)
	}
}

func TestFeedConnstateCloseTransitionsMatchingUDPFlow(t *testing.T) {
	tab := connstate.New(8)
	tup := connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: 53000, DstAddr: netip.MustParseAddr("192.0.2.53"), DstPort: 53}
	now := time.Unix(457, 0)
	tab.UpdateBytesAttributed(tup, 0, 10, connstate.ConnectEvent{Time: now.Add(-time.Second), PID: 10})
	ev := model.Event{Time: now, Sensor: "ebpf.net", Tags: map[string]string{"dst_ip": "192.0.2.53", "dst_port": "53", "src_port": "53000", "protocol": "udp"}}
	ev.Tags["kind"] = "net_udp_close"
	(&Pipeline{ConnTable: tab}).Handle(context.Background(), ev)
	got, ok := tab.Lookup(tup)
	if !ok || got.State != connstate.StateClosed || !got.ClosedAt.Equal(now) {
		t.Fatalf("UDP close did not transition flow: %+v, found=%v", got, ok)
	}
}
