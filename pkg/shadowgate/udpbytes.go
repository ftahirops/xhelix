package shadowgate

import (
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

// udpBytesDest reduces a net_bytes event to the outbound UDP destination
// ("ip|port") it proves traffic to, or false. Only a UDP byte event whose
// flow the connection tracker KNOWS to be outbound counts (F4): an inbound
// flow or an unknown-direction flow is not a destination of this unit.
//
// The shadow judges connects, not datagrams: a sendto on an unconnected UDP
// socket produces byte events but no connect decision. This function is how
// the gate learns that such traffic existed, so it can name the coverage gap
// instead of passing silently.
func udpBytesDest(ev *model.Event, obs *baseline.UnitObservation) (string, bool) {
	if ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_bytes" || ev.Tags["protocol"] != "udp" || ev.Tags["dir"] != "out" {
		return "", false
	}
	if !obs.FlowKnown || obs.FlowInbound {
		return "", false
	}
	a, err := netip.ParseAddr(ev.Tags["dst_ip"])
	if err != nil {
		return "", false
	}
	port := parsePort(ev.Tags["dst_port"])
	if port == 0 {
		return "", false
	}
	return a.WithZone("").Unmap().String() + "|" + strconv.Itoa(int(port)), true
}

// observeUDPBytes records the evidence on the open window.
func (i *instance) observeUDPBytes(dst string) {
	i.mu.RLock()
	i.cur.noteUDPBytes(dst)
	i.mu.RUnlock()
}
