package shadowgate

import (
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

// isUDPDatagramOut reports whether ev is an outbound UDP byte record: a
// datagram the kernel cage's sendmsg/connect hooks judge (measured, VM 154:
// a sendto outside the allow set is EPERM, also the reply of a bound UDP
// server to a client outside it).
func isUDPDatagramOut(ev *model.Event) bool {
	return ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_bytes" && ev.Tags["protocol"] == "udp" && ev.Tags["dir"] == "out"
}

// udpPeer returns the remote end of a datagram record: dst_* on a record of an
// outbound flow, peer_* where the pipeline moved it (an inbound flow or one
// whose origin was never observed, see pkg/pipeline/netflow.go). Both are the
// destination of the datagram, which is what the kernel hook judges.
func udpPeer(ev *model.Event) (netip.Addr, uint16) {
	ip, port := ev.Tags["dst_ip"], ev.Tags["dst_port"]
	if ip == "" {
		ip, port = ev.Tags["peer_ip"], ev.Tags["peer_port"]
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, 0
	}
	return a.WithZone("").Unmap(), parsePort(port)
}

// udpBytesDest reduces a datagram whose flow direction the connection
// tracker could NOT establish to the "ip|port" it names, so the gate can
// report a named coverage gap instead of passing silently. A datagram of a
// KNOWN flow (outbound, or the reply of a bound server on an inbound flow) is
// not a gap: Convert turns it into an egress decision judged like a connect.
func udpBytesDest(ev *model.Event, obs *baseline.UnitObservation) (string, bool) {
	if !isUDPDatagramOut(ev) || obs.FlowKnown {
		return "", false
	}
	a, port := udpPeer(ev)
	if !a.IsValid() || port == 0 {
		return "", false
	}
	return a.String() + "|" + strconv.Itoa(int(port)), true
}

// udpDatagramObservation is the egress observation of an outbound datagram of
// a flow whose direction is known. A record with no usable destination is
// returned with an invalid address: Eval reports it Unattributed (counted,
// listed, degrades the window), never allowed.
func udpDatagramObservation(ev *model.Event, obs *baseline.UnitObservation) (Observation, bool) {
	if !isUDPDatagramOut(ev) {
		return Observation{}, false
	}
	a, port := udpPeer(ev)
	if a.IsValid() && port != 0 && !obs.FlowKnown {
		return Observation{}, false // direction not established: a named gap (udpBytesDest)
	}
	return Observation{Kind: KindEgress, Addr: a, Port: port, Proto: protoUDP, Datagram: true}, true
}

// observeUDPBytes records the evidence on the open window.
func (i *instance) observeUDPBytes(dst string) {
	i.mu.RLock()
	i.cur.noteUDPBytes(dst)
	i.mu.RUnlock()
}

// UDPGapDest is udpBytesDest for callers outside the package (the
// tests/vm/kgate differential): the "ip|port" of an outbound UDP byte event
// whose flow direction is unknown and which the shadow therefore reports as a
// named coverage gap. obs must be the observation the production pipeline
// built for ev.
func UDPGapDest(ev *model.Event, obs *baseline.UnitObservation) (string, bool) {
	return udpBytesDest(ev, obs)
}
