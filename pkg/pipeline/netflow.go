package pipeline

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

// P2b-B flow attribution. Every ebpf.net flow record (connect, accept, bytes,
// close) is resolved against connstate's flow-origin model and stamped:
//
//	flow_origin          connect | accept | unknown | unknown_bidirectional | bidirectional
//	flow_direction       outbound | inbound | unknown | bidirectional
//	                     (derived from the origin only; bidirectional = unconnected
//	                     UDP seen both ways on an ephemeral port: outbound-CAPABLE,
//	                     not proven outbound)
//	flow_origin_basis    connect_event | accept_event | udp_first_send |
//	                     udp_first_recv_bound | udp_first_recv_unbound |
//	                     udp_bidirectional | preexisting
//
// Invariant for every consumer downstream: the dst_ip / dst_port tags exist
// ONLY on records of OUTBOUND (or bidirectional) flows. For an accepted flow, or
// one whose origin was never observed, they are moved to peer_ip / peer_port (socket
// perspective: the remote end), so nothing that reads dst_* as "a destination
// this host chose" (threat intel, beacon, ledger, flow stats, endpoint /
// peer baselines, asset classes, L1 outbound features, ...) can mistake a
// client that connected to us for an outbound destination. The explicit gate
// flowOutbound is used where a consumer does not depend on dst_*.

const (
	tagFlowOrigin    = "flow_origin"
	tagFlowDirection = "flow_direction"
	tagFlowBasis     = "flow_origin_basis"
)

func isFlowKind(kind string) bool {
	switch kind {
	case "net_connect", "net_accept", "net_bytes", "net_close", "net_udp_close":
		return true
	}
	return false
}

// flowAttribution is the process attribution carried by a flow record.
func flowAttribution(classifier *cgroupclass.Classifier, ev model.Event) connstate.ConnectEvent {
	ae := connstate.ConnectEvent{
		Time: ev.Time, PID: ev.PID, PPID: ev.ParentPID, Comm: ev.Comm,
		Exe: ev.Image, ExeSHA: ev.Tags["exe_sha256"],
	}
	if ev.KernelIdentity != nil {
		ae.StartBootNS = ev.KernelIdentity.StartBootNS
		ae.BootNS = ev.KernelIdentity.EventBootNS
	}
	if a, err := netip.ParseAddr(ev.Tags["local_ip"]); err == nil {
		ae.LocalAddr = a
	}
	ae.UDPBound = ev.Tags["udp_bound"] == "true"
	if classifier != nil && ev.PID != 0 {
		info := classifier.Classify(ev.PID)
		ae.CGroupClass, ae.Unit, ae.UserID = info.Class, info.Unit, info.UserID
	} else {
		switch ev.Tags["cgroup_class"] {
		case "user":
			ae.CGroupClass = cgroupclass.ClassUser
		case "system":
			ae.CGroupClass = cgroupclass.ClassSystem
		case "container":
			ae.CGroupClass = cgroupclass.ClassContainer
		case "kernel":
			ae.CGroupClass = cgroupclass.ClassKernel
		}
		ae.Unit, ae.UserID = ev.Tags["cgroup_unit"], ev.Tags["cgroup_user_id"]
	}
	return ae
}

// flowTuple is the socket-perspective tuple of a flow record (dst = remote
// peer, SrcPort = local port); DstAddr is invalid when the record has no peer.
func flowTuple(ev model.Event, defaultProto connstate.Proto) connstate.Tuple {
	t := connstate.Tuple{Proto: defaultProto}
	switch ev.Tags["protocol"] {
	case "udp":
		t.Proto = connstate.ProtoUDP
	case "tcp":
		t.Proto = connstate.ProtoTCP
	}
	ip, port := flowPeer(ev)
	if a, err := netip.ParseAddr(ip); err == nil {
		t.DstAddr = a
	}
	if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		t.DstPort = uint16(n)
	}
	if n, err := strconv.ParseUint(ev.Tags["src_port"], 10, 16); err == nil {
		t.SrcPort = uint16(n)
	}
	return t
}

// flowPeer returns the remote end of a flow record whether the pipeline has
// already moved it to peer_* (non-outbound flow) or it is still dst_*.
func flowPeer(ev model.Event) (ip, port string) {
	if ip = ev.Tags["dst_ip"]; ip != "" {
		return ip, ev.Tags["dst_port"]
	}
	return ev.Tags["peer_ip"], ev.Tags["peer_port"]
}

// observeNetFlow resolves a flow record's origin/direction (feeding the
// connstate row for accept/bytes/close) and stamps it. Without a ConnTable
// nothing is known: bytes/close records stay unstamped and flowOutbound is
// permissive (legacy behaviour; the daemon always has a ConnTable).
func (p *Pipeline) observeNetFlow(ev *model.Event) {
	if ev.Sensor != "ebpf.net" || !isFlowKind(ev.Tags["kind"]) {
		return
	}
	kind := ev.Tags["kind"]
	if kind == "net_connect" {
		// A connect event IS the outbound origin; the row is fed later.
		ev.Tags[tagFlowOrigin], ev.Tags[tagFlowDirection], ev.Tags[tagFlowBasis] = "connect", "outbound", "connect_event"
		return
	}
	if p.ConnTable == nil {
		return
	}
	att := flowAttribution(p.CGroupClassifier, *ev)
	tup := flowTuple(*ev, connstate.ProtoTCP)
	info := connstate.FlowInfo{Basis: "none"}
	var nbytes uint64
	switch kind {
	case "net_accept":
		info = connstate.FlowInfo{Origin: connstate.OriginAccept, Direction: connstate.DirInbound, Basis: "accept_event", Tracked: true}
		if tup.DstAddr.IsValid() && tup.SrcPort != 0 {
			att.Tuple = tup
			p.ConnTable.OnAccept(att)
		}
	case "net_bytes":
		nbytes = parseUint(ev.Tags["bytes"])
		dir := uint8(0)
		if ev.Tags["dir"] == "in" {
			dir = 1
		}
		switch {
		case tup.DstAddr.IsValid() && nbytes > 0:
			info = p.ConnTable.ObserveData(tup, dir, nbytes, ev.Tags["udp_unconnected"] == "true", att)
		case !tup.DstAddr.IsValid() && tup.Proto == connstate.ProtoUDP:
			// recv()/read() on an unconnected UDP socket (NULL msg_name): the
			// peer is unrecoverable. Counted, never guessed.
			p.ConnTable.NoteUDPPeerUnknown(nbytes)
			nbytes = 0
		}
	case "net_close", "net_udp_close":
		info = p.ConnTable.ObserveClose(tup, ev.Time, att)
	}
	if info.Basis == "" {
		info.Basis = "none"
	}
	if nbytes > 0 {
		p.ConnTable.NoteFlowBytes(info.Direction, nbytes)
	}
	// Stamp on the sensor's map (like every other stamp in Handle), so the
	// caller sees origin/direction on the event it passed in.
	ev.Tags[tagFlowOrigin] = info.Origin.String()
	ev.Tags[tagFlowDirection] = info.Direction.String()
	ev.Tags[tagFlowBasis] = info.Basis
	if info.Direction != connstate.DirOutbound && info.Direction != connstate.DirBidirectional {
		// dst_* only ever describes an outbound destination (see above): move
		// it to peer_* IN PLACE. This is safe in the daemon because the event
		// is decoded fresh per ring-buffer record, handed over the sensor
		// channel and never touched by the sensor again (single consumer:
		// Pipeline.Run), and Handle already stamps this same map throughout.
		// It replaces a full per-event clone of the tag map. Callers that keep
		// a record as ground truth (tests, the VM harness) clone it first.
		for _, k := range [...][2]string{{"dst_ip", "peer_ip"}, {"dst_port", "peer_port"}} {
			if v, ok := ev.Tags[k[0]]; ok {
				if ev.Tags[k[1]] == "" {
					ev.Tags[k[1]] = v
				}
				delete(ev.Tags, k[0])
			}
		}
		p.ConnTable.NoteWithheld(info.Direction)
	}
}

// guardConsumer is the REAL guard behind accepted_counted_outbound: every
// outbound-oriented consumer block calls it after its gate; a flow record whose
// direction is neither outbound nor bidirectional reaching the block is counted
// in consumer_saw_non_outbound (must be 0). net_connect is outbound by
// definition and is never counted.
func (p *Pipeline) guardConsumer(ev model.Event, consumer string) {
	if p.ConnTable == nil || ev.Sensor != "ebpf.net" {
		return
	}
	switch ev.Tags["kind"] {
	case "net_accept", "net_bytes", "net_close", "net_udp_close":
		switch ev.Tags[tagFlowDirection] {
		case "outbound", "bidirectional":
		default:
			p.ConnTable.NoteConsumerNonOutbound(consumer)
		}
	}
}

// flowOutbound reports whether ev may feed an outbound-oriented consumer
// (threat intel, beacon, egress ledger, flow stats, egress observer, ...).
// Connects are outbound by definition; accepts never; byte/close records only
// when their flow's origin is a connect. Unknown-origin flows are NOT
// outbound for detection purposes. An accepted flow that would be allowed is
// refused and counted (connstate accepted_counted_outbound, must stay 0).
func (p *Pipeline) flowOutbound(ev model.Event) bool {
	if ev.Sensor != "ebpf.net" {
		return true
	}
	switch ev.Tags["kind"] {
	case "net_accept":
		return false
	case "net_bytes", "net_close", "net_udp_close":
		if p.ConnTable == nil {
			return true // no flow knowledge at all (legacy / unit-test pipeline)
		}
		origin := connstate.OriginUnknown
		switch ev.Tags[tagFlowOrigin] {
		case "connect":
			origin = connstate.OriginConnect
		case "accept":
			origin = connstate.OriginAccept
		case "unknown_bidirectional":
			origin = connstate.OriginAmbiguous
		case "bidirectional":
			origin = connstate.OriginBidirectional
		}
		dir := connstate.DirUnknown
		switch ev.Tags[tagFlowDirection] {
		case "outbound":
			dir = connstate.DirOutbound
		case "inbound":
			dir = connstate.DirInbound
		case "bidirectional":
			dir = connstate.DirBidirectional
		}
		return p.ConnTable.AuditOutbound(connstate.FlowInfo{Origin: origin, Direction: dir})
	}
	return true
}

// threatListUncertainFlow matches the peer of an unknown-direction flow against
// the threat lists and counts listed peers of inbound flows (see the call site
// in Handle for the policy).
func (p *Pipeline) threatListUncertainFlow(ev *model.Event) {
	if p.IntelMgr == nil || ev.Sensor != "ebpf.net" || !isFlowKind(ev.Tags["kind"]) {
		return
	}
	dir := ev.Tags[tagFlowDirection]
	if dir != "unknown" && dir != "inbound" {
		return
	}
	ip := net.ParseIP(ev.Tags["peer_ip"])
	if ip == nil || !p.IntelMgr.IsBad(ip) {
		return
	}
	if dir == "inbound" {
		if ev.Tags["kind"] == "net_accept" && p.ConnTable != nil {
			p.ConnTable.NoteInboundListedPeer()
		}
		return
	}
	ae := *ev
	ae.Tags = make(map[string]string, len(ev.Tags)+2)
	for k, v := range ev.Tags {
		ae.Tags[k] = v
	}
	ae.Tags[tagFlowDirection] = "unknown"
	ae.Tags["outbound_capable"] = "unknown"
	if ae.Severity > model.SeverityNotice {
		ae.Severity = model.SeverityNotice
	}
	p.Emit(model.Alert{
		Event:  ae,
		RuleID: "intel.bad_ip_unknown_direction",
		Reason: "Known malicious IP on a flow of unknown direction (peer_ip): " + ip.String(),
		Mode:   model.ModeDetect,
	})
}
