package shadowgate

import (
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
)

func parsePort(s string) uint16 {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
}

func isExecEvent(ev *model.Event) bool {
	return ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn"
}

// Convert reduces one pipeline event to an Observation, using the SAME
// field conventions as pkg/baseline's unit learning (dst_* is the remote
// end of a connect, a bind's address and port, an accept's local port is
// src_port, an exec's path is the event image, a file write is an open with
// write flags classified by pkg/assetclass), so the keys of a would-block
// are the keys of the review items. The second result is false for events
// the shadow does not judge (bytes, closes, reads, DNS, ...) and for the
// withheld duplicate of a connect.
//
// An outbound UDP datagram (net_bytes, udp, dir out) of a flow whose direction
// is known is judged as an egress decision of protocol udp, like a connect (the
// kernel judges every sendmsg the same way); one whose direction is unknown is
// not judged and becomes a named coverage gap (udpBytesDest). File reads and
// ephemeral (port 0) binds are NOT judged: see docs section 8.21 "what the
// shadow cannot see".
func Convert(ev *model.Event, obs *baseline.UnitObservation) (Observation, bool) {
	switch {
	case ev.Sensor == "ebpf.net":
		switch ev.Tags["kind"] {
		case "net_connect":
			if ev.Tags["connect_duplicate"] == "true" {
				return Observation{}, false
			}
			o := Observation{Kind: KindEgress, Port: parsePort(ev.Tags["dst_port"])}
			if a, err := netip.ParseAddr(ev.Tags["dst_ip"]); err == nil {
				o.Addr = a
			}
			switch ev.Tags["protocol"] {
			case "tcp":
				o.Proto = protoTCP
			case "udp":
				o.Proto = protoUDP
			default:
				// The connect record carries no protocol; the primary record
				// (with a source port) is a TCP connect. A record without
				// one is ambiguous and judged as "tcp or udp".
				if ev.Tags["src_port"] != "" {
					o.Proto = protoTCP
				}
			}
			return o, true
		case "net_bytes":
			// an outbound UDP datagram (UDPJUDGE); every other byte record is
			// not judged
			return udpDatagramObservation(ev, obs)
		case "net_bind":
			port := parsePort(ev.Tags["dst_port"])
			if port == 0 {
				return Observation{}, false // ephemeral bind: not a listening service
			}
			o := Observation{Kind: KindListen, Port: port, Proto: protoTCP}
			if ev.Tags["protocol"] == "udp" {
				o.Proto = protoUDP
			}
			return o, true
		case "net_accept":
			port := parsePort(ev.Tags["src_port"])
			if port == 0 {
				return Observation{Kind: KindListen}, true // judged Unattributed
			}
			return Observation{Kind: KindListen, Port: port, Proto: protoTCP, Accept: true, PeerIP: ev.Tags["peer_ip"]}, true
		}
	case isExecEvent(ev):
		path := ev.Image
		if path == "" {
			path = ev.Tags["path"]
		}
		return Observation{Kind: KindExec, SHA: obs.ExeSHA256, Path: path}, true
	case ev.Sensor == "ebpf.file" && ev.Tags["kind"] == "file_open":
		if !baseline.FileOpenIsWrite(ev.Tags["flags"]) {
			return Observation{}, false
		}
		class := obs.AssetClass
		if class == "" {
			class = "unclassified"
		}
		return Observation{Kind: KindFileWrite, Class: class, FilePath: ev.Tags["path"]}, true
	}
	return Observation{}, false
}
