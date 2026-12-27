package baseline

import (
	"testing"
	"time"
)

// UDPTAG: once the sensor tags connect and bind records with the socket's
// protocol, learning records the real transport and never the "tcp" default.
// Legacy (untagged) records are unchanged: an untagged bind is still read as
// tcp and an untagged tracepoint connect as "unknown".
func TestTaggedConnectAndBindLearnTheRealTransport(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 12, 27, 10, 5, 0, 0, time.UTC)
	o := svcObs("dns.service")
	// connected UDP: the tracepoint record, tagged udp by the sensor
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.53", "dst_port": "53", "protocol": "udp"}), o)
	// TCP: tracepoint record (tagged tcp, no src_port) then the kprobe record
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "protocol": "tcp"}), o)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "protocol": "tcp", "src_port": "40000"}), o)
	// untagged (legacy sensor) tracepoint connect
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.7", "dst_port": "9"}), o)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "5353", "protocol": "udp"}), o)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "8080", "protocol": "tcp"}), o)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bind", map[string]string{"dst_port": "8081"}), o)
	w := onlyWindow(t, a.FlushAll())
	if d := w.NetOut["10.0.0.53|53|udp"]; d == nil || d.Transport != "udp" || d.ConnectSyscalls != 1 {
		t.Fatalf("udp connect: %+v", w.NetOut)
	}
	if d := w.NetOut["10.0.0.5|5432|tcp"]; d == nil || d.Transport != "tcp" || d.ConnectSyscalls != 1 || d.Connects != 1 {
		t.Fatalf("tcp connect: %+v", w.NetOut)
	}
	if _, ok := w.NetOut["10.0.0.5|5432|unknown"]; ok {
		t.Fatalf("tagged tracepoint connect still produced an unknown-transport record: %+v", w.NetOut)
	}
	if d := w.NetOut["10.0.0.7|9|unknown"]; d == nil {
		t.Fatalf("an untagged connect must stay unknown (never guessed): %+v", w.NetOut)
	}
	if w.ListenPorts["udp:5353"] != 1 || w.ListenPorts["tcp:8080"] != 1 || w.ListenPorts["tcp:8081"] != 1 || w.ListenPorts["tcp:5353"] != 0 {
		t.Fatalf("listen ports %v", w.ListenPorts)
	}
}
