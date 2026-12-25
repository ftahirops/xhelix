package baseline

import (
	"strconv"

	"github.com/xhelix/xhelix/pkg/model"
)

// Transport identities of an outbound destination record. The learning key is
// (ip, port, transport): TCP and UDP to the same ip:port are different
// destinations with separate byte totals, whatever order their events arrive
// in (XHELIX_NETWORK_CAGE_FINAL_REVIEW finding 3).
const (
	TransportTCP     = "tcp"
	TransportUDP     = "udp"
	TransportUnknown = "unknown" // no event named the transport (bare connect() syscall, untagged bytes)
	// TransportLegacy is only ever DERIVED for records written before
	// transport was part of the key (NetOutStat.Transport == ""). It is
	// never written to a new record.
	TransportLegacy = "legacy"
)

// netOutKeyT is the window key of an outbound record. Legacy records keep the
// two-field netOutKey form, so a key with a third field is a transport key.
func netOutKeyT(ip string, port uint16, transport string) string {
	return ip + "|" + strconv.Itoa(int(port)) + "|" + transport
}

// unitTransport is the transport an ebpf.net event itself names. It never
// infers one from other records: the kernel protocol tag wins, the
// tcp_connect probe (the only connect record with a local port) means TCP,
// and everything else is "unknown".
func unitTransport(e model.Event) string {
	switch e.Tags["protocol"] {
	case "tcp":
		return TransportTCP
	case "udp":
		return TransportUDP
	}
	if e.Tags["kind"] == "net_connect" && e.Tags["src_port"] != "" {
		return TransportTCP
	}
	return TransportUnknown
}
