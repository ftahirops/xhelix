package egressguard

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Cage verdict accounting read back from the kernel (the deny marker). The
// connect/sendmsg/bind hooks of sensors/ebpf/progs/egressguard.bpf.c count
// every decision taken under an armed policy per (owner, family, protocol,
// port, destination); see the map comments in that file for the eviction and
// loss semantics. This file holds the portable ABI decoding so it can be
// tested without a kernel.

// Verdict-account kinds, mirroring EGRESS_STAT_EGRESS / EGRESS_STAT_BIND.
const (
	StatKindEgress uint32 = 1
	StatKindBind   uint32 = 2
	// StatKindPeer is an inbound TCP connection refused by the peer rules: IP
	// is the PEER, Port the local (listening) port.
	StatKindPeer uint32 = 3
)

const (
	statKeySize   = 40
	statValueSize = 24
)

// DenyTuple is the accumulated verdicts of one (owner cgroup, destination).
// Owner is the cgroup whose policy decided: the workload's cage slice.
type DenyTuple struct {
	Owner    uint64
	Kind     uint32
	Protocol uint8 // 6 tcp, 17 udp
	Port     uint16
	IP       netip.Addr // zero for bind
	Denied   uint64
	Allowed  uint64
	FirstNS  uint64 // monotonic, first verdict seen in the map
	LastNS   uint64
}

// DenySnapshot is one read of the kernel counters.
type DenySnapshot struct {
	Tuples []DenyTuple
	// TotalDenied is the exact per-owner denied count. It does not evict, so
	// TotalDenied[owner] minus the sum of that owner's tuple Denied is the
	// number of denials whose tuple the LRU map no longer holds (evicted).
	TotalDenied map[uint64]uint64
	// Lost counts verdict records the kernel could not store (map insert
	// failure). Never silently zero: it is read from the kernel every time.
	Lost uint64
}

// DenyStatsBackend is implemented by the eBPF backend.
type DenyStatsBackend interface {
	DenyStats() (DenySnapshot, error)
}

// DenyStats reads the kernel verdict counters. It fails when the backend is
// not an enforcing eBPF backend (there is then nothing to read).
func (g *guard) DenyStats() (DenySnapshot, error) {
	if g == nil || g.Mode() != ModeEnforce {
		return DenySnapshot{}, ErrEnforcementBackendUnavailable
	}
	b, ok := g.backend.(DenyStatsBackend)
	if !ok {
		return DenySnapshot{}, ErrEnforcementBackendUnavailable
	}
	return b.DenyStats()
}

// decodeStatKey decodes one stat key (little-endian host byte order for the
// scalar fields; address bytes are in network order as the kernel stored them).
func decodeStatKey(key []byte) (DenyTuple, error) {
	var t DenyTuple
	if len(key) != statKeySize {
		return t, errors.New("egressguard: verdict key has wrong size")
	}
	t.Owner = binary.LittleEndian.Uint64(key[0:8])
	family := binary.LittleEndian.Uint32(key[8:12])
	proto := binary.LittleEndian.Uint32(key[12:16])
	port := binary.LittleEndian.Uint32(key[16:20])
	t.Kind = binary.LittleEndian.Uint32(key[20:24])
	if t.Owner == 0 || port > 65535 || proto > 255 || (t.Kind != StatKindEgress && t.Kind != StatKindBind && t.Kind != StatKindPeer) {
		return t, errors.New("egressguard: verdict key is malformed")
	}
	t.Protocol, t.Port = uint8(proto), uint16(port)
	if t.Kind == StatKindEgress || t.Kind == StatKindPeer {
		switch family {
		case 2:
			t.IP = netip.AddrFrom4([4]byte(key[24:28]))
		case 10:
			t.IP = netip.AddrFrom16([16]byte(key[24:40])).Unmap()
		default:
			return t, errors.New("egressguard: verdict key has an unknown family")
		}
	}
	return t, nil
}
