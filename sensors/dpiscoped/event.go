// Package dpiscoped captures TLS ClientHello server names ONLY for registered
// workloads (sensors.ebpf.scope: workloads). It is the scoped-mode
// replacement of the host-wide AF_PACKET reader in sensors/dpi.
//
// # Design (why this and not a cgroup_skb program)
//
// A cgroup_skb/egress program attached to each workload slice would cost
// nothing for other processes and sees the ClientHello, but the cage
// (pkg/egressguard) already owns the cgroup_skb/egress hook of every armed
// slice and proves, fail closed, that exactly ONE program is effective there
// (observeHookProgramIDsLocked: "multiple effective programs"). A second
// program on the slice, or on /xhelix.slice (inherited), breaks that proof
// and with it the start gate. So the capture is a fentry on tcp_sendmsg()
// (sensors/ebpf/progs/dpiscoped.bpf.c): it runs in the context of the sending
// process, so the sender's cage slice is one ancestor-cgroup lookup in the
// sensor's own xh_scope map, and only a registered workload's ClientHello to
// TCP/443 is copied (up to 1024 bytes plus the socket 4-tuple) to a ring
// buffer. Nothing else ever reaches userspace.
//
// This file is the platform-independent part: event decoding and the
// ClientHello -> connstate step.
package dpiscoped

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dpi"
	"github.com/xhelix/xhelix/pkg/ja3"
)

// MaxData is the most ClientHello bytes one event carries (DPIS_MAX in C).
const MaxData = 1024

// evHeader is the size of the fixed part of struct dpis_ev.
const evHeader = 40

// Event is one decoded ring record: a registered workload's ClientHello.
type Event struct {
	Slice uint64 // cage slice cgroup id (the workload)
	PID   uint32
	Sport uint16
	Dport uint16
	Dst   netip.Addr // IPv4-mapped IPv6 is unmapped
	Data  []byte     // the first bytes of the TLS record; aliases the input
}

// ErrBadEvent is returned for a record the kernel program could not have written.
var ErrBadEvent = errors.New("dpiscoped: malformed ring record")

// DecodeEvent parses struct dpis_ev:
//
//	u64 slice; u32 pid; u32 len; u16 sport; u16 dport; u16 family; u16 pad;
//	u8 daddr[16]; u8 data[1024]
func DecodeEvent(b []byte) (Event, error) {
	if len(b) < evHeader {
		return Event{}, ErrBadEvent
	}
	n := binary.NativeEndian.Uint32(b[12:16])
	if n > MaxData || int(n) > len(b)-evHeader {
		return Event{}, ErrBadEvent
	}
	var dst netip.Addr
	switch fam := binary.NativeEndian.Uint16(b[20:22]); fam {
	case 2:
		dst = netip.AddrFrom4([4]byte(b[24:28]))
	case 10:
		dst = netip.AddrFrom16([16]byte(b[24:40])).Unmap()
	default:
		return Event{}, ErrBadEvent
	}
	return Event{
		Slice: binary.NativeEndian.Uint64(b[0:8]),
		PID:   binary.NativeEndian.Uint32(b[8:12]),
		Sport: binary.NativeEndian.Uint16(b[16:18]),
		Dport: binary.NativeEndian.Uint16(b[18:20]),
		Dst:   dst,
		Data:  b[evHeader : evHeader+int(n)],
	}, nil
}

// Tuple is the connstate key the AF_PACKET reader uses for the same flow.
func (e Event) Tuple() connstate.Tuple {
	return connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: e.Sport, DstAddr: e.Dst, DstPort: e.Dport}
}

// Hello is what a ClientHello yields.
type Hello struct{ SNI, ALPN string }

// ParseHello extracts the SNI and the coarse ALPN hint exactly as the
// AF_PACKET reader does (ja3 first, then the SNI-only parser).
func ParseHello(payload []byte) Hello {
	var h Hello
	if fp, err := ja3.Parse(payload); err == nil {
		h.SNI = fp.SNI
		h.ALPN = alpnHint(fp.ALPN)
	}
	if h.SNI == "" {
		if s, ok := dpi.ParseClientHelloSNI(payload); ok {
			h.SNI = s
		}
	}
	return h
}

// alpnHint mirrors sensors/dpi: "grpc", else "h2", else "".
func alpnHint(offered []string) string {
	var hasH2 bool
	for _, p := range offered {
		switch p {
		case "grpc":
			return "grpc"
		case "h2", "h2c":
			hasH2 = true
		}
	}
	if hasH2 {
		return "h2"
	}
	return ""
}
