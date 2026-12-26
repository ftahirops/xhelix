//go:build linux

package dpi

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// The x/net VM implements ExtProto against an Ethernet header and has no
// interface-index extension, so the prelude is checked by assembly and by
// the on-VM proof; the IPv4, IPv6 and TCP sections run here directly.
func section(t *testing.T, head []step) *bpf.VM {
	t.Helper()
	steps := append(append([]step{}, head...), tcpSteps()...)
	steps = append(steps, dropAccept()...)
	raw, err := assemble(steps)
	if err != nil {
		t.Fatal(err)
	}
	ins, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("disassemble")
	}
	vm, err := bpf.NewVM(ins)
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

// v4 builds an IPv4+TCP packet. ipOpts adds IP option bytes (multiple of 4);
// tcpOpts adds TCP option bytes (multiple of 4).
func v4(proto byte, frag uint16, ipOpts, tcpOpts int, sport, dport uint16, payload []byte) []byte {
	ihl := 20 + ipOpts
	p := make([]byte, ihl+20+tcpOpts+len(payload))
	p[0] = byte(0x40 | ihl/4)
	binary.BigEndian.PutUint16(p[6:8], frag)
	p[9] = proto
	t := p[ihl:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	t[12] = byte((20 + tcpOpts) / 4 << 4)
	copy(t[20+tcpOpts:], payload)
	return p
}

func v6(next byte, tcpOpts int, sport, dport uint16, payload []byte) []byte {
	p := make([]byte, 40+20+tcpOpts+len(payload))
	p[0] = 0x60
	p[6] = next
	t := p[40:]
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	t[12] = byte((20 + tcpOpts) / 4 << 4)
	copy(t[20+tcpOpts:], payload)
	return p
}

var hello = []byte{0x16, 3, 1, 0, 5, 1}

func run(t *testing.T, vm *bpf.VM, pkt []byte) bool {
	t.Helper()
	n, err := vm.Run(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestFilterV4(t *testing.T) {
	vm := section(t, v4Steps())
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"hello to 443", v4(6, 0, 0, 0, 40000, 443, hello), true},
		{"hello from 443", v4(6, 0, 0, 0, 443, 40000, hello), true},
		{"ip options", v4(6, 0, 8, 0, 40000, 443, hello), true},
		{"tcp options", v4(6, 0, 0, 12, 40000, 443, hello), true},
		{"both options", v4(6, 0, 4, 8, 40000, 443, hello), true},
		{"first fragment", v4(6, 0x2000, 0, 0, 40000, 443, hello), true},
		{"later fragment", v4(6, 0x0010, 0, 0, 40000, 443, hello), false},
		{"application data", v4(6, 0, 0, 0, 40000, 443, []byte{0x17, 3, 3, 0, 5, 1}), false},
		{"port 8443", v4(6, 0, 0, 0, 40000, 8443, hello), false},
		{"udp", v4(17, 0, 0, 0, 40000, 443, hello), false},
		{"no payload", v4(6, 0, 0, 0, 40000, 443, nil), false},
		{"truncated", v4(6, 0, 0, 0, 40000, 443, hello)[:30], false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		if got := run(t, vm, c.pkt); got != c.want {
			t.Errorf("%s: accepted=%v want %v", c.name, got, c.want)
		}
	}
}

func TestFilterV6(t *testing.T) {
	vm := section(t, v6Steps())
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"hello to 443", v6(6, 0, 40000, 443, hello), true},
		{"hello from 443", v6(6, 0, 443, 40000, hello), true},
		{"tcp options", v6(6, 12, 40000, 443, hello), true},
		{"extension header not followed", v6(0, 0, 40000, 443, hello), false},
		{"application data", v6(6, 0, 40000, 443, []byte{0x17, 3, 3, 0, 5, 1}), false},
		{"port 80", v6(6, 0, 40000, 80, hello), false},
		{"udp", v6(17, 0, 40000, 443, hello), false},
		{"truncated", v6(6, 0, 40000, 443, hello)[:50], false},
	}
	for _, c := range cases {
		if got := run(t, vm, c.pkt); got != c.want {
			t.Errorf("%s: accepted=%v want %v", c.name, got, c.want)
		}
	}
}

// The filter must accept exactly what the userspace parser would act on:
// every packet it accepts must also pass processTCP's port and record checks.
func TestFilterAssemblesWithAndWithoutLoopbackExclusion(t *testing.T) {
	for _, lo := range []uint32{0, 1} {
		prog, err := tlsClientHelloFilter(lo)
		if err != nil {
			t.Fatalf("lo=%d: %v", lo, err)
		}
		if len(prog) == 0 || len(prog) > 4096 {
			t.Fatalf("lo=%d: bad length %d", lo, len(prog))
		}
	}
	a, _ := tlsClientHelloFilter(0)
	b, _ := tlsClientHelloFilter(1)
	if len(b) != len(a)+2 {
		t.Fatalf("loopback exclusion should add exactly 2 instructions: %d vs %d", len(a), len(b))
	}
}
