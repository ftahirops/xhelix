//go:build linux

package dpi

import (
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// snapLen is the largest slice of a matching packet the kernel hands to
// userspace. It matches the read buffer in readLoop.
const snapLen = 2048

// step is one instruction plus the labels it jumps to or defines. Labels let
// the sections below be written without counting skips by hand.
type step struct {
	ins   bpf.Instruction
	label string // defines this label at this instruction
	jmp   string // unconditional jump target (ins must be bpf.Jump)
	onT   string // jump target when a bpf.JumpIf is true
	onF   string // jump target when a bpf.JumpIf is false
}

func ins(i bpf.Instruction) step { return step{ins: i} }

func at(label string, i bpf.Instruction) step { return step{ins: i, label: label} }

func jumpIf(c bpf.JumpTest, v uint32, t, f string) step {
	return step{ins: bpf.JumpIf{Cond: c, Val: v}, onT: t, onF: f}
}

// assemble resolves labels into skips and assembles the program. A target of
// "" means "fall through to the next instruction".
func assemble(steps []step) ([]bpf.RawInstruction, error) {
	pos := map[string]int{}
	for i, s := range steps {
		if s.label != "" {
			pos[s.label] = i
		}
	}
	skip := func(from int, target string) (uint8, error) {
		if target == "" {
			return 0, nil
		}
		to, ok := pos[target]
		if !ok || to <= from {
			return 0, fmt.Errorf("dpi filter: bad jump from %d to %q", from, target)
		}
		d := to - from - 1
		if d > 255 {
			return 0, fmt.Errorf("dpi filter: jump from %d to %q too long", from, target)
		}
		return uint8(d), nil
	}
	prog := make([]bpf.Instruction, len(steps))
	for i, s := range steps {
		switch in := s.ins.(type) {
		case bpf.Jump:
			to, ok := pos[s.jmp]
			if !ok || to <= i {
				return nil, fmt.Errorf("dpi filter: bad jump from %d to %q", i, s.jmp)
			}
			prog[i] = bpf.Jump{Skip: uint32(to - i - 1)}
		case bpf.JumpIf:
			t, err := skip(i, s.onT)
			if err != nil {
				return nil, err
			}
			f, err := skip(i, s.onF)
			if err != nil {
				return nil, err
			}
			in.SkipTrue, in.SkipFalse = t, f
			prog[i] = in
		default:
			prog[i] = s.ins
		}
	}
	return bpf.Assemble(prog)
}

func dropAccept() []step {
	return []step{
		at("accept", bpf.RetConstant{Val: snapLen}),
		at("drop", bpf.RetConstant{Val: 0}),
	}
}

// preludeSteps drops loopback, then dispatches on the L3 protocol. The socket
// is SOCK_DGRAM, so the filter sees the packet from the network header.
func preludeSteps(loIfindex uint32) []step {
	var s []step
	if loIfindex != 0 {
		s = append(s,
			ins(bpf.LoadExtension{Num: bpf.ExtInterfaceIndex}),
			jumpIf(bpf.JumpEqual, loIfindex, "drop", ""),
		)
	}
	return append(s,
		ins(bpf.LoadExtension{Num: bpf.ExtProto}),
		jumpIf(bpf.JumpEqual, uint32(unix.ETH_P_IP), "v4", ""),
		jumpIf(bpf.JumpEqual, uint32(unix.ETH_P_IPV6), "v6", "drop"),
	)
}

// v4Steps: TCP, not a later fragment; X = IP header length, saved in M[0].
func v4Steps() []step {
	return []step{
		at("v4", bpf.LoadAbsolute{Off: 9, Size: 1}),
		jumpIf(bpf.JumpEqual, 6, "", "drop"),
		ins(bpf.LoadAbsolute{Off: 6, Size: 2}),
		jumpIf(bpf.JumpBitsSet, 0x1fff, "drop", ""),
		ins(bpf.LoadMemShift{Off: 0}),
		ins(bpf.TXA{}),
		ins(bpf.StoreScratch{Src: bpf.RegA, N: 0}),
		{ins: bpf.Jump{}, jmp: "ports"},
	}
}

// v6Steps: TCP directly after the fixed header (extension headers are not
// followed, matching processV6); X = 40, saved in M[0].
func v6Steps() []step {
	return []step{
		at("v6", bpf.LoadAbsolute{Off: 6, Size: 1}),
		jumpIf(bpf.JumpEqual, 6, "", "drop"),
		ins(bpf.LoadConstant{Dst: bpf.RegX, Val: 40}),
		ins(bpf.TXA{}),
		ins(bpf.StoreScratch{Src: bpf.RegA, N: 0}),
	}
}

// tcpSteps: port 443 on either side and a TLS handshake record (0x16) as the
// first payload byte. X holds the TCP header offset on entry.
func tcpSteps() []step {
	return []step{
		at("ports", bpf.LoadIndirect{Off: 0, Size: 2}),
		jumpIf(bpf.JumpEqual, 443, "payload", ""),
		ins(bpf.LoadIndirect{Off: 2, Size: 2}),
		jumpIf(bpf.JumpEqual, 443, "payload", "drop"),
		at("payload", bpf.LoadIndirect{Off: 12, Size: 1}),
		ins(bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0}),
		ins(bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 2}), // (b>>4)*4
		ins(bpf.TAX{}),
		ins(bpf.LoadScratch{Dst: bpf.RegA, N: 0}),
		ins(bpf.ALUOpX{Op: bpf.ALUOpAdd}),
		ins(bpf.TAX{}),
		ins(bpf.LoadIndirect{Off: 0, Size: 1}),
		jumpIf(bpf.JumpEqual, 0x16, "accept", "drop"),
	}
}

// tlsClientHelloFilter returns the classic BPF program the kernel runs before
// a packet is copied to userspace. loIfindex != 0 excludes that interface.
func tlsClientHelloFilter(loIfindex uint32) ([]bpf.RawInstruction, error) {
	steps := preludeSteps(loIfindex)
	steps = append(steps, v4Steps()...)
	steps = append(steps, v6Steps()...)
	steps = append(steps, tcpSteps()...)
	steps = append(steps, dropAccept()...)
	return assemble(steps)
}

func attachFilter(fd int, prog []bpf.RawInstruction) error {
	f := make([]unix.SockFilter, len(prog))
	for i, r := range prog {
		f[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
}
