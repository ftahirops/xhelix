//go:build linux

package dpi

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dpi"
	"github.com/xhelix/xhelix/pkg/ja3"
)

func htons(h uint16) uint16 { return (h<<8)&0xff00 | h>>8 }

type impl struct {
	life    lifecycle
	open    func() (int, error)                 // optional backend injection, set before Start
	process func([]byte, int, *connstate.Table) // optional processor injection
}

func newImpl() impl { return impl{} }

func (i *impl) start(parent context.Context, cfg Config, tab *connstate.Table) error {
	return i.life.start(parent, "dpi", func(ctx context.Context) (func(), error) {
		if tab == nil {
			return nil, errors.New("dpi: nil conn-table")
		}
		open := i.open
		if open == nil {
			open = func() (int, error) { return openPacket(cfg) }
		}
		fd, err := open()
		if err != nil {
			return nil, err
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		process := i.process
		if process == nil {
			process = processL3
		}
		return func() { defer unix.Close(fd); i.readLoop(ctx, fd, cfg, tab, process) }, nil
	})
}

// openPacket opens the packet socket with the kernel filter attached BEFORE it
// is bound, so no unfiltered packet is ever queued. Only non-loopback TCP/443
// TLS handshake records reach userspace; everything else is dropped in the
// kernel without a copy or a wakeup.
func openPacket(cfg Config) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("dpi: AF_PACKET socket: %w (need CAP_NET_RAW?)", err)
	}
	var lo uint32
	if !cfg.IncludeLoopback {
		ifc, err := net.InterfaceByName("lo")
		if err != nil {
			// Fail closed: without the index loopback could not be excluded.
			_ = unix.Close(fd)
			return -1, fmt.Errorf("dpi: cannot exclude loopback: %w", err)
		}
		lo = uint32(ifc.Index)
	}
	prog, err := tlsClientHelloFilter(lo)
	if err == nil {
		err = attachFilter(fd, prog)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("dpi: attach kernel filter: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL)}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("dpi: bind packet socket: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	return fd, nil
}

func (i *impl) stop(ctx context.Context) error {
	return i.life.stop(ctx)
}

func (i *impl) health() error {
	if !i.life.running.Load() {
		return errors.New("dpi: not running")
	}
	return nil
}

func (i *impl) readLoop(ctx context.Context, fd int, cfg Config, tab *connstate.Table, process func([]byte, int, *connstate.Table)) {
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(pfd, 250); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if pfd[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		if pfd[0].Revents&unix.POLLIN == 0 || ctx.Err() != nil {
			continue
		}
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		process(buf[:n], cfg.MaxBytes, tab)
	}
}

func processL3(pkt []byte, maxParse int, tab *connstate.Table) {
	if len(pkt) < 1 {
		return
	}
	v := pkt[0] >> 4
	switch v {
	case 4:
		processV4(pkt, maxParse, tab)
	case 6:
		processV6(pkt, maxParse, tab)
	}
}

func processV4(pkt []byte, maxParse int, tab *connstate.Table) {
	if len(pkt) < 20 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	if pkt[9] != 6 {
		return
	}
	srcIP, _ := netip.AddrFromSlice(pkt[12:16])
	dstIP, _ := netip.AddrFromSlice(pkt[16:20])
	tcp := pkt[ihl:]
	processTCP(tcp, srcIP, dstIP, maxParse, tab)
}

func processV6(pkt []byte, maxParse int, tab *connstate.Table) {
	if len(pkt) < 40 {
		return
	}
	if pkt[6] != 6 {
		return
	}
	srcIP, _ := netip.AddrFromSlice(pkt[8:24])
	dstIP, _ := netip.AddrFromSlice(pkt[24:40])
	tcp := pkt[40:]
	processTCP(tcp, srcIP, dstIP, maxParse, tab)
}

func processTCP(tcp []byte, srcIP, dstIP netip.Addr, maxParse int, tab *connstate.Table) {
	if len(tcp) < 20 {
		return
	}
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	if dstPort != 443 && srcPort != 443 {
		return
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return
	}
	payload := tcp[dataOff:]
	if len(payload) < 6 {
		return
	}
	if payload[0] != 0x16 {
		return
	}
	if maxParse > 0 && len(payload) > maxParse {
		payload = payload[:maxParse]
	}
	// Parse the ClientHello once via ja3 to recover SNI and the
	// client-offered ALPN list (EO.5b). ja3 is heavier than the
	// SNI-only parser but operates on the same already-sliced bytes,
	// so there are no per-packet allocations beyond this one parse.
	var (
		sni  string
		alpn string
	)
	if fp, err := ja3.Parse(payload); err == nil {
		sni = fp.SNI
		alpn = alpnHint(fp.ALPN)
	}
	// Never regress SNI: if ja3 failed or yielded no SNI, fall back to
	// the original SNI-only parser.
	if sni == "" {
		if s, ok := dpi.ParseClientHelloSNI(payload); ok {
			sni = s
		}
	}
	if sni == "" && alpn == "" {
		return
	}
	if dstPort == 443 {
		tup := connstate.Tuple{
			Proto:   connstate.ProtoTCP,
			SrcPort: srcPort,
			DstAddr: dstIP,
			DstPort: dstPort,
		}
		if sni != "" {
			tab.AttachSNI(tup, sni)
		}
		if alpn != "" {
			tab.AttachALPN(tup, alpn)
		}
	}
	_ = srcIP // unused; kept for symmetry when we add reverse-direction parsing
}

// alpnHint reduces a client-offered ALPN list to a single coarse hint
// token: "grpc" if grpc is offered, else "h2" if HTTP/2 is offered,
// else "" (http/1.1 is too noisy to use as a label).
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
