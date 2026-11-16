//go:build linux

package netids

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// AFPacketCapture opens a raw AF_PACKET socket on iface and pumps
// each packet to a callback. Used as the host-side hybrid network
// sensor when Suricata is not installed (or to feed xhelix's own
// detectors directly).
//
// We use SOCK_RAW + ETH_P_ALL so we see every Ethernet frame
// regardless of protocol. The socket is non-blocking; the read loop
// uses recvfrom in a tight loop with a Stop channel to cooperate
// with shutdown.
type AFPacketCapture struct {
	iface string

	life    lifecycle
	open    func() (int, error) // optional backend injection; configured before Start
	dropped atomic.Uint64
	bytes   atomic.Uint64
	frames  atomic.Uint64
}

// PacketFn is invoked once per captured packet.
type PacketFn func(data []byte)

// New constructs a capture on iface. iface == "" means "every
// interface" (kernel selects via ifindex 0).
func NewAFPacket(iface string) *AFPacketCapture {
	return &AFPacketCapture{iface: iface}
}

// Start opens the socket and begins the capture goroutine.
func (a *AFPacketCapture) Start(parent context.Context, fn PacketFn) error {
	return a.life.start(parent, "afpacket", func(ctx context.Context) (func(), error) {
		open := a.open
		if open == nil {
			open = a.openSocket
		}
		fd, err := open()
		if err != nil {
			return nil, err
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		return func() { defer unix.Close(fd); a.loop(ctx, fd, fn) }, nil
	})
}

func (a *AFPacketCapture) openSocket() (int, error) {
	const ETH_P_ALL = 0x0003
	proto := int(htons(ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, fmt.Errorf("afpacket socket: %w", err)
	}

	if a.iface != "" {
		ifi, err := net.InterfaceByName(a.iface)
		if err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("afpacket interface %q: %w", a.iface, err)
		}
		sa := &unix.SockaddrLinklayer{
			Protocol: htons(ETH_P_ALL),
			Ifindex:  ifi.Index,
		}
		if err := unix.Bind(fd, sa); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("afpacket bind: %w", err)
		}
	}
	// Promiscuous-style behaviour costs CAP_NET_ADMIN; we skip
	// PACKET_ADD_MEMBERSHIP for v0.x and accept the host's own L2.

	return fd, nil
}

// Stop cancels and joins the capture loop and callbacks. The loop closes its
// own socket on exit, preventing descriptor reuse while it is still reading.
// A context error leaves the generation pending and can be retried.
func (a *AFPacketCapture) Stop(ctx context.Context) error {
	return a.life.stop(ctx)
}

// Stats returns counters for the TUI.
type Stats struct {
	Frames  uint64
	Bytes   uint64
	Dropped uint64
}

func (a *AFPacketCapture) Stats() Stats {
	return Stats{
		Frames:  a.frames.Load(),
		Bytes:   a.bytes.Load(),
		Dropped: a.dropped.Load(),
	}
}

func (a *AFPacketCapture) loop(ctx context.Context, fd int, fn PacketFn) {
	buf := make([]byte, 65536)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Poll the fd for readability with a short timeout so Stop
		// is responsive.
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := unix.Poll(pfd, 250)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if pfd[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			a.dropped.Add(1)
			continue
		}
		a.frames.Add(1)
		a.bytes.Add(uint64(n))
		// fn must not block — it copies what it needs.
		fn(buf[:n])
	}
}

func htons(h uint16) uint16 {
	return (h << 8) | (h >> 8)
}
