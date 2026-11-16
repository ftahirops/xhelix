//go:build linux

package secretrelease

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAdmissionWithdrawalInterruptsBlockedPacketWrite(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	sender := os.NewFile(uintptr(fds[0]), "sender")
	receiver := os.NewFile(uintptr(fds[1]), "receiver")
	defer receiver.Close()
	if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
		sender.Close()
		t.Fatal(err)
	}
	conn, err := net.FileConn(sender)
	sender.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	packet := make([]byte, 2048)
	if err := c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	// Saturate the actual kernel queue; the peer deliberately never reads.
	for {
		_, err := c.Write(packet)
		if err == nil {
			continue
		}
		if e, ok := err.(net.Error); !ok || !e.Timeout() {
			t.Fatal(err)
		}
		break
	}
	if err := c.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	policy, revoke := context.WithCancel(context.Background())
	defer revoke()
	ctx, cancel := intersectAdmission(context.Background(), policy)
	defer cancel()
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() { n, err := writeAdmissionPacket(ctx, c, packet); done <- result{n, err} }()
	select {
	case got := <-done:
		t.Fatalf("unsaturated queue: %+v", got)
	case <-time.After(20 * time.Millisecond):
	}
	revoke()
	select {
	case got := <-done:
		if got.n != 0 || got.err == nil {
			t.Fatalf("withdrawal wrote queued secret: %+v", got)
		}
	case <-time.After(2 * time.Second):
		c.Close()
		<-done
		t.Fatal("authority withdrawal did not interrupt write")
	}
}
