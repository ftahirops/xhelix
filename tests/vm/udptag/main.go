//go:build linux && xhelix_vm

// udptag proves on a real kernel that the ebpf sensor's connect and bind
// records carry the socket's transport (UDPTAG). It loads the production
// object in-process (unscoped), then a CHILD process (the sensor ignores its
// own pid) performs: connected UDP connect (v4 and v6), TCP connect, UDP and
// TCP binds, and prints one line per op. The parent compares those with the
// sensor's records. Run it only as a child of systemd on a disposable VM with
// the xhelix daemon stopped:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_UDPTAG=1 /tmp/udptag
//
// UDPTAG_OBJECT overrides the object path (to run the same fixture against
// the pre-fix object). Exit status 0 only if every expectation holds.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		child()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_UDPTAG") == "" {
		fmt.Println("REFUSED: udptag requires a systemd parent and XHELIX_DISPOSABLE_UDPTAG")
		os.Exit(125)
	}
	obj := "/usr/lib/xhelix/xhelix-progs.o"
	if v := os.Getenv("UDPTAG_OBJECT"); v != "" {
		obj = v
	}
	var mu sync.Mutex
	var evs []model.Event
	sensor := ebpf.New(ebpf.Config{ObjectPath: obj, RingbufSizeMB: 8})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 8192)
	if err := sensor.Start(ctx, out); err != nil {
		fmt.Println("UDPTAG_FATAL sensor start:", err)
		os.Exit(1)
	}
	go func() {
		for e := range out {
			if e.Sensor == "ebpf.net" {
				mu.Lock()
				evs = append(evs, e)
				mu.Unlock()
			}
		}
	}()
	time.Sleep(1500 * time.Millisecond)

	cmd := exec.Command(os.Args[0], "child")
	b, err := cmd.Output()
	if err != nil {
		fmt.Println("UDPTAG_FATAL child:", err)
		os.Exit(1)
	}
	time.Sleep(1500 * time.Millisecond)
	pid := uint32(cmd.Process.Pid)

	mu.Lock()
	defer mu.Unlock()
	bad, n := 0, 0
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(l) // op kind port proto
		if len(f) != 4 {
			continue
		}
		n++
		op, kind, port, want := f[0], f[1], f[2], f[3]
		var got []string
		ok := true
		for _, e := range evs {
			if e.PID != pid || e.Tags["kind"] != kind || e.Tags["dst_port"] != port {
				continue
			}
			p := e.Tags["protocol"]
			if p == "" {
				p = "(none)"
			}
			if p != want {
				ok = false
			}
			if e.Tags["src_port"] != "" {
				p += "+kprobe"
			}
			got = append(got, p)
		}
		if len(got) == 0 {
			ok = false
		}
		res := "PASS"
		if !ok && os.Getenv("UDPTAG_DEBUG") != "" {
			for _, e := range evs {
				if e.PID == pid && e.Tags["kind"] == kind && e.Tags["dst_port"] == port {
					fmt.Printf("  debug tags: %v\n", e.Tags)
				}
			}
		}
		if !ok {
			bad++
			res = "FAIL"
		}
		fmt.Printf("UDPTAG_ROW %s | %s port %s | want protocol=%s | got %v | %s\n", op, kind, port, want, got, res)
	}
	fmt.Printf("UDPTAG_SUMMARY ops=%d failed=%d object=%s\n", n, bad, obj)
	if bad > 0 || n == 0 {
		os.Exit(1)
	}
}

// child runs the operations and prints "op kind port proto".
func child() {
	say := func(op, kind string, port int, proto string) {
		fmt.Printf("%s %s %d %s\n", op, kind, port, proto)
	}
	pc4, _ := net.ListenPacket("udp", "127.0.0.1:42001")
	l4, _ := net.Listen("tcp", "127.0.0.1:42002")
	go func() {
		for {
			c, err := l4.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	pc6, _ := net.ListenPacket("udp", "[::1]:42003")
	say("bind-udp4", "net_bind", 42001, "udp")
	say("bind-tcp4", "net_bind", 42002, "tcp")
	say("bind-udp6", "net_bind", 42003, "udp")

	if c, err := net.Dial("udp", "127.0.0.1:42001"); err == nil {
		c.Write([]byte("x"))
		c.Close()
	}
	say("connect-udp4", "net_connect", 42001, "udp")
	if c, err := net.Dial("udp", "[::1]:42003"); err == nil {
		c.Write([]byte("x"))
		c.Close()
	}
	say("connect-udp6", "net_connect", 42003, "udp")
	if c, err := net.Dial("tcp", "127.0.0.1:42002"); err == nil {
		c.Close()
	}
	say("connect-tcp4", "net_connect", 42002, "tcp")
	if u, err := net.ListenPacket("udp", "0.0.0.0:42004"); err == nil {
		u.Close()
	}
	say("bind-udp-any", "net_bind", 42004, "udp")
	if t, err := net.Listen("tcp", "0.0.0.0:42005"); err == nil {
		t.Close()
	}
	say("bind-tcp-any", "net_bind", 42005, "tcp")
	rawBind := func(op string, typ, proto, port int) {
		fd, err := syscall.Socket(syscall.AF_INET, typ, proto)
		if err != nil {
			return
		}
		sa := &syscall.SockaddrInet4{Port: port}
		syscall.Bind(fd, sa)
		syscall.Close(fd)
		say(op, "net_bind", port, map[int]string{syscall.SOCK_STREAM: "tcp", syscall.SOCK_DGRAM: "udp"}[typ])
	}
	rawBind("raw-bind-tcp", syscall.SOCK_STREAM, 0, 42006)
	rawBind("raw-bind-tcp-proto6", syscall.SOCK_STREAM, 6, 42007)
	rawBind("raw-bind-udp", syscall.SOCK_DGRAM, 0, 42008)
	time.Sleep(200 * time.Millisecond)
	pc4.Close()
	pc6.Close()
	l4.Close()
}
