//go:build linux && xhelix_vm

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const ctlSock = "/run/kgate/ctl"

// runProbe is the caged workload: a tiny server on a unix socket (the cage
// covers inet only) that performs one matrix operation per request line and
// answers with the errno name ("ok" on success).
func runProbe() {
	_ = os.Remove(ctlSock)
	l, err := net.Listen("unix", ctlSock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe listen:", err)
		os.Exit(1)
	}
	_ = os.Chmod(ctlSock, 0o666)
	for {
		c, err := l.Accept()
		if err != nil {
			os.Exit(1)
		}
		go func(c net.Conn) {
			defer c.Close()
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				id := strings.TrimSpace(sc.Text())
				res := "unknown-op"
				for _, o := range matrix {
					if o.ID == id {
						res = errName(doOp(o))
					}
				}
				fmt.Fprintln(c, res)
			}
		}(c)
	}
}

func errName(err error) string {
	if err == nil {
		return "ok"
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		switch en {
		case syscall.EPERM:
			return "EPERM"
		case syscall.EACCES:
			return "EACCES"
		case syscall.ECONNREFUSED:
			return "ECONNREFUSED"
		case syscall.EADDRINUSE:
			return "EADDRINUSE"
		}
		return "errno-" + en.Error()
	}
	return "err-" + err.Error()
}

func sockaddr(o op) (unix.Sockaddr, int) {
	a := netip.MustParseAddr(o.IP)
	if o.Fam == 4 {
		return &unix.SockaddrInet4{Port: o.Port, Addr: a.As4()}, unix.AF_INET
	}
	return &unix.SockaddrInet6{Port: o.Port, Addr: a.As16()}, unix.AF_INET6
}

func doOp(o op) error {
	sa, fam := sockaddr(o)
	typ := unix.SOCK_STREAM
	if o.Net == "udp" {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(fam, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if fam == unix.AF_INET6 {
		v6only := 1
		if o.Fam == 46 {
			v6only = 0
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, v6only); err != nil {
			return err
		}
	}
	switch o.Kind {
	case "connect":
		if err := unix.Connect(fd, sa); err != nil {
			return err
		}
		if o.Net == "udp" {
			_, err = unix.Write(fd, []byte("x"))
			if errors.Is(err, syscall.ECONNREFUSED) {
				err = nil
			}
			return err
		}
		return nil
	case "sendto":
		return unix.Sendto(fd, []byte("x"), 0, sa)
	case "bind":
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return err
		}
		if err := unix.Bind(fd, sa); err != nil {
			return err
		}
		if o.Net == "tcp" {
			return unix.Listen(fd, 4)
		}
		return nil
	}
	return fmt.Errorf("bad kind %s", o.Kind)
}
