//go:build xhelix_vm

// denyclient is the VM-only workload of the cage deny-marker proof
// (docs: FEATURES 10.x "Deny marker"). It makes allowed and denied connect,
// sendto and bind attempts from inside a cage slice and reports, per group,
// how the kernel answered (EPERM = refused by the cage hook).
//
//	denyclient probe                 fixed attempt groups with exact counts
//	denyclient flood N               N denied attempts, every one a new destination,
//	                                 with an allowed attempt every 100th
//	denyclient loop allowed|denied N tight socket+connect+close loop, prints ns/op
//	denyclient serve PORT            loopback listener (run it OUTSIDE the cage)
//
// Run it with `xhelixctl cage run NAME -- /usr/local/bin/denyclient ...`.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// try makes one attempt and returns the errno name ("EPERM", "ok", ...).
func try(family int, kind string, ip string, port int) string {
	typ := unix.SOCK_STREAM
	if kind == "udp" {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(family, typ|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "socket:" + err.Error()
	}
	defer unix.Close(fd)
	a := netip.MustParseAddr(ip)
	var sa unix.Sockaddr
	if family == unix.AF_INET {
		sa = &unix.SockaddrInet4{Port: port, Addr: a.As4()}
	} else {
		sa = &unix.SockaddrInet6{Port: port, Addr: a.As16()}
	}
	switch kind {
	case "udp-sendto":
		fd2, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return "socket:" + err.Error()
		}
		defer unix.Close(fd2)
		err = unix.Sendto(fd2, []byte("x"), 0, sa)
		return errName(err)
	case "bind":
		err = unix.Bind(fd, sa)
		return errName(err)
	}
	err = unix.Connect(fd, sa)
	return errName(err)
}

func errName(err error) string {
	switch err {
	case nil:
		return "ok"
	case unix.EPERM:
		return "EPERM"
	case unix.EINPROGRESS:
		return "EINPROGRESS"
	case unix.ECONNREFUSED:
		return "ECONNREFUSED"
	case unix.ENETUNREACH:
		return "ENETUNREACH"
	}
	return err.Error()
}

type group struct {
	name   string
	family int
	kind   string
	ip     string
	port   int
	n      int
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: denyclient probe|flood N|loop allowed|denied N|serve PORT")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		groups := []group{
			{"allowed 1.1.1.1:443/tcp", unix.AF_INET, "tcp", "1.1.1.1", 443, 7},
			{"denied 1.0.0.1:443/tcp", unix.AF_INET, "tcp", "1.0.0.1", 443, 5},
			{"denied 1.1.1.1:8443/tcp (allowed ip, other port)", unix.AF_INET, "tcp", "1.1.1.1", 8443, 4},
			{"denied 1.1.1.1:53/udp (allowed ip, other proto)", unix.AF_INET, "udp-sendto", "1.1.1.1", 53, 2},
			{"denied 8.8.8.8:53/udp sendto", unix.AF_INET, "udp-sendto", "8.8.8.8", 53, 3},
			{"denied 8.8.4.4:53/udp connect", unix.AF_INET, "udp", "8.8.4.4", 53, 2},
			{"denied [2606:4700:4700::1111]:443/tcp", unix.AF_INET6, "tcp", "2606:4700:4700::1111", 443, 2},
			{"denied [::ffff:9.9.9.9]:443/tcp (v4-mapped)", unix.AF_INET6, "tcp", "::ffff:9.9.9.9", 443, 2},
			{"denied 127.0.0.1:9201/tcp (other workload's port)", unix.AF_INET, "tcp", "127.0.0.1", 9201, 3},
			{"denied bind 0.0.0.0:7777/tcp", unix.AF_INET, "bind", "0.0.0.0", 7777, 2},
			{"allowed bind 0.0.0.0:9301/tcp", unix.AF_INET, "bind", "0.0.0.0", 9301, 1},
		}
		for _, g := range groups {
			res := map[string]int{}
			for i := 0; i < g.n; i++ {
				res[try(g.family, g.kind, g.ip, g.port)]++
			}
			fmt.Printf("%-52s x%-3d %v\n", g.name, g.n, res)
		}
	case "flood":
		n, _ := strconv.Atoi(os.Args[2])
		res := map[string]int{}
		start := time.Now()
		for i := 0; i < n; i++ {
			if i%100 == 99 {
				res["allowed:"+try(unix.AF_INET, "tcp", "1.1.1.1", 443)]++
				continue
			}
			ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
			res["denied:"+try(unix.AF_INET, "tcp", ip, 443)]++
		}
		keys := make([]string, 0, len(res))
		for k := range res {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s=%d\n", k, res[k])
		}
		fmt.Printf("elapsed=%s\n", time.Since(start).Round(time.Millisecond))
	case "loop":
		n, _ := strconv.Atoi(os.Args[3])
		port := 9301 // allowed by the policy, a loopback listener runs outside the cage
		if os.Args[2] == "denied" {
			port = 9302
		}
		start := time.Now()
		bad := 0
		for i := 0; i < n; i++ {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				bad++
				continue
			}
			err = unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
			if (os.Args[2] == "denied") != (err == unix.EPERM) {
				bad++
			}
			unix.Close(fd)
		}
		el := time.Since(start)
		fmt.Printf("%s n=%d ns/op=%d unexpected=%d\n", os.Args[2], n, el.Nanoseconds()/int64(n), bad)
	case "serve":
		port, _ := strconv.Atoi(os.Args[2])
		fd, _ := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			fmt.Fprintln(os.Stderr, "bind:", err)
			os.Exit(1)
		}
		_ = unix.Listen(fd, 1024)
		for {
			c, _, err := unix.Accept(fd)
			if err == nil {
				unix.Close(c)
			}
		}
	}
}
