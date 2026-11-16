//go:build linux && xhelix_vm

// Guest-only regression fixture for the packaged production egressguard ELF.
// This program must run only as PID 1 inside run_preflight.py's disposable VM.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func listenTCP() (net.Listener, uint16) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	return l, uint16(l.Addr().(*net.TCPAddr).Port)
}

func listenUDP() (*net.UDPConn, uint16) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	return u, uint16(u.LocalAddr().(*net.UDPAddr).Port)
}

func expectDenied(network string, port uint16) {
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	if network == "tcp4" {
		c, err := net.DialTimeout(network, address, 500*time.Millisecond)
		if c != nil {
			c.Close()
		}
		if err == nil {
			panic("denied TCP connect unexpectedly succeeded")
		}
		if !isPolicyDeny(err) {
			panic(fmt.Sprintf("TCP connect failed for a reason other than the BPF deny: %v", err))
		}
		return
	}
	// WriteToUDP on an unconnected socket specifically exercises cgroup/sendmsg4;
	// DialUDP would exercise connect4 and could produce a false positive.
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer c.Close()
	_, err = c.WriteToUDP([]byte("egressguard-test"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err == nil || !isPolicyDeny(err) {
		panic(fmt.Sprintf("unconnected UDP sendto was not denied: %v", err))
	}
}

func isPolicyDeny(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}

func expectAllowedTCP(port uint16) {
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	c, err := net.DialTimeout("tcp4", address, time.Second)
	must(err)
	c.Close()
}

func expectAllowedUDP(target uint16, receiver *net.UDPConn) {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(target)})
	must(err)
	defer c.Close()
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	_, err = c.Write([]byte("allowed"))
	must(err)
	buf := make([]byte, 32)
	n, _, err := receiver.ReadFromUDP(buf)
	must(err)
	if string(buf[:n]) != "allowed" {
		panic("allowed UDP payload mismatch")
	}
}

func main() {
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_EGRESSGUARD") != "1" {
		fmt.Println("REFUSED: egressguard fixture requires disposable guest init parent")
		os.Exit(125)
	}

	// Bind listeners before moving this process into the protected child cgroup,
	// so allowed traffic has a real local peer and cannot pass merely by failing
	// open to an unreachable port.
	deniedTCP, denyTCPPort := listenTCP()
	defer deniedTCP.Close()
	allowedTCP, allowTCPPort := listenTCP()
	defer allowedTCP.Close()
	go func() {
		for {
			c, err := allowedTCP.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	deniedUDP, denyUDPPort := listenUDP()
	defer deniedUDP.Close()
	allowedUDP, allowUDPPort := listenUDP()
	defer allowedUDP.Close()

	root, child := "/sys/fs/cgroup/xhelix-egressguard", "/sys/fs/cgroup/xhelix-egressguard/protected"
	must(os.Mkdir(root, 0755))
	must(os.Mkdir(child, 0755))
	var st unix.Stat_t
	must(unix.Stat(child, &st))
	if st.Ino == 0 {
		panic("child cgroup has zero inode")
	}
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("production backend selection did not choose eBPF: " + name)
	}
	closer, ok := backend.(interface{ Close() error })
	if !ok {
		panic("production eBPF backend does not expose Close")
	}
	defer func() { must(closer.Close()) }()

	denyTCP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: denyTCPPort}
	denyUDP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: denyUDPPort}
	must(backend.Push(uint64(st.Ino), denyTCP, time.Minute))
	must(backend.Push(uint64(st.Ino), denyUDP, time.Minute))

	// Both pushes force the production loader to load the packaged ELF and
	// attach all four connect/sendmsg hooks before this process enters the cgroup.
	must(os.WriteFile(filepath.Join(child, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))
	members, err := os.ReadFile(filepath.Join(child, "cgroup.procs"))
	must(err)
	if !strings.Contains("\n"+strings.TrimSpace(string(members))+"\n", "\n"+strconv.Itoa(os.Getpid())+"\n") {
		panic("fixture process was not moved into the protected cgroup")
	}
	joinedCgroup, err := os.ReadFile("/proc/self/cgroup")
	must(err)
	fmt.Printf("EGRESSGUARD_JOINED_CGROUP=%s\n", strings.TrimSpace(string(joinedCgroup)))
	expectDenied("tcp4", denyTCPPort)
	expectDenied("udp4", denyUDPPort)
	expectAllowedTCP(allowTCPPort)
	expectAllowedUDP(allowUDPPort, allowedUDP)

	// Explicitly release every attachment before reporting success.
	must(closer.Close())
	fmt.Println("EGRESSGUARD_ASSERTIONS=TCP_DENIED,UDP_SENDMSG_DENIED,TCP_NONMATCH_ALLOWED,UDP_NONMATCH_ALLOWED,FOUR_HOOKS_ATTACHED_AND_CLOSED")
	fmt.Println("XHELIX_VM_EGRESSGUARD_RESULT=PASS")
}
