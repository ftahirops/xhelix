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

func listenTCP(network, host string) (net.Listener, uint16) {
	l, err := net.Listen(network, net.JoinHostPort(host, "0"))
	must(err)
	return l, uint16(l.Addr().(*net.TCPAddr).Port)
}

func listenUDP(network, host string) (*net.UDPConn, uint16) {
	addr, err := net.ResolveUDPAddr(network, net.JoinHostPort(host, "0"))
	must(err)
	u, err := net.ListenUDP(network, addr)
	must(err)
	return u, uint16(u.LocalAddr().(*net.UDPAddr).Port)
}

func optionalTCP6Pair() (net.Listener, uint16, net.Listener, uint16, error) {
	deny, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return nil, 0, nil, 0, err
	}
	allow, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		deny.Close()
		return nil, 0, nil, 0, err
	}
	return deny, uint16(deny.Addr().(*net.TCPAddr).Port), allow, uint16(allow.Addr().(*net.TCPAddr).Port), nil
}

func optionalUDP6Pair() (*net.UDPConn, uint16, *net.UDPConn, uint16, error) {
	denyAddr, err := net.ResolveUDPAddr("udp6", "[::1]:0")
	if err != nil {
		return nil, 0, nil, 0, err
	}
	deny, err := net.ListenUDP("udp6", denyAddr)
	if err != nil {
		return nil, 0, nil, 0, err
	}
	allowAddr, err := net.ResolveUDPAddr("udp6", "[::1]:0")
	if err != nil {
		deny.Close()
		return nil, 0, nil, 0, err
	}
	allow, err := net.ListenUDP("udp6", allowAddr)
	if err != nil {
		deny.Close()
		return nil, 0, nil, 0, err
	}
	return deny, uint16(deny.LocalAddr().(*net.UDPAddr).Port), allow, uint16(allow.LocalAddr().(*net.UDPAddr).Port), nil
}

func expectDenied(network, host string, port uint16) {
	address := net.JoinHostPort(host, fmt.Sprint(port))
	if strings.HasPrefix(network, "tcp") {
		c, err := net.DialTimeout(network, address, 500*time.Millisecond)
		if c != nil {
			c.Close()
		}
		if err == nil {
			panic("denied TCP connect unexpectedly succeeded")
		}
		if !isPolicyDeny(err) {
			panic(fmt.Sprintf("%s connect failed for a reason other than the BPF deny: %v", network, err))
		}
		return
	}
	// WriteToUDP on an unconnected socket specifically exercises the sendmsg
	// hook; dialing UDP would use the connect hook and could produce a false positive.
	localAddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(host, "0"))
	must(err)
	c, err := net.ListenUDP(network, localAddr)
	must(err)
	defer c.Close()
	remote, err := net.ResolveUDPAddr(network, address)
	must(err)
	_, err = c.WriteToUDP([]byte("egressguard-test"), remote)
	if err == nil || !isPolicyDeny(err) {
		panic(fmt.Sprintf("unconnected %s sendto was not denied: %v", network, err))
	}
}

func isPolicyDeny(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}

func expectAllowedTCP(network, host string, port uint16) {
	address := net.JoinHostPort(host, fmt.Sprint(port))
	c, err := net.DialTimeout(network, address, time.Second)
	must(err)
	c.Close()
}

func expectAllowedUDP(network, host string, target uint16, receiver *net.UDPConn) {
	localAddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(host, "0"))
	must(err)
	c, err := net.ListenUDP(network, localAddr)
	must(err)
	defer c.Close()
	remote, err := net.ResolveUDPAddr(network, net.JoinHostPort(host, fmt.Sprint(target)))
	must(err)
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	_, err = c.WriteToUDP([]byte("allowed"), remote)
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
	deniedTCP, denyTCPPort := listenTCP("tcp4", "127.0.0.1")
	defer deniedTCP.Close()
	allowedTCP, allowTCPPort := listenTCP("tcp4", "127.0.0.1")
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
	deniedUDP, denyUDPPort := listenUDP("udp4", "127.0.0.1")
	defer deniedUDP.Close()
	allowedUDP, allowUDPPort := listenUDP("udp4", "127.0.0.1")
	defer allowedUDP.Close()

	deniedTCP6, denyTCP6Port, allowedTCP6, allowTCP6Port, tcp6Err := optionalTCP6Pair()
	if tcp6Err == nil {
		defer deniedTCP6.Close()
		defer allowedTCP6.Close()
		go func() {
			for {
				c, err := allowedTCP6.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	} else {
		fmt.Printf("EGRESSGUARD_IPV6_TCP=SKIP reason=%q\n", tcp6Err.Error())
	}
	deniedUDP6, denyUDP6Port, allowedUDP6, allowUDP6Port, udp6Err := optionalUDP6Pair()
	if os.Getenv("XHELIX_VM_REQUIRE_IPV6") == "1" && (tcp6Err != nil || udp6Err != nil) {
		panic(fmt.Sprintf("IPv6 runtime support is required by this VM regression (tcp=%v udp=%v)", tcp6Err, udp6Err))
	}
	if udp6Err == nil {
		defer deniedUDP6.Close()
		defer allowedUDP6.Close()
	} else {
		fmt.Printf("EGRESSGUARD_IPV6_UDP=SKIP reason=%q\n", udp6Err.Error())
	}

	root, child := "/sys/fs/cgroup/xhelix-egressguard", "/sys/fs/cgroup/xhelix-egressguard/protected"
	nested := filepath.Join(child, "nested")
	must(os.Mkdir(root, 0755))
	must(os.Mkdir(child, 0755))
	must(os.Mkdir(nested, 0755))
	var st unix.Stat_t
	must(unix.Stat(child, &st))
	if st.Ino == 0 {
		panic("child cgroup has zero inode")
	}
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("production backend selection did not choose eBPF: " + name)
	}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	closer, ok := guard.(interface{ Close() error })
	if !ok {
		panic("production egressguard does not expose Close")
	}
	defer func() { must(closer.Close()) }()
	readbackBackend, ok := backend.(egressguard.ReadbackBackend)
	if !ok {
		panic("production eBPF backend lacks independent readback API")
	}

	denyTCP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: denyTCPPort}
	denyUDP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: denyUDPPort}
	denies := []egressguard.Endpoint{denyTCP, denyUDP}
	if tcp6Err == nil {
		denies = append(denies, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 6, Port: denyTCP6Port})
	}
	if udp6Err == nil {
		denies = append(denies, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 17, Port: denyUDP6Port})
	}
	for i, endpoint := range denies {
		mutation, err := guard.ApplyDenyEndpointWithReadback(uint64(i+1), uint64(st.Ino), endpoint, time.Minute)
		must(err)
		if !mutation.Submitted || !mutation.Readback.Verified() || mutation.Readback.Status != egressguard.ReadbackInstalled ||
			!mutation.Readback.EntryPresent || !mutation.Readback.ExpiryMatches || !mutation.Readback.EntryUnexpired || !mutation.Readback.HookOwnershipMatches {
			panic(fmt.Sprintf("install readback did not verify exact map entry and hook ownership: %+v", mutation))
		}
		fmt.Printf("EGRESSGUARD_INSTALL_READBACK=PASS protocol=%d family=%d expiry_ns=%d hook_ids=%v\n",
			endpoint.Protocol, endpoint.IP.BitLen(), mutation.Readback.ObservedExpiryNS, mutation.Readback.ObservedProgramIDs)
	}
	for _, endpoint := range denies {
		negative, err := readbackBackend.VerifyRemoved(uint64(st.Ino), endpoint)
		if err == nil || negative.Verified() || negative.Status == egressguard.ReadbackRemoved {
			panic("negative-control removal readback accepted a still-installed deny")
		}
	}

	// The endpoint pushes force the production loader to load the packaged ELF and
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
	expectDenied("tcp4", "127.0.0.1", denyTCPPort)
	expectDenied("udp4", "127.0.0.1", denyUDPPort)
	expectAllowedTCP("tcp4", "127.0.0.1", allowTCPPort)
	expectAllowedUDP("udp4", "127.0.0.1", allowUDPPort, allowedUDP)
	if tcp6Err == nil {
		expectDenied("tcp6", "::1", denyTCP6Port)
		expectAllowedTCP("tcp6", "::1", allowTCP6Port)
		fmt.Println("EGRESSGUARD_IPV6_TCP=PASS")
	}
	if udp6Err == nil {
		expectDenied("udp6", "::1", denyUDP6Port)
		expectAllowedUDP("udp6", "::1", allowUDP6Port, allowedUDP6)
		fmt.Println("EGRESSGUARD_IPV6_UDP=PASS")
	}

	// Move into a descendant after installing policy only on the parent. The
	// inherited cgroup hooks must match ancestor IDs or a writable child group
	// would bypass the parent-scoped deny map key.
	must(os.WriteFile(filepath.Join(nested, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))
	nestedCgroup, err := os.ReadFile("/proc/self/cgroup")
	must(err)
	if !strings.Contains(strings.TrimSpace(string(nestedCgroup)), "/xhelix-egressguard/protected/nested") {
		panic("fixture process did not enter the nested child cgroup")
	}
	expectDenied("tcp4", "127.0.0.1", denyTCPPort)
	expectDenied("udp4", "127.0.0.1", denyUDPPort)
	expectAllowedTCP("tcp4", "127.0.0.1", allowTCPPort)
	expectAllowedUDP("udp4", "127.0.0.1", allowUDPPort, allowedUDP)
	if tcp6Err == nil {
		expectDenied("tcp6", "::1", denyTCP6Port)
		expectAllowedTCP("tcp6", "::1", allowTCP6Port)
	}
	if udp6Err == nil {
		expectDenied("udp6", "::1", denyUDP6Port)
		expectAllowedUDP("udp6", "::1", allowUDP6Port, allowedUDP6)
	}
	fmt.Println("EGRESSGUARD_DESCENDANT_SCOPE=PASS")

	// Remove each live deny and verify exact key absence. Effective hook IDs must
	// remain ours until the final key, then all four hooks must be detached.
	for i, endpoint := range denies {
		mutation, err := guard.RemoveDenyEndpointWithReadback(uint64(st.Ino), endpoint)
		must(err)
		last := i == len(denies)-1
		if !mutation.Submitted || !mutation.Readback.Verified() || mutation.Readback.Status != egressguard.ReadbackRemoved ||
			mutation.Readback.EntryPresent || !mutation.Readback.HookOwnershipMatches || mutation.Readback.HooksExpectedAttached == last {
			panic(fmt.Sprintf("remove readback did not verify key absence and expected hooks: %+v", mutation))
		}
		fmt.Printf("EGRESSGUARD_REMOVE_READBACK=PASS protocol=%d family=%d hooks_attached=%t hook_ids=%v\n",
			endpoint.Protocol, endpoint.IP.BitLen(), mutation.Readback.HooksExpectedAttached, mutation.Readback.ObservedProgramIDs)
		if _, err := readbackBackend.VerifyInstalled(uint64(st.Ino), endpoint); err == nil {
			panic("negative-control installed readback accepted a removed deny")
		}
	}

	// Explicitly release collection resources before reporting success.
	must(closer.Close())
	fmt.Println("EGRESSGUARD_ASSERTIONS=TCP4_DENIED,UDP4_SENDMSG_DENIED,TCP4_NONMATCH_ALLOWED,UDP4_NONMATCH_ALLOWED,TCP6_DENIED,UDP6_SENDMSG_DENIED,TCP6_NONMATCH_ALLOWED,UDP6_NONMATCH_ALLOWED,FOUR_HOOKS_ATTACHED_AND_CLOSED")
	fmt.Println("XHELIX_VM_EGRESSGUARD_RESULT=PASS")
}
