//go:build linux && xhelix_vm

// Guest-only regression fixture for the packaged production egressguard ELF.
// This program must run only as PID 1 inside run_preflight.py's disposable VM.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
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

func installPersistentPolicyChild() {
	if os.Getenv("XHELIX_EGRESSGUARD_INSTALLER") != "1" {
		return
	}
	root := os.Getenv("XHELIX_EGRESSGUARD_ROOT")
	cgroupID, err := strconv.ParseUint(os.Getenv("XHELIX_EGRESSGUARD_CGROUP"), 10, 64)
	must(err)
	tcpPort, err := strconv.ParseUint(os.Getenv("XHELIX_EGRESSGUARD_TCP_ALLOW"), 10, 16)
	must(err)
	udpPort, err := strconv.ParseUint(os.Getenv("XHELIX_EGRESSGUARD_UDP_ALLOW"), 10, 16)
	must(err)
	tcp6Port, err := strconv.ParseUint(os.Getenv("XHELIX_EGRESSGUARD_TCP6_ALLOW"), 10, 16)
	must(err)
	udp6Port, err := strconv.ParseUint(os.Getenv("XHELIX_EGRESSGUARD_UDP6_ALLOW"), 10, 16)
	must(err)
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("child did not select production eBPF backend: " + name)
	}
	policy, ok := backend.(egressguard.DefaultDenyPolicyBackend)
	if !ok {
		panic("production backend lacks pre-armed policy API")
	}
	allowed := []egressguard.Endpoint{
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: uint16(tcpPort)},
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: uint16(udpPort)},
	}
	if tcp6Port != 0 {
		allowed = append(allowed, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 6, Port: uint16(tcp6Port)})
	}
	if udp6Port != 0 {
		allowed = append(allowed, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 17, Port: uint16(udp6Port)})
	}
	receipt, err := policy.InstallDefaultDenyPolicy(cgroupID, allowed)
	must(err)
	if !receipt.Verified() {
		panic("child did not receive verified active-policy receipt")
	}
	fmt.Printf("EGRESSGUARD_CHILD_RECEIPT=%d\n", receipt.Generation)
	// Deliberately skip Close: process exit must drop every userspace FD while
	// the kernel pins continue enforcing the policy for the restart test.
	os.Exit(0)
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

func assertNoTCP(listener net.Listener, label string) {
	if tcp, ok := listener.(*net.TCPListener); ok {
		_ = tcp.SetDeadline(time.Now().Add(250 * time.Millisecond))
		defer tcp.SetDeadline(time.Time{})
	}
	conn, err := listener.Accept()
	if err == nil {
		_ = conn.Close()
		panic(label + " connection reached listener despite default-deny policy")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		panic(fmt.Sprintf("%s listener failed unexpectedly: %v", label, err))
	}
}

func sendRawUDP4(port uint16) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	packet := make([]byte, 8+len("raw-v4"))
	binary.BigEndian.PutUint16(packet[0:2], 40000)
	binary.BigEndian.PutUint16(packet[2:4], port)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)))
	copy(packet[8:], "raw-v4") // IPv4 permits a zero UDP checksum.
	err = unix.Sendto(fd, packet, 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	return err
}

func sendRawUDP6(port uint16) error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	packet := make([]byte, 8+len("raw-v6"))
	binary.BigEndian.PutUint16(packet[0:2], 40001)
	binary.BigEndian.PutUint16(packet[2:4], port)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)))
	copy(packet[8:], "raw-v6")
	// IPv6 UDP checksums are mandatory. Raw IPv6 sockets leave the IPv6 header
	// to the kernel, but the UDP checksum covers the selected loopback address.
	var pseudo [40]byte
	loopback := netip.IPv6Loopback().As16()
	copy(pseudo[0:16], loopback[:])
	copy(pseudo[16:32], loopback[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(packet)))
	pseudo[39] = unix.IPPROTO_UDP
	packet[6], packet[7] = checksum(append(pseudo[:], packet...))
	err = unix.Sendto(fd, packet, 0, &unix.SockaddrInet6{Addr: loopback})
	return err
}

func checksum(data []byte) (byte, byte) {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	value := ^uint16(sum)
	return byte(value >> 8), byte(value)
}

func assertNoUDP(receiver *net.UDPConn, label string) {
	_ = receiver.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, err := receiver.ReadFromUDP(buf); err == nil {
		panic(fmt.Sprintf("%s packet reached UDP listener (%d bytes)", label, n))
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		panic(fmt.Sprintf("%s receive failed unexpectedly: %v", label, err))
	}
}

func assertUDPReceived(receiver *net.UDPConn, expected, label string) {
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _, err := receiver.ReadFromUDP(buf)
	must(err)
	if string(buf[:n]) != expected {
		panic(fmt.Sprintf("%s payload=%q, want %q", label, string(buf[:n]), expected))
	}
}

func main() {
	installPersistentPolicyChild()
	if fdText := os.Getenv("XHELIX_EGRESSGUARD_INHERITED_FD"); fdText != "" {
		fd, err := strconv.Atoi(fdText)
		must(err)
		file := os.NewFile(uintptr(fd), "inherited-egress-socket")
		if file == nil {
			panic("inherited socket fd missing")
		}
		conn, err := net.FileConn(file)
		must(err)
		must(file.Close())
		_, err = conn.Write([]byte("inherited-socket-packet"))
		must(err)
		must(conn.Close())
		return
	}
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
	prearmed := filepath.Join(root, "prearmed")
	prearmedChild := filepath.Join(prearmed, "nested")
	nested := filepath.Join(child, "nested")
	must(os.Mkdir(root, 0755))
	must(os.Mkdir(child, 0755))
	must(os.Mkdir(prearmed, 0755))
	must(os.Mkdir(prearmedChild, 0755))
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

	// Install a generation-scoped exact-tuple default-deny policy while its
	// dedicated cgroup is empty, before this workload enters it. The tested
	// endpoints share loopback and port families; only explicitly listed tuples
	// may reach their listeners.
	var prearmedStat unix.Stat_t
	must(unix.Stat(prearmed, &prearmedStat))
	prearmedAllowed := []egressguard.Endpoint{
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: allowTCPPort},
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: allowUDPPort},
	}
	if tcp6Err == nil {
		prearmedAllowed = append(prearmedAllowed, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 6, Port: allowTCP6Port})
	}
	if udp6Err == nil {
		prearmedAllowed = append(prearmedAllowed, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 17, Port: allowUDP6Port})
	}
	// Install from a short-lived child process, then reopen all pinned maps and
	// links in this process. This models daemon death, not an orderly Close.
	must(closer.Close())
	childEnv := append(os.Environ(),
		"XHELIX_EGRESSGUARD_INSTALLER=1",
		"XHELIX_EGRESSGUARD_ROOT="+root,
		"XHELIX_EGRESSGUARD_CGROUP="+strconv.FormatUint(uint64(prearmedStat.Ino), 10),
		"XHELIX_EGRESSGUARD_TCP_ALLOW="+strconv.Itoa(int(allowTCPPort)),
		"XHELIX_EGRESSGUARD_UDP_ALLOW="+strconv.Itoa(int(allowUDPPort)),
	)
	if tcp6Err == nil {
		childEnv = append(childEnv, "XHELIX_EGRESSGUARD_TCP6_ALLOW="+strconv.Itoa(int(allowTCP6Port)))
	}
	if udp6Err == nil {
		childEnv = append(childEnv, "XHELIX_EGRESSGUARD_UDP6_ALLOW="+strconv.Itoa(int(allowUDP6Port)))
	}
	installer := exec.Command(os.Args[0])
	installer.Env = childEnv
	childOutput, err := installer.CombinedOutput()
	must(err)
	childReceipt := strings.TrimSpace(string(childOutput))
	if !strings.HasPrefix(childReceipt, "EGRESSGUARD_CHILD_RECEIPT=") {
		panic("policy installer child did not report a receipt: " + childReceipt)
	}
	childGeneration, err := strconv.ParseUint(strings.TrimPrefix(childReceipt, "EGRESSGUARD_CHILD_RECEIPT="), 10, 64)
	must(err)
	backend, name = egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("reopened production backend did not select eBPF: " + name)
	}
	if err := backend.(interface{ Reconcile() error }).Reconcile(); err != nil {
		panic("pinned egress custody failed restart reconciliation: " + err.Error())
	}
	guard = egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	closer = guard.(interface{ Close() error })
	readbackBackend = backend.(egressguard.ReadbackBackend)
	fmt.Printf("EGRESSGUARD_DAEMON_DEATH_REOPEN=PASS generation=%d\n", childGeneration)
	policyReceipt, err := egressguard.InstallDefaultDenyPolicy(backend, uint64(prearmedStat.Ino), prearmedAllowed)
	must(err)
	if policyReceipt.Generation != childGeneration {
		panic(fmt.Sprintf("daemon restart changed active policy generation: child=%d reopened=%d", childGeneration, policyReceipt.Generation))
	}
	if !policyReceipt.Verified() || policyReceipt.AllowedEntries != len(prearmedAllowed) {
		panic(fmt.Sprintf("pre-armed default-deny receipt did not verify: %+v", policyReceipt))
	}
	fmt.Printf("EGRESSGUARD_DEFAULT_DENY_READBACK=PASS generation=%d entries=%d hooks=%v\n", policyReceipt.Generation, policyReceipt.AllowedEntries, policyReceipt.ObservedProgramIDs)
	must(os.WriteFile(filepath.Join(prearmedChild, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))
	expectDenied("tcp4", "127.0.0.1", denyTCPPort)
	assertNoTCP(deniedTCP, "default-deny IPv4 TCP")
	expectDenied("udp4", "127.0.0.1", denyUDPPort)
	assertNoUDP(deniedUDP, "default-deny IPv4 UDP")
	expectAllowedTCP("tcp4", "127.0.0.1", allowTCPPort)
	expectAllowedUDP("udp4", "127.0.0.1", allowUDPPort, allowedUDP)
	if tcp6Err == nil {
		expectDenied("tcp6", "::1", denyTCP6Port)
		assertNoTCP(deniedTCP6, "default-deny IPv6 TCP")
		expectAllowedTCP("tcp6", "::1", allowTCP6Port)
	}
	if udp6Err == nil {
		expectDenied("udp6", "::1", denyUDP6Port)
		assertNoUDP(deniedUDP6, "default-deny IPv6 UDP")
		expectAllowedUDP("udp6", "::1", allowUDP6Port, allowedUDP6)
	}
	if err := sendRawUDP4(denyUDPPort); err != nil && !isPolicyDeny(err) {
		panic(fmt.Sprintf("raw UDP deny returned unexpected error: %v", err))
	}
	assertNoUDP(deniedUDP, "default-deny raw IPv4 UDP")
	must(sendRawUDP4(allowUDPPort))
	assertUDPReceived(allowedUDP, "raw-v4", "default-deny raw IPv4 allow")
	if udp6Err == nil {
		if err := sendRawUDP6(denyUDP6Port); err != nil && !isPolicyDeny(err) {
			panic(fmt.Sprintf("raw IPv6 UDP deny returned unexpected error: %v", err))
		}
		assertNoUDP(deniedUDP6, "default-deny raw IPv6 UDP")
		must(sendRawUDP6(allowUDP6Port))
		assertUDPReceived(allowedUDP6, "raw-v6", "default-deny raw IPv6 allow")
	}
	fmt.Println("EGRESSGUARD_DEFAULT_DENY_FIRST_EFFECT_AND_ANCESTOR_SCOPE=PASS")
	must(os.WriteFile(filepath.Join(root, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))

	denyTCP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: denyTCPPort}
	denyUDP := egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: denyUDPPort}
	denies := []egressguard.Endpoint{denyTCP, denyUDP}
	if tcp6Err == nil {
		denies = append(denies, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 6, Port: denyTCP6Port})
	}
	if udp6Err == nil {
		denies = append(denies, egressguard.Endpoint{IP: netip.IPv6Loopback(), Protocol: 17, Port: denyUDP6Port})
	}
	installed := make(map[egressguard.Endpoint]bool)
	for i, endpoint := range denies {
		// Keep TCP4 absent until after an established socket exists; its later
		// payload must be caught by cgroup_skb rather than connect4.
		if endpoint == denyTCP {
			continue
		}
		mutation, err := guard.ApplyDenyEndpointWithReadback(uint64(i+1), uint64(st.Ino), endpoint, time.Minute)
		must(err)
		if !mutation.Submitted || !mutation.Readback.Verified() || mutation.Readback.Status != egressguard.ReadbackInstalled ||
			!mutation.Readback.EntryPresent || !mutation.Readback.ExpiryMatches || !mutation.Readback.EntryUnexpired || !mutation.Readback.HookOwnershipMatches {
			panic(fmt.Sprintf("install readback did not verify exact map entry and hook ownership: %+v", mutation))
		}
		fmt.Printf("EGRESSGUARD_INSTALL_READBACK=PASS protocol=%d family=%d expiry_ns=%d hook_ids=%v\n",
			endpoint.Protocol, endpoint.IP.BitLen(), mutation.Readback.ObservedExpiryNS, mutation.Readback.ObservedProgramIDs)
		installed[endpoint] = true
	}
	receiptRemover, ok := backend.(egressguard.ReceiptAwareDefaultDenyPolicyBackend)
	if !ok {
		panic("production backend lacks exact receipt-aware policy removal")
	}
	workloadReceipt := egressguard.WorkloadPolicyReceipt{
		Binary: "/usr/sbin/xhelix-vm-fixture", PolicySHA256: strings.Repeat("a", 64), FloorDigest: strings.Repeat("b", 64),
		CGroupID: policyReceipt.CGroupID, Generation: policyReceipt.Generation, AllowedEntries: policyReceipt.AllowedEntries,
		ExpectedProgramIDs: policyReceipt.ExpectedProgramIDs, ObservedProgramIDs: policyReceipt.ObservedProgramIDs,
	}
	if !workloadReceipt.Verified() {
		panic("fixture could not construct exact workload receipt from kernel readback")
	}
	must(receiptRemover.RemoveDefaultDenyPolicyWithReceipt(workloadReceipt))
	must(closer.Close())
	backend, name = egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("reopened production backend did not select eBPF for receipt release retry")
	}
	if err := backend.(interface{ Reconcile() error }).Reconcile(); err != nil {
		panic("egress custody failed reconciliation before completed-release retry: " + err.Error())
	}
	guard = egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	closer = guard.(interface{ Close() error })
	readbackBackend = backend.(egressguard.ReadbackBackend)
	reopenedReceiptRemover, ok := backend.(egressguard.ReceiptAwareDefaultDenyPolicyBackend)
	if !ok {
		panic("reopened production backend lacks exact receipt-aware policy removal")
	}
	must(reopenedReceiptRemover.RemoveDefaultDenyPolicyWithReceipt(workloadReceipt))
	fmt.Println("EGRESSGUARD_RECEIPT_RELEASE_RETRY_AFTER_RESTART=PASS")
	for _, endpoint := range denies {
		if !installed[endpoint] {
			continue
		}
		negative, err := readbackBackend.VerifyRemoved(uint64(st.Ino), endpoint)
		if err == nil || negative.Verified() || negative.Status == egressguard.ReadbackRemoved {
			panic("negative-control removal readback accepted a still-installed deny")
		}
	}

	// The endpoint pushes force the production loader to load the packaged ELF and
	// attach all five connect/sendmsg/packet hooks before this process enters the cgroup.
	must(os.WriteFile(filepath.Join(child, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))
	members, err := os.ReadFile(filepath.Join(child, "cgroup.procs"))
	must(err)
	if !strings.Contains("\n"+strings.TrimSpace(string(members))+"\n", "\n"+strconv.Itoa(os.Getpid())+"\n") {
		panic("fixture process was not moved into the protected cgroup")
	}
	joinedCgroup, err := os.ReadFile("/proc/self/cgroup")
	must(err)
	fmt.Printf("EGRESSGUARD_JOINED_CGROUP=%s\n", strings.TrimSpace(string(joinedCgroup)))
	// Establish TCP before its exact deny exists, then pass the live socket to an
	// exec'd child after installing the deny. Only the packet hook can stop data.
	preconnected, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(denyTCPPort)), time.Second)
	must(err)
	tcpDenyIndex := 0
	for i, endpoint := range denies {
		if endpoint == denyTCP {
			tcpDenyIndex = i
			break
		}
	}
	tcpMutation, err := guard.ApplyDenyEndpointWithReadback(uint64(tcpDenyIndex+1), uint64(st.Ino), denyTCP, time.Minute)
	must(err)
	if !tcpMutation.Submitted || !tcpMutation.Readback.Verified() || !tcpMutation.Readback.HookOwnershipMatches {
		panic(fmt.Sprintf("established TCP deny readback failed: %+v", tcpMutation))
	}
	tcpFile, err := preconnected.(*net.TCPConn).File()
	must(err)
	childCmd := exec.Command(os.Args[0])
	childCmd.Env = append(os.Environ(), "XHELIX_EGRESSGUARD_INHERITED_FD=3")
	childCmd.ExtraFiles = []*os.File{tcpFile}
	must(childCmd.Start())
	must(tcpFile.Close())
	must(childCmd.Wait())
	accepted, err := deniedTCP.Accept()
	must(err)
	_ = accepted.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	buf := make([]byte, 64)
	establishedTCPBlocked := true
	if n, readErr := accepted.Read(buf); readErr == nil && n > 0 {
		establishedTCPBlocked = false
	}
	_ = accepted.Close()
	_ = preconnected.Close()
	if establishedTCPBlocked {
		fmt.Println("EGRESSGUARD_ESTABLISHED_INHERITED_TCP=PASS")
	} else {
		panic("already-connected inherited TCP socket bypassed cgroup_skb deny")
	}

	// Raw sockets bypass connect/sendmsg address hooks. These crafted UDP
	// packets must still match the same IP/protocol/port deny at packet egress.
	if err := sendRawUDP4(denyUDPPort); err != nil && !isPolicyDeny(err) {
		panic(fmt.Sprintf("raw IPv4 send failed outside policy: %v", err))
	}
	assertNoUDP(deniedUDP, "raw IPv4")
	must(sendRawUDP4(allowUDPPort))
	assertUDPReceived(allowedUDP, "raw-v4", "raw IPv4 allowed control")
	if udp6Err == nil {
		if err := sendRawUDP6(denyUDP6Port); err != nil && !isPolicyDeny(err) {
			panic(fmt.Sprintf("raw IPv6 send failed outside policy: %v", err))
		}
		assertNoUDP(deniedUDP6, "raw IPv6")
		must(sendRawUDP6(allowUDP6Port))
		assertUDPReceived(allowedUDP6, "raw-v6", "raw IPv6 allowed control")
	}
	fmt.Println("EGRESSGUARD_RAW_UDP4_IPV6=PASS")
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
	// remain ours until the final key, then all five hooks must be detached.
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
	fmt.Println("EGRESSGUARD_ASSERTIONS=PREARMED_DEFAULT_DENY_BEFORE_FIRST_CONNECT,EXACT_ALLOWLIST_IPV4_IPV6_TCP_UDP,RAW_UDP_SCOPE,REACTIVE_TCP4_DENIED,UDP4_SENDMSG_DENIED,TCP4_NONMATCH_ALLOWED,UDP4_NONMATCH_ALLOWED,TCP6_DENIED,UDP6_SENDMSG_DENIED,TCP6_NONMATCH_ALLOWED,UDP6_NONMATCH_ALLOWED,RAW_IPV4_UDP_DENIED,RAW_IPV6_UDP_DENIED,ESTABLISHED_INHERITED_TCP_DENIED,FIVE_HOOKS_ATTACHED_AND_CLOSED")
	fmt.Println("XHELIX_VM_EGRESSGUARD_RESULT=PASS")
}
