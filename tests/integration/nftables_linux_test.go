//go:build linux

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/netban"
)

// Re-exec in a child network namespace rather than unsharing a Go runtime
// thread: netban's nft subprocesses and all sockets must inherit isolation.
// No nft command (including capability probes) is run by the parent.
func TestNFTablesNetworkNamespace(t *testing.T) {
	if os.Getenv("XHELIX_KERNEL_TESTS") != "1" {
		t.Skip("opt in to a temporary nftables network namespace with XHELIX_KERNEL_TESTS=1")
	}
	if os.Getenv("XHELIX_NFT_TEST_CHILD") == "1" {
		runNFTNamespace(t)
		return
	}
	for _, binary := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("required %s executable unavailable: %v", binary, err)
		}
	}
	parentNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestNFTablesNetworkNamespace$", "-test.v")
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "XHELIX_NFT_TEST_CHILD=") && !strings.HasPrefix(entry, "XHELIX_NFT_PARENT_NS=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "XHELIX_NFT_TEST_CHILD=1", "XHELIX_NFT_PARENT_NS="+parentNS)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	output, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) {
		t.Skipf("cannot create child network namespace (CAP_SYS_ADMIN/CONFIG_NET_NS): %v", err)
	}
	if err != nil {
		t.Fatalf("network namespace child: %v\n%s", err, output)
	}
	if bytes.Contains(output, []byte("XHELIX_NETNS_CAPABILITY_UNAVAILABLE:")) {
		t.Skipf("%s", output)
	}
	t.Logf("isolated child output:\n%s", output)
}

func runNFTNamespace(t *testing.T) {
	t.Helper()
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil {
		t.Fatal(err)
	}
	expected := os.Getenv("XHELIX_NFT_PARENT_NS")
	if expected == "" || parent != expected || current == parent {
		t.Fatalf("refusing nft: namespace isolation unproven (current=%s parent=%s expected=%s)", current, parent, expected)
	}
	t.Logf("namespace guard passed: parent=%s child=%s", parent, current)
	// This read-only probe happens only after proving isolation. Once it
	// succeeds, production provisioning/syntax errors are test failures.
	if output, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil {
		text := string(output)
		if strings.Contains(text, "Operation not permitted") || strings.Contains(text, "Operation not supported") || strings.Contains(text, "Protocol not supported") {
			t.Skipf("XHELIX_NETNS_CAPABILITY_UNAVAILABLE: nft netlink: %v: %s", err, output)
		}
		t.Fatalf("nft capability probe: %v: %s", err, output)
	}
	if output, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("child loopback: %v: %s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	banner := netban.NewBanner(nil, true)
	if err := banner.EnsureNFT(ctx); err != nil {
		t.Fatal(err)
	}
	chain := nftJSON(t, "list", "chain", "inet", "xhelix", "input")
	for _, token := range []string{"@bad_ips_v4", "@bad_ips_v6", "drop"} {
		if !bytes.Contains(chain, []byte(`"`+token+`"`)) {
			t.Fatalf("missing %s in production input chain: %s", token, chain)
		}
	}
	// Verify real kernel set insertion/removal for both address families.
	for _, tc := range []struct{ ip, set string }{
		{"192.0.2.123", "bad_ips_v4"}, {"2001:db8::123", "bad_ips_v6"},
	} {
		ip := net.ParseIP(tc.ip)
		if err := banner.Ban(ip, "isolated integration test", time.Minute); err != nil {
			t.Fatal(err)
		}
		if !nftSetContains(t, tc.set, tc.ip) {
			t.Fatalf("%s was not inserted", tc.ip)
		}
		if err := banner.Unban(ip); err != nil {
			t.Fatal(err)
		}
		if nftSetContains(t, tc.set, tc.ip) {
			t.Fatalf("%s remains after Unban", tc.ip)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dial := func() error {
		conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 200*time.Millisecond)
		if err == nil {
			conn.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("baseline connection: %v", err)
	}
	loopback := net.ParseIP("127.0.0.1")
	if err := banner.Ban(loopback, "isolated packet drop test", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err == nil {
		t.Fatal("TCP connection succeeded through production nft drop rule")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("wanted silent-drop timeout, got %v", err)
	}
	if err := banner.Unban(loopback); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err != nil {
		t.Fatalf("connection not restored after Unban: %v", err)
	}
	// Kernel timeout expiry must work independently of userspace Sweep.
	ip := net.ParseIP("192.0.2.124")
	if err := banner.Ban(ip, "isolated expiry test", time.Second); err != nil {
		t.Fatal(err)
	}
	if !nftSetContains(t, "bad_ips_v4", ip.String()) {
		t.Fatal("TTL entry was not inserted")
	}
	deadline := time.Now().Add(3 * time.Second)
	for nftSetContains(t, "bad_ips_v4", ip.String()) {
		if time.Now().After(deadline) {
			t.Fatal("kernel failed to expire 1s ban within 3s")
		}
		time.Sleep(25 * time.Millisecond)
	}
	// The namespace and every rule/socket are discarded by the kernel on
	// child exit; no parent-namespace cleanup or nft flush is needed.
}

func nftJSON(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "nft", append([]string{"-j"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %v: %s", args, err, output)
	}
	if !json.Valid(output) {
		t.Fatalf("invalid nft JSON: %s", output)
	}
	return output
}

func nftSetContains(t *testing.T, set, ip string) bool {
	t.Helper()
	return bytes.Contains(nftJSON(t, "list", "set", "inet", "xhelix", set), []byte(`"`+ip+`"`))
}
