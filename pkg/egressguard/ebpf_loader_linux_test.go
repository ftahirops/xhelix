//go:build linux

package egressguard

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestEBPFBackendCloseRefusesRegisteredDefaultDenyPolicy(t *testing.T) {
	e := newEBPFBackend(ModeEnforce)
	e.policyState[17] = egressPolicyState{Generation: 3, State: egressPolicyActive}
	if err := e.Close(); err == nil {
		t.Fatal("backend close detached policy hooks without explicit empty-cgroup policy removal")
	}
	if _, ok := e.policyState[17]; !ok {
		t.Fatal("failed close discarded default-deny lifecycle state")
	}
}

func TestEncodeEndpointKeyABIv4(t *testing.T) {
	key, err := encodeEndpointKey(0x0102030405060708, Endpoint{IP: netip.MustParseAddr("192.0.2.7"), Protocol: 6, Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(key[:8]) != 0x0102030405060708 || binary.LittleEndian.Uint32(key[8:12]) != 2 || binary.LittleEndian.Uint32(key[12:16]) != 6 {
		t.Fatalf("unexpected scalar ABI: %x", key[:16])
	}
	if string(key[16:18]) != string([]byte{1, 0xbb}) {
		t.Fatalf("port is not network byte order: %x", key[16:18])
	}
	if string(key[24:28]) != string([]byte{192, 0, 2, 7}) {
		t.Fatalf("IPv4 bytes differ: %x", key[24:28])
	}
}

func TestEncodeEndpointKeyABIv6(t *testing.T) {
	key, err := encodeEndpointKey(7, Endpoint{IP: netip.MustParseAddr("2001:db8::9"), Protocol: 17, Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(key[8:12]) != 10 || binary.LittleEndian.Uint32(key[12:16]) != 17 {
		t.Fatalf("unexpected IPv6 scalar ABI: %x", key[:16])
	}
	ip := netip.MustParseAddr("2001:db8::9").As16()
	if binary.LittleEndian.Uint32(key[24:28]) != 0 {
		t.Fatalf("IPv4 field must be zero for IPv6 key: %x", key[24:28])
	}
	if string(key[28:44]) != string(ip[:]) {
		t.Fatalf("IPv6 bytes differ: %x", key[28:44])
	}
	if binary.LittleEndian.Uint32(key[44:48]) != 0 {
		t.Fatalf("tail padding must be zero: %x", key[44:48])
	}
}

func TestOpenUniqueCgroupOnlyFindsBeneathRootWithoutFollowingSymlinks(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "workload")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(child)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("stat identity unavailable")
	}
	fd, _, err := openUniqueCgroup(root, uint64(st.Ino))
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	outside := t.TempDir()
	outInfo, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	outStat := outInfo.Sys().(*syscall.Stat_t)
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if fd, _, err := openUniqueCgroup(root, uint64(outStat.Ino)); err == nil {
		_ = unix.Close(fd)
		t.Fatal("followed symlink outside dedicated root")
	}
}
