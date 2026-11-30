//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestClassifyAttachFailureIPv6Optional(t *testing.T) {
	absent := fmt.Errorf("kprobe udpv6_sendmsg: %w", os.ErrNotExist)
	other := errors.New("permission denied")
	for _, sec := range []string{"kprobe/udpv6_sendmsg", "kprobe/udpv6_recvmsg", "kretprobe/udpv6_recvmsg"} {
		// symbol absent + no IPv6: n/a, not a skip, attribution intact
		sk, st, _, br := classifyAttachFailure(sec, absent, true, false)
		if sk || st != "n/a_no_ipv6" || br {
			t.Fatalf("%s absent/no-ipv6: skipped=%v state=%s broken=%v", sec, sk, st, br)
		}
		// symbol absent but IPv6 present: real skip + attribution broken
		sk, st, _, br = classifyAttachFailure(sec, absent, true, true)
		if !sk || st != "skipped" || !br {
			t.Fatalf("%s absent/ipv6: skipped=%v state=%s broken=%v", sec, sk, st, br)
		}
		// any other failure, even without IPv6: skip + broken
		sk, st, _, br = classifyAttachFailure(sec, other, true, false)
		if !sk || st != "skipped" || !br {
			t.Fatalf("%s other failure: skipped=%v state=%s broken=%v", sec, sk, st, br)
		}
	}
	// A required DNS hook is never n/a, whatever the host.
	sk, st, _, br := classifyAttachFailure("kprobe/udp_recvmsg", absent, true, false)
	if !sk || st != "skipped" || !br {
		t.Fatalf("required hook: %v %s %v", sk, st, br)
	}
	// DNS capture off: a skip, but attribution is not "broken" (not in use).
	if _, _, _, br := classifyAttachFailure("kprobe/udp_recvmsg", absent, false, true); br {
		t.Fatal("broken flagged with DNS capture disabled")
	}
	// Non-DNS hook failing never marks attribution broken.
	if _, _, _, br := classifyAttachFailure("kprobe/tcp_close", other, true, true); br {
		t.Fatal("non-DNS hook flagged DNS attribution broken")
	}
}

func TestDNSPairMismatches(t *testing.T) {
	ok := map[string]string{
		"kprobe/tcp_recvmsg": "attached", "kretprobe/tcp_recvmsg": "attached",
		"kprobe/udp_recvmsg": "attached", "kretprobe/udp_recvmsg": "attached",
		"kprobe/udpv6_recvmsg": stateNAIPv6, "kretprobe/udpv6_recvmsg": stateNAIPv6,
	}
	if m := dnsPairMismatches(ok); len(m) != 0 {
		t.Fatalf("clean pairs mismatched: %v", m)
	}
	bad := map[string]string{}
	for k, v := range ok {
		bad[k] = v
	}
	bad["kretprobe/udp_recvmsg"] = "skipped"
	if m := dnsPairMismatches(bad); len(m) != 1 {
		t.Fatalf("kprobe attached without kretprobe not detected: %v", m)
	}
	rev := map[string]string{}
	for k, v := range ok {
		rev[k] = v
	}
	rev["kprobe/udpv6_recvmsg"] = "skipped"
	rev["kretprobe/udpv6_recvmsg"] = "attached"
	if m := dnsPairMismatches(rev); len(m) != 1 {
		t.Fatalf("reverse mismatch not detected: %v", m)
	}
}

func TestRecvRetprobeMaxActive(t *testing.T) {
	if recvRetprobeOpts == nil || recvRetprobeOpts.RetprobeMaxActive < 2048 {
		t.Fatalf("recv kretprobe maxactive too small: %+v", recvRetprobeOpts)
	}
}
