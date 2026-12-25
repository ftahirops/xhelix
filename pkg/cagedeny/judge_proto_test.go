package cagedeny

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// Finding 9: what the cage actually observed per protocol is learning
// evidence and must not be coloured by the advisory twin classification or
// by the other protocol's allow. A UDP refusal to an ip:port with an allowed
// TCP tuple is a twin refusal for REPORTING, yet for learning it is still a
// denied-only UDP tuple (never learnable), and the allowed TCP tuple stays
// learnable.
func TestJudgeIsProtocolSpecificTCPAllowedUDPDenied(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(50, tup("1.1.1.1", 443, 0, 3), udpTup("1.1.1.1", 443, 50))}
	l := twinLedger(src, c, Config{TwinThreshold: 10})
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if !l.DeniedOnlyProto("app1", "1.1.1.1", 443, "udp") {
		t.Fatal("a denied UDP tuple must stay unlearnable even though TCP to the same ip:port was allowed")
	}
	if l.DeniedOnlyProto("app1", "1.1.1.1", 443, "tcp") {
		t.Fatal("the allowed TCP tuple must stay learnable")
	}
	if l.DeniedOnly("app1", "1.1.1.1", 443) {
		t.Fatal("the protocol-less verdict is unchanged: an allowed attempt over any protocol makes it mixed")
	}
}

func TestJudgeIsProtocolSpecificUDPAllowedTCPDenied(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(7, tup("2.2.2.2", 53, 7, 0), udpTup("2.2.2.2", 53, 0))}
	u := src.snap.Tuples[1]
	u.Allowed = 4
	src.snap.Tuples[1] = u
	l := twinLedger(src, c, Config{})
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if !l.DeniedOnlyProto("app1", "2.2.2.2", 53, "tcp") {
		t.Fatal("a denied TCP tuple must stay unlearnable when only UDP to the same ip:port was allowed")
	}
	if l.DeniedOnlyProto("app1", "2.2.2.2", 53, "udp") {
		t.Fatal("the allowed UDP tuple must stay learnable")
	}
}

// Proof of success is per protocol once the kernel evicted denials.
func TestJudgeStrictModeIsProtocolSpecific(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	// 100 denials, only 5 held: evictions happened.
	src := &fakeSource{snap: snapOf(100, tup("1.1.1.1", 443, 0, 9), udpTup("1.1.1.1", 443, 5))}
	l := twinLedger(src, c, Config{})
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if l.DeniedOnlyProto("app1", "1.1.1.1", 443, "tcp") {
		t.Fatal("TCP was proven allowed")
	}
	if !l.DeniedOnlyProto("app1", "1.1.1.1", 443, "udp") {
		t.Fatal("UDP has no allowed attempt: with evictions it must not be learnable on TCP's proof")
	}
}

// A UDP denial stays countable as a UDP denial attributed to its own tuple:
// it is neither merged into the TCP tuple nor dropped from the per-tuple view
// by the twin classification.
func TestUDPDenialStaysAttributedToItsOwnTuple(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(50, tup("1.1.1.1", 443, 0, 3), udpTup("1.1.1.1", 443, 50))}
	l := twinLedger(src, c, Config{TwinThreshold: 1000})
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	w := wl(t, l)
	var udp, tcpDenied uint64
	for _, v := range w.Top {
		if v.IP == "1.1.1.1" && v.Port == 443 && v.Proto == "udp" {
			udp += v.Denied
		}
		if v.IP == "1.1.1.1" && v.Port == 443 && v.Proto == "tcp" {
			tcpDenied += v.Denied
		}
	}
	if udp != 50 || tcpDenied != 0 {
		t.Fatalf("per-protocol attribution lost: udp=%d tcpDenied=%d top=%+v", udp, tcpDenied, w.Top)
	}
	if w.Twin != 50 || w.Denied != 50 {
		t.Fatalf("twin counter and exact total must both hold: %+v", w)
	}
}

var _ = egressguard.StatKindEgress
