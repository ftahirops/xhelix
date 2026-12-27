package connstate

import (
	"net/netip"
	"testing"
	"time"
)

func TestAttachClientHelloIsExact(t *testing.T) {
	tab := New(0)
	base := time.Now()
	dst := netip.MustParseAddr("1.2.3.4")
	tup := func(sport uint16) Tuple { return Tuple{Proto: ProtoTCP, SrcPort: sport, DstAddr: dst, DstPort: 443} }
	// pid 1 already has one connection to the peer; pid 2 has one too.
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: tup(40002), Time: base})
	tab.OnConnect(ConnectEvent{PID: 2, Tuple: tup(40003), Time: base})

	// pid 1's second connection (40001) has no row yet: nothing may be written
	// anywhere (AttachSNI would have written it on another row of that peer).
	if tab.AttachClientHello(1, tup(40001), "a.example", "h2") {
		t.Fatal("reported a row for a flow that has none")
	}
	if got := tab.SNIForDst(2, "1.2.3.4", 443); got != "" {
		t.Fatalf("pid 2's row got pid 1's SNI %q", got)
	}
	if got := tab.SNIForDst(1, "1.2.3.4", 443); got != "" {
		t.Fatalf("pid 1's other row got the SNI %q", got)
	}

	// Once pid 1's connect row exists (unbound: local port still 0), it attaches.
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: tup(0), Time: base.Add(time.Second)})
	if !tab.AttachClientHello(1, tup(40001), "a.example", "h2") {
		t.Fatal("row exists but not attached")
	}
	if got := tab.SNIForDst(1, "1.2.3.4", 443); got != "a.example" {
		t.Fatalf("SNI = %q", got)
	}
	if got := tab.SNIForDst(2, "1.2.3.4", 443); got != "" {
		t.Fatalf("pid 2 leaked %q", got)
	}
}
