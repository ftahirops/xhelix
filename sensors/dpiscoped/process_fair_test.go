package dpiscoped

import (
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// A ClientHello belongs to ONE connection. When the process already has a row
// to the same server (another connection), the new hello must wait for its own
// row instead of being stamped on the other one (the old "any row with this
// destination" check counted it as attached and wrote the name there).
func TestHelloDoesNotLandOnAnotherConnectionOfTheSameServer(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	connect(tab, 42, 40000, dst) // an earlier connection to the same server
	p := newProcessor(tab, 0)
	ev, _ := DecodeEvent(encode(7, 42, 40001, 443, dst, clientHello(t, "second.example")))
	p.handle(ev)
	if got := sniOf(tab, 42, dst); got != "" {
		t.Fatalf("the hello of connection 40001 was written onto connection 40000: %q", got)
	}
	if c := p.snapshot()[7]; c.Attached != 0 || c.Pending != 1 {
		t.Fatalf("counts %+v", c)
	}
	connect(tab, 42, 40001, dst)
	p.retry()
	if got := sniOf(tab, 42, dst); got != "second.example" {
		t.Fatalf("SNI = %q", got)
	}
	if c := p.snapshot()[7]; c.Late != 1 || c.Pending != 0 {
		t.Fatalf("counts %+v", c)
	}
}

// One workload flooding hellos that have no rows must not use up the whole
// retry queue: another workload's hello still waits for its row.
func TestPendingIsFairAcrossWorkloads(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	p := newProcessor(tab, 0)
	p.maxPending = 8
	hello := clientHello(t, "x.example")
	for i := 0; i < 20; i++ {
		ev, _ := DecodeEvent(encode(7, 42, uint16(40000+i), 443, dst, hello))
		p.handle(ev)
	}
	ev, _ := DecodeEvent(encode(8, 43, 50000, 443, dst, hello))
	p.handle(ev)
	snap := p.snapshot()
	if snap[8].Pending != 1 || snap[8].PendingDropped != 0 {
		t.Fatalf("the quiet workload lost its place: %+v", snap[8])
	}
	if snap[7].Pending > 6 || snap[7].PendingDropped == 0 {
		t.Fatalf("the flooding workload was not capped: %+v", snap[7])
	}
}

// A retry pass must cost O(waiting hellos), not O(waiting x rows of the
// process): a flooding process owns thousands of rows, and the old per-hello
// scan of them starved the ring reader.
func TestRetryCostDoesNotGrowWithRows(t *testing.T) {
	tab := connstate.New(100000)
	base := time.Now()
	for i := 0; i < 9000; i++ { // one busy process: many rows to other servers
		d := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		tab.OnConnect(connstate.ConnectEvent{PID: 42, Time: base.Add(time.Duration(i) * time.Microsecond),
			Tuple: connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(10000 + i), DstAddr: d, DstPort: 443}})
	}
	p := newProcessor(tab, 0)
	p.maxPending = 4000
	hello := clientHello(t, "x.example")
	for i := 0; i < 1500; i++ {
		d := netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}) // none of these has a row
		ev, _ := DecodeEvent(encode(7, 42, uint16(20000+i), 443, d, hello))
		p.handle(ev)
	}
	start := time.Now()
	for i := 0; i < 5; i++ {
		p.retry()
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("5 retry passes over 1500 waiting hellos took %v", el)
	}
}

// Measured on the test VM: under a registered connect flood the daemon's
// pipeline delivers the connect row of a flow 30-120 s after the ClientHello
// was read. A hello must still be attached when its row shows up 90 s late
// (with the earlier 30 s hold, 48-52 % of the names were lost at 500 conn/s),
// and the hold stays bounded: a row that never shows up is counted as gave-up.
func TestHelloSurvivesNinetySecondRowDelay(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	p := newProcessor(tab, 0)
	clock := time.Now()
	p.now = func() time.Time { return clock }
	ev, _ := DecodeEvent(encode(7, 42, 40001, 443, dst, clientHello(t, "late.example")))
	p.handle(ev)
	clock = clock.Add(90 * time.Second)
	p.retry()
	if c := p.snapshot()[7]; c.GaveUp != 0 || c.Pending != 1 {
		t.Fatalf("hello given up after 90 s: %+v", c)
	}
	connect(tab, 42, 40001, dst)
	p.retry()
	if got := sniOf(tab, 42, dst); got != "late.example" {
		t.Fatalf("SNI = %q", got)
	}
	// A row that never comes is dropped at the age limit, counted.
	ev2, _ := DecodeEvent(encode(7, 42, 40002, 443, dst, clientHello(t, "never.example")))
	p.handle(ev2)
	clock = clock.Add(DefaultPendingAge + time.Second)
	p.retry()
	if c := p.snapshot()[7]; c.GaveUp != 1 || c.Pending != 0 {
		t.Fatalf("never-arriving row not counted: %+v", c)
	}
}
