package connstate

import (
	"net/netip"
	"testing"
	"time"
)

// fillPID gives pid n rows, all to different destinations.
func fillPID(tab *Table, pid uint32, n int) {
	base := time.Now()
	for i := 0; i < n; i++ {
		d := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String()
		tab.OnConnect(ConnectEvent{PID: pid, Tuple: mkTuple("10.0.0.5", uint16(20000+i), d, 443), Time: base.Add(time.Duration(i) * time.Millisecond)})
	}
}

func TestSNIForDstSemantics(t *testing.T) {
	tab := New(0)
	older := mkTuple("10.0.0.5", 33333, "1.2.3.4", 443)
	newer := mkTuple("10.0.0.5", 33334, "1.2.3.4", 443)
	newest := mkTuple("10.0.0.5", 33335, "1.2.3.4", 443) // no SNI
	base := time.Now()
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: older, Time: base})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: newer, Time: base.Add(time.Second)})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: newest, Time: base.Add(2 * time.Second)})
	tab.OnConnect(ConnectEvent{PID: 2, Tuple: mkTuple("10.0.0.6", 1, "1.2.3.4", 443), Time: base})
	tab.AttachSNI(older, "old.example")
	tab.AttachSNI(newer, "new.example")
	if got := tab.SNIForDst(1, "1.2.3.4", 443); got != "new.example" {
		t.Fatalf("want the newest row that has an SNI, got %q", got)
	}
	if got := tab.SNIForDst(2, "1.2.3.4", 443); got != "" {
		t.Fatalf("other pid leaked SNI %q", got)
	}
	if got := tab.SNIForDst(1, "1.2.3.4", 80); got != "" {
		t.Fatalf("wrong port matched %q", got)
	}
	if got := tab.SNIForDst(1, "not-an-ip", 443); got != "" {
		t.Fatalf("bad ip matched %q", got)
	}
}

func TestNewestToDst(t *testing.T) {
	tab := New(0)
	a := mkTuple("10.0.0.5", 33333, "1.2.3.4", 443)
	b := mkTuple("10.0.0.5", 33334, "1.2.3.4", 443)
	base := time.Now()
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: a, Time: base})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: b, Time: base.Add(time.Second)})
	tab.UpdateBytes(a, 0, 111)
	tab.UpdateBytes(b, 0, 222)
	tab.AttachSNI(b, "b.example")
	v, ok := tab.NewestToDst(1, netip.MustParseAddr("1.2.3.4"), 443)
	if !ok || v.BytesOut != 222 || v.SNI != "b.example" {
		t.Fatalf("want the newest row (222 bytes, b.example), got ok=%v %+v", ok, v)
	}
	if _, ok := tab.NewestToDst(1, netip.MustParseAddr("::ffff:1.2.3.4"), 443); !ok {
		t.Fatal("v4-mapped lookup missed the row")
	}
	if _, ok := tab.NewestToDst(1, netip.MustParseAddr("1.2.3.5"), 443); ok {
		t.Fatal("found a row for an address nothing connected to")
	}
}

// The per-event consumers (pipeline SNI/ALPN lookup, snicheck) must not copy,
// sort or format the pid's rows: under a 50 000-connect flood that was the
// daemon's top CPU consumer (O(rows log rows) per event).
func TestDstLookupsDoNotAllocate(t *testing.T) {
	tab := New(0)
	fillPID(tab, 7, 256)
	dst := netip.MustParseAddr("10.1.0.200")
	for name, f := range map[string]func(){
		"SNIForDst":   func() { _ = tab.SNIForDst(7, "10.1.0.200", 443) },
		"ALPNForDst":  func() { _ = tab.ALPNForDst(7, "10.1.0.200", 443) },
		"NewestToDst": func() { _, _ = tab.NewestToDst(7, dst, 443) },
	} {
		if n := testing.AllocsPerRun(20, f); n > 2 {
			t.Errorf("%s allocates %.0f times per call over 256 rows; want a scan in place", name, n)
		}
	}
}
