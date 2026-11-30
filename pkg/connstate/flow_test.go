package connstate

import (
	"net/netip"
	"testing"
	"time"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

var t0 = time.Unix(1_800_000_000, 0)

func ev(pid uint32, tup Tuple) ConnectEvent {
	return ConnectEvent{Time: t0, PID: pid, Comm: "p", Tuple: tup, StartBootNS: uint64(pid) * 1000}
}

func tcp(sport uint16, dst string, dport uint16) Tuple {
	return Tuple{Proto: ProtoTCP, SrcPort: sport, DstAddr: addr(dst), DstPort: dport}
}

func udp(sport uint16, dst string, dport uint16) Tuple {
	return Tuple{Proto: ProtoUDP, SrcPort: sport, DstAddr: addr(dst), DstPort: dport}
}

func TestOriginDirectionIsDerivedFromOriginOnly(t *testing.T) {
	for o, want := range map[Origin]Direction{OriginConnect: DirOutbound, OriginAccept: DirInbound, OriginUnknown: DirUnknown} {
		if got := o.Direction(); got != want {
			t.Errorf("%s -> %s, want %s", o, got, want)
		}
	}
}

// Accepted socket: bytes in BOTH data directions and the close stay inbound;
// the owning (server) process is attributed; nothing is counted outbound.
func TestAcceptedFlowBytesAndCloseAreInbound(t *testing.T) {
	for _, fam := range []struct{ peer string }{{"127.0.0.1"}, {"::1"}} {
		tab := New(0)
		srv := tcp(8080, fam.peer, 51000) // socket perspective: dst = remote peer, SrcPort = local port
		tab.OnAccept(ev(100, srv))
		in := tab.ObserveData(srv, 1, 10, false, ev(100, srv))
		out := tab.ObserveData(srv, 0, 20, false, ev(100, srv)) // server SENDS: data direction out, flow still inbound
		cl := tab.ObserveClose(srv, t0, ev(100, srv))
		for name, i := range map[string]FlowInfo{"in": in, "out": out, "close": cl} {
			if i.Origin != OriginAccept || i.Direction != DirInbound || !i.Tracked {
				t.Fatalf("%s %s: %+v", fam.peer, name, i)
			}
			if tab.AuditOutbound(i) {
				t.Fatalf("%s %s: accepted flow allowed as outbound", fam.peer, name)
			}
		}
		c, _ := tab.Lookup(srv)
		if c.PID != 100 || c.BytesIn != 10 || c.BytesOut != 20 || c.State != StateClosed {
			t.Fatalf("%s row %+v", fam.peer, c)
		}
		st := tab.FlowStats()
		if st.FlowsTotal != 1 || st.FlowsByOrigin.Accept != 1 || st.FlowsByOrigin.Connect != 0 {
			t.Fatalf("%s stats %+v", fam.peer, st)
		}
		if st.AcceptedCountedOutbound != 0 {
			t.Fatalf("audit counter = %d", st.AcceptedCountedOutbound)
		}
	}
}

// A normal client/server exchange never trips the audit: the counter stays 0.
func TestAcceptedCountedOutboundStaysZero(t *testing.T) {
	tab := New(0)
	cli, srv := tcp(40000, "10.0.0.2", 8080), tcp(8080, "10.0.0.1", 40000)
	tab.OnConnect(ev(1, tcp(0, "10.0.0.2", 8080)))
	tab.OnConnect(ev(1, cli))
	tab.OnAccept(ev(2, srv))
	for i := 0; i < 3; i++ {
		for _, x := range []struct {
			tup Tuple
			pid uint32
		}{{cli, 1}, {srv, 2}} {
			for _, d := range []uint8{0, 1} {
				fi := tab.ObserveData(x.tup, d, 5, false, ev(x.pid, x.tup))
				if x.pid == 2 && (fi.Direction == DirOutbound || tab.AuditOutbound(fi)) {
					t.Fatal("server flow counted outbound")
				}
				if x.pid == 1 && !tab.AuditOutbound(fi) {
					t.Fatal("client flow not outbound")
				}
			}
		}
	}
	st := tab.FlowStats()
	if st.AcceptedCountedOutbound != 0 {
		t.Fatalf("accepted_counted_outbound = %d", st.AcceptedCountedOutbound)
	}
	if st.FlowsTotal != 2 || st.FlowsByOrigin.Connect != 1 || st.FlowsByOrigin.Accept != 1 || st.FlowsByOrigin.Unknown != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// The audit itself works: an inconsistent (accept, outbound) classification is
// refused and counted.
func TestAuditTripsOnAcceptedAsOutbound(t *testing.T) {
	tab := New(0)
	if tab.AuditOutbound(FlowInfo{Origin: OriginAccept, Direction: DirOutbound}) {
		t.Fatal("accepted flow allowed")
	}
	if tab.FlowStats().AcceptedCountedOutbound != 1 {
		t.Fatal("audit did not count")
	}
	if !tab.AuditOutbound(FlowInfo{Origin: OriginConnect, Direction: DirOutbound}) {
		t.Fatal("connect flow refused")
	}
	if tab.AuditOutbound(FlowInfo{Origin: OriginUnknown, Direction: DirUnknown}) || tab.AuditOutbound(FlowInfo{Origin: OriginAccept, Direction: DirInbound}) {
		t.Fatal("unknown/inbound flow allowed as outbound")
	}
	if tab.FlowStats().AcceptedCountedOutbound != 1 {
		t.Fatal("consistent inbound/unknown probes must not trip the audit")
	}
}

// One connect() = one flow: the syscall-hook row (local port 0) is re-keyed by
// the kprobe row, and later byte/close records join it.
func TestConnectSyscallAndKprobeRowsMerge(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ev(7, tcp(0, "10.1.1.1", 443)))
	tab.OnConnect(ev(7, tcp(41000, "10.1.1.1", 443)))
	if st := tab.FlowStats(); st.FlowsTotal != 1 || st.ConnectRowsRebound != 1 || tab.Stats().Live != 1 {
		t.Fatalf("stats %+v live=%d", st, tab.Stats().Live)
	}
	fi := tab.ObserveData(tcp(41000, "10.1.1.1", 443), 0, 100, false, ev(7, tcp(41000, "10.1.1.1", 443)))
	if fi.Origin != OriginConnect || !tab.AuditOutbound(fi) {
		t.Fatalf("%+v", fi)
	}
	tab.ObserveClose(tcp(41000, "10.1.1.1", 443), t0, ev(7, tcp(41000, "10.1.1.1", 443)))
	c, _ := tab.Lookup(tcp(41000, "10.1.1.1", 443))
	if c.State != StateClosed || c.BytesOut != 100 || !c.FromConnect {
		t.Fatalf("%+v", c)
	}
	if tab.FlowStats().FlowsTotal != 1 {
		t.Fatal("bytes/close created extra flows")
	}
}

// Another process's unbound connect row is never borrowed by peer alone.
func TestRebindNeverCrossesProcesses(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ev(7, tcp(0, "10.1.1.1", 443)))
	fi := tab.ObserveData(tcp(41000, "10.1.1.1", 443), 0, 9, false, ev(8, tcp(41000, "10.1.1.1", 443)))
	if fi.Origin != OriginUnknown || fi.Direction != DirUnknown {
		t.Fatalf("borrowed another process's connect: %+v", fi)
	}
}

// No connect/accept seen: unknown origin, counted, NEVER defaulted outbound.
func TestUnknownOriginNotOutbound(t *testing.T) {
	tab := New(0)
	tup := tcp(34000, "93.184.216.34", 443)
	fi := tab.ObserveData(tup, 0, 500, false, ev(9, tup))
	if fi.Origin != OriginUnknown || fi.Direction != DirUnknown || !fi.Preexisting || fi.Basis != "preexisting" {
		t.Fatalf("%+v", fi)
	}
	if tab.AuditOutbound(fi) {
		t.Fatal("unknown flow allowed as outbound")
	}
	cl := tab.ObserveClose(tup, t0, ev(9, tup))
	if cl.Direction != DirUnknown {
		t.Fatalf("%+v", cl)
	}
	st := tab.FlowStats()
	if st.FlowsTotal != 1 || st.FlowsOriginUnknown != 1 || st.PreexistingFlows != 1 || st.DirectionKnownRatio != 0 || st.ProcessAttachRatio != 1 {
		t.Fatalf("%+v", st)
	}
	// A close for a flow never seen at all also creates an unknown row.
	other := tcp(35000, "93.184.216.35", 443)
	if cl := tab.ObserveClose(other, t0, ConnectEvent{}); cl.Origin != OriginUnknown || !cl.Tracked {
		t.Fatalf("%+v", cl)
	}
	st = tab.FlowStats()
	if st.FlowsTotal != 2 || st.FlowsWithProcess != 1 || st.ProcessAttachRatio != 0.5 {
		t.Fatalf("process ratio %+v", st)
	}
}

// Later origin evidence upgrades an unknown row and moves the counters.
func TestUnknownUpgradedByAccept(t *testing.T) {
	tab := New(0)
	srv := tcp(8080, "10.0.0.9", 50000)
	tab.ObserveData(srv, 1, 5, false, ev(3, srv))
	tab.OnAccept(ev(3, srv))
	c, _ := tab.Lookup(srv)
	st := tab.FlowStats()
	if c.Origin != OriginAccept || c.Direction != DirInbound || st.OriginUpgraded != 1 ||
		st.FlowsByOrigin.Unknown != 0 || st.FlowsByOrigin.Accept != 1 || st.FlowsTotal != 1 || st.FlowsWithDirection != 1 {
		t.Fatalf("%+v %+v", c, st)
	}
}

// A listening / never-connected socket close has no peer: not a flow.
func TestCloseWithoutPeerIsNotAFlow(t *testing.T) {
	tab := New(0)
	fi := tab.ObserveClose(Tuple{Proto: ProtoTCP, SrcPort: 8080}, t0, ev(1, Tuple{}))
	if fi.Tracked || tab.FlowStats().FlowsTotal != 0 || tab.FlowStats().CloseNoPeerIgnored != 1 {
		t.Fatalf("%+v %+v", fi, tab.FlowStats())
	}
	fi = tab.ObserveClose(Tuple{Proto: ProtoTCP, SrcPort: 8080, DstAddr: addr("0.0.0.0")}, t0, ev(1, Tuple{}))
	if fi.Tracked || tab.FlowStats().FlowsTotal != 0 {
		t.Fatalf("unspecified peer created a flow: %+v", fi)
	}
}

// A closed row with the same 4-tuple is a NEW flow for a connect/accept, and
// stale rows of another process are not rejoined by late data.
func TestReusedTupleStartsNewFlow(t *testing.T) {
	tab := New(0)
	tup := tcp(40000, "10.0.0.2", 80)
	tab.OnConnect(ev(1, tup))
	tab.ObserveClose(tup, t0, ev(1, tup))
	tab.OnAccept(ev(2, tup)) // same tuple, now accepted by someone else
	c, _ := tab.Lookup(tup)
	if c.Origin != OriginAccept || c.PID != 2 || c.State != StateEstablished {
		t.Fatalf("%+v", c)
	}
	if st := tab.FlowStats(); st.FlowsTotal != 2 || st.FlowsReopened != 1 || st.FlowsByOrigin.Connect != 1 || st.FlowsByOrigin.Accept != 1 {
		t.Fatalf("%+v", st)
	}
	// closed row + data from a different process => fresh unknown flow
	tab.ObserveClose(tup, t0, ev(2, tup))
	fi := tab.ObserveData(tup, 0, 1, false, ev(3, tup))
	if fi.Origin != OriginUnknown {
		t.Fatalf("stale row rejoined by another process: %+v", fi)
	}
}

func TestUDPConnectedAdoptsSyscallConnectRow(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ev(5, tcp(0, "127.0.0.53", 53))) // sys_enter_connect: socket type unknown
	fi := tab.ObserveData(udp(52000, "127.0.0.53", 53), 0, 40, false, ev(5, udp(52000, "127.0.0.53", 53)))
	if fi.Origin != OriginConnect || fi.Direction != DirOutbound {
		t.Fatalf("%+v", fi)
	}
	rx := tab.ObserveData(udp(52000, "127.0.0.53", 53), 1, 80, false, ev(5, udp(52000, "127.0.0.53", 53)))
	if rx.Origin != OriginConnect {
		t.Fatalf("reply flipped direction: %+v", rx)
	}
	c, ok := tab.Lookup(udp(52000, "127.0.0.53", 53))
	if !ok || c.Tuple.Proto != ProtoUDP || c.BytesOut != 40 || c.BytesIn != 80 || tab.FlowStats().FlowsTotal != 1 {
		t.Fatalf("%+v ok=%v %+v", c, ok, tab.FlowStats())
	}
	// close of a connected UDP socket joins the same row
	tab.ObserveClose(udp(52000, "127.0.0.53", 53), t0, ev(5, udp(52000, "127.0.0.53", 53)))
	if c, _ := tab.Lookup(udp(52000, "127.0.0.53", 53)); c.State != StateClosed || tab.FlowStats().FlowsTotal != 1 {
		t.Fatalf("%+v", c)
	}
}

// Unconnected UDP: the first observed datagram decides (documented limit);
// the reply direction of the same peer never flips the flow.
func TestUDPUnconnectedFirstDatagram(t *testing.T) {
	tab := New(0)
	// server: first datagram is a RECEIVE from 10.0.0.9:5555 on local port 9999
	s := udp(9999, "10.0.0.9", 5555)
	sb := ev(20, s)
	sb.UDPBound = true // the server explicitly bound its local port
	rx := tab.ObserveData(s, 1, 30, true, sb)
	tx := tab.ObserveData(s, 0, 30, true, sb)
	if rx.Origin != OriginAccept || tx.Origin != OriginAccept || rx.Basis != "udp_first_recv_bound" || tab.AuditOutbound(tx) {
		t.Fatalf("server %+v %+v", rx, tx)
	}
	// client: first datagram is a SEND (sendto) then a reply is received
	c := udp(41000, "10.0.0.8", 9999)
	tx = tab.ObserveData(c, 0, 30, true, ev(21, c))
	rx = tab.ObserveData(c, 1, 30, true, ev(21, c))
	if tx.Origin != OriginConnect || rx.Origin != OriginConnect || tx.Basis != "udp_first_send" || !tab.AuditOutbound(rx) {
		t.Fatalf("client %+v %+v", tx, rx)
	}
	st := tab.FlowStats()
	if st.UDPFirstDatagramOrigin != 2 || st.FlowsTotal != 2 || st.FlowsByOrigin.Unknown != 0 {
		t.Fatalf("%+v", st)
	}
	// unconnected socket close carries no peer: closes this process's flows on that local port
	tab.ObserveClose(Tuple{Proto: ProtoUDP, SrcPort: 9999}, t0, ev(20, Tuple{}))
	if cc, _ := tab.Lookup(s); cc.State != StateClosed {
		t.Fatalf("unconnected close did not close the flow: %+v", cc)
	}
	if cc, _ := tab.Lookup(c); cc.State == StateClosed {
		t.Fatal("close of another local port closed a flow")
	}
}

func TestCountersPerProcessAndLoss(t *testing.T) {
	tab := New(0)
	tab.SetLossReporter(func() LossCounters { return LossCounters{RingbufDrops: 1, ConsumerDrops: 2, DecodeDrops: 3, KernelDrops: 4} })
	if st := tab.FlowStats(); st.RatiosDefined || st.ProcessAttachRatio != 0 {
		t.Fatalf("empty table claims ratios: %+v", st)
	}
	for i := 0; i < 4; i++ {
		tup := tcp(uint16(1000+i), "10.0.0.1", 80)
		pid := uint32(10 + i)
		if i == 3 {
			pid = 0 // ownerless record
		}
		tab.OnConnect(ev(pid, tup))
	}
	tab.ObserveData(tcp(2000, "10.0.0.1", 80), 0, 1, false, ev(50, tcp(2000, "10.0.0.1", 80))) // unknown
	st := tab.FlowStats()
	if !st.RatiosDefined || st.FlowsTotal != 5 || st.FlowsWithProcess != 4 || st.FlowsWithDirection != 4 ||
		st.ProcessAttachRatio != 0.8 || st.DirectionKnownRatio != 0.8 {
		t.Fatalf("%+v", st)
	}
	if st.Loss != (LossCounters{1, 2, 3, 4}) {
		t.Fatalf("loss %+v", st.Loss)
	}
	// late attribution of an ownerless row moves the process counter once
	tab.OnConnect(ev(77, tcp(1003, "10.0.0.1", 80)))
	tab.OnConnect(ev(77, tcp(1003, "10.0.0.1", 80)))
	if st := tab.FlowStats(); st.FlowsWithProcess != 5 || st.FlowsTotal != 5 {
		t.Fatalf("%+v", st)
	}
}
