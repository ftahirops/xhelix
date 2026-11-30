package connstate

import (
	"fmt"
	"testing"
	"time"
)

func evAt(pid uint32, tup Tuple, at time.Time) ConnectEvent {
	e := ev(pid, tup)
	e.Time = at
	return e
}

// Sparse C2: connect, quiet for longer than the sweep idle timeout (so the row
// is idle-expired and then swept), then a burst. The flow must stay outbound.
func TestSparseC2ConnectStaysOutboundAcrossSweep(t *testing.T) {
	tab := New(0)
	tup := tcp(40001, "203.0.113.7", 443)
	tab.OnConnect(evAt(30, tup, t0))
	tab.ObserveData(tup, 0, 100, false, evAt(30, tup, t0.Add(time.Second)))

	// 31 min quiet: first Sweep marks the row Timeout, the next removes it.
	tab.Sweep(t0.Add(31*time.Minute), 2*time.Minute, 30*time.Minute)
	tab.Sweep(t0.Add(34*time.Minute), 2*time.Minute, 30*time.Minute)
	if _, ok := tab.Lookup(tup); ok {
		t.Fatal("row should have been swept")
	}
	fi := tab.ObserveData(tup, 0, 500, false, evAt(30, tup, t0.Add(40*time.Minute)))
	if fi.Origin != OriginConnect || fi.Direction != DirOutbound || fi.Preexisting || !tab.AuditOutbound(fi) {
		t.Fatalf("sparse C2 flow lost its direction after sweep: %+v", fi)
	}
	st := tab.FlowStats()
	if st.OriginsRecovered != 1 || st.PreexistingFlows != 0 {
		t.Fatalf("%+v", st)
	}
}

// Data from the same process generation revives an idle-expired (Timeout) row.
func TestIdleExpiredRowIsRevivedKeepingOrigin(t *testing.T) {
	tab := New(0)
	tup := tcp(40002, "203.0.113.8", 443)
	tab.OnConnect(evAt(31, tup, t0))
	tab.Sweep(t0.Add(31*time.Minute), 2*time.Minute, 30*time.Minute)
	if c, _ := tab.Lookup(tup); c.State != StateTimeout {
		t.Fatalf("state=%v", c.State)
	}
	fi := tab.ObserveData(tup, 0, 9, false, evAt(31, tup, t0.Add(31*time.Minute+time.Second)))
	c, _ := tab.Lookup(tup)
	if fi.Origin != OriginConnect || c.State != StateEstablished || !c.ClosedAt.IsZero() || tab.FlowStats().RowsRevived != 1 {
		t.Fatalf("%+v %+v", fi, c)
	}
	// ANOTHER process on a timed-out row does not revive it (stale tuple reuse).
	tup2 := tcp(40003, "203.0.113.9", 443)
	tab.OnConnect(evAt(32, tup2, t0))
	tab.Sweep(t0.Add(31*time.Minute), 2*time.Minute, 30*time.Minute)
	if fi := tab.ObserveData(tup2, 0, 9, false, evAt(99, tup2, t0.Add(32*time.Minute))); fi.Origin == OriginConnect {
		t.Fatalf("foreign process inherited origin: %+v", fi)
	}
}

// The origin memory is per process generation, bounded and TTL-limited, and
// never contains flows that really closed.
func TestOriginIndexScopeTTLAndClosedExcluded(t *testing.T) {
	tab := New(0)
	tab.SetOriginIndex(3, time.Hour)
	mk := func(i int) Tuple { return tcp(uint16(41000+i), "203.0.113.20", 443) }
	// 5 idle connect flows; only the 3 most recent stay indexed (LRU bound).
	for i := 0; i < 5; i++ {
		tab.OnConnect(evAt(40, mk(i), t0.Add(time.Duration(i)*time.Second)))
	}
	tab.Sweep(t0.Add(40*time.Minute), time.Minute, 30*time.Minute)
	tab.Sweep(t0.Add(41*time.Minute), time.Minute, 30*time.Minute)
	if st := tab.FlowStats(); st.OriginIndexSize != 3 || st.OriginIndexEvicted != 2 {
		t.Fatalf("%+v", st)
	}
	// another generation of the same pid does not recover it
	e := evAt(40, mk(4), t0.Add(42*time.Minute))
	e.StartBootNS++
	if fi := tab.ObserveData(mk(4), 0, 1, false, e); fi.Origin != OriginUnknown {
		t.Fatalf("other generation recovered origin: %+v", fi)
	}
	// TTL (entry last-activity t0+3s; query 2h later)
	if fi := tab.ObserveData(mk(3), 0, 1, false, evAt(40, mk(3), t0.Add(40*time.Minute+2*time.Hour))); fi.Origin != OriginUnknown {
		t.Fatalf("expired origin recovered: %+v", fi)
	}
	// a flow that really CLOSED is a new flow when the tuple is reused
	cl := tcp(42000, "203.0.113.21", 443)
	tab.OnConnect(evAt(41, cl, t0))
	tab.OnClose(cl, t0.Add(time.Second))
	tab.Sweep(t0.Add(5*time.Minute), time.Minute, 30*time.Minute)
	if fi := tab.ObserveData(cl, 0, 1, false, evAt(41, cl, t0.Add(6*time.Minute))); fi.Origin != OriginUnknown {
		t.Fatalf("closed flow origin resurrected: %+v", fi)
	}
}

// At the cap, live OriginConnect rows outlive closed / unknown / accepted rows.
func TestEvictionPrefersTerminalAndLowValueOverLiveConnect(t *testing.T) {
	tab := New(60)
	tab.SetPerProcessQuota(1000)
	var connects []Tuple
	for i := 0; i < 20; i++ {
		tup := tcp(uint16(43000+i), "198.51.100.1", 443)
		connects = append(connects, tup)
		tab.OnConnect(evAt(50, tup, t0))
	}
	// churn far beyond the cap with accepted, unknown and closed flows that
	// are all MORE recent than the connect rows.
	for i := 0; i < 2000; i++ {
		at := t0.Add(time.Duration(i+1) * time.Second)
		switch i % 3 {
		case 0:
			tup := tcp(uint16(10000+i%5000), "192.0.2.1", 8080)
			tab.OnAccept(evAt(51, tup, at))
		case 1:
			tup := tcp(uint16(20000+i%5000), "192.0.2.2", 9)
			tab.ObserveData(tup, 0, 1, false, evAt(52, tup, at))
		default:
			tup := tcp(uint16(30000+i%5000), "192.0.2.3", 9)
			tab.OnConnect(evAt(53, tup, at))
			tab.OnClose(tup, at)
		}
	}
	for _, tup := range connects {
		c, ok := tab.Lookup(tup)
		if !ok || c.Origin != OriginConnect || c.State == StateClosed {
			t.Fatalf("live connect row evicted/changed: %v ok=%v %+v", tup, ok, c)
		}
	}
	st := tab.FlowStats()
	if st.LiveRows > 60 || st.RowsEvictedLiveConnect != 0 || st.RowsEvictedTerminal == 0 || st.RowsEvictedLowValue == 0 {
		t.Fatalf("%+v", st)
	}
}

// A live connect row that IS evicted (only live rows left) keeps its origin via
// the index.
func TestEvictedLiveConnectRowRecoversOrigin(t *testing.T) {
	tab := New(4)
	tab.SetPerProcessQuota(100)
	var first Tuple
	for i := 0; i < 8; i++ {
		tup := tcp(uint16(44000+i), "198.51.100.2", 443)
		if i == 0 {
			first = tup
		}
		tab.OnConnect(evAt(uint32(60+i), tup, t0.Add(time.Duration(i)*time.Second)))
	}
	if _, ok := tab.Lookup(first); ok {
		t.Fatal("expected eviction of the oldest live connect")
	}
	if tab.FlowStats().RowsEvictedLiveConnect == 0 {
		t.Fatalf("%+v", tab.FlowStats())
	}
	if fi := tab.ObserveData(first, 0, 1, false, evAt(60, first, t0.Add(time.Minute))); fi.Origin != OriginConnect {
		t.Fatalf("evicted connect lost origin: %+v", fi)
	}
}

// One process fanning out cannot evict other processes' rows; it evicts its own.
func TestPerProcessQuotaContainsFanOut(t *testing.T) {
	tab := New(1000)
	tab.SetPerProcessQuota(50)
	victim := tcp(45000, "198.51.100.3", 443)
	tab.OnConnect(evAt(70, victim, t0))
	for i := 0; i < 5000; i++ {
		tup := udp(uint16(1024+i), "192.0.2.77", uint16(1+i%60000))
		tab.ObserveData(tup, 0, 1, true, evAt(71, tup, t0.Add(time.Second)))
	}
	if c, ok := tab.Lookup(victim); !ok || c.Origin != OriginConnect {
		t.Fatalf("fan-out evicted another process's row: %+v %v", c, ok)
	}
	st := tab.FlowStats()
	if st.LiveRows > 51 || st.RowsEvictedProcQuota < 4900 {
		t.Fatalf("%+v", st)
	}
}

// Child cannot adopt a parent's lingering unbound connect row.
func TestChildCannotAdoptParentsUnboundConnectRow(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ev(80, tcp(0, "203.0.113.30", 443))) // parent's syscall-level row
	child := ev(81, tcp(50000, "203.0.113.30", 443))
	child.PPID = 80
	fi := tab.ObserveData(tcp(50000, "203.0.113.30", 443), 0, 5, false, child)
	if fi.Origin != OriginUnknown || !fi.Preexisting {
		t.Fatalf("child adopted parent's row: %+v", fi)
	}
	if tab.FlowStats().ConnectRowsRebound != 0 {
		t.Fatalf("%+v", tab.FlowStats())
	}
	// the parent itself still adopts its own row
	par := ev(80, tcp(50001, "203.0.113.30", 443))
	if fi := tab.ObserveData(tcp(50001, "203.0.113.30", 443), 0, 5, false, par); fi.Origin != OriginConnect {
		t.Fatalf("owner lost its row: %+v", fi)
	}
	// PID reuse: same pid, different start time, must not adopt either
	tab.OnConnect(ev(90, tcp(0, "203.0.113.31", 443)))
	re := ev(90, tcp(50002, "203.0.113.31", 443))
	re.StartBootNS++
	if fi := tab.ObserveData(tcp(50002, "203.0.113.31", 443), 0, 5, false, re); fi.Origin != OriginUnknown {
		t.Fatalf("reused pid adopted a row: %+v", fi)
	}
}

// Unconnected UDP: a DNS-server-like bound listener never makes its clients
// outbound destinations.
func TestUDPBoundServerStaysInboundForAllClients(t *testing.T) {
	tab := New(0)
	for i := 0; i < 20; i++ {
		c := udp(5353, fmt.Sprintf("10.0.0.%d", 10+i), uint16(30000+i))
		e := ev(100, c)
		e.UDPBound = true
		rx := tab.ObserveData(c, 1, 40, true, e)
		tx := tab.ObserveData(c, 0, 80, true, e)
		if rx.Origin != OriginAccept || tx.Origin != OriginAccept || tab.AuditOutbound(rx) || tab.AuditOutbound(tx) {
			t.Fatalf("bound UDP server made client %d outbound: %+v %+v", i, rx, tx)
		}
	}
	st := tab.FlowStats()
	if st.FlowsByOrigin.Accept != 20 || st.FlowsByOrigin.Bidirectional != 0 || st.DirectionHeuristicShare != 1 || st.DirectionProvenRatio != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestUDPEphemeralRecvFirstThenSendIsBidirectional(t *testing.T) {
	tab := New(0)
	c := udp(50100, "203.0.113.50", 5353)
	rx := tab.ObserveData(c, 1, 30, true, ev(110, c)) // C2 server speaks first
	if rx.Origin != OriginAmbiguous || rx.Direction != DirUnknown || tab.AuditOutbound(rx) {
		t.Fatalf("recv-first on ephemeral port must be unknown_bidirectional: %+v", rx)
	}
	if rx.Origin.String() != "unknown_bidirectional" {
		t.Fatal(rx.Origin.String())
	}
	// another process sending on the (shared) tuple does not promote it
	if fi := tab.ObserveData(c, 0, 5, true, ev(111, c)); fi.Origin == OriginBidirectional {
		t.Fatalf("foreign process promoted flow: %+v", fi)
	}
	tx := tab.ObserveData(c, 0, 30, true, ev(110, c))
	if tx.Origin != OriginBidirectional || tx.Direction != DirBidirectional || tx.Direction.String() != "bidirectional" || !tab.AuditOutbound(tx) {
		t.Fatalf("send after recv: %+v", tx)
	}
	if again := tab.ObserveData(c, 1, 30, true, ev(110, c)); again.Origin != OriginBidirectional {
		t.Fatalf("%+v", again)
	}
	st := tab.FlowStats()
	if st.FlowsByOrigin.Bidirectional != 1 || st.FlowsByOrigin.UnknownBidirectional != 0 || st.DirectionProvenRatio != 0 || st.DirectionHeuristicShare != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestDirectionProvenVsHeuristicSplit(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ev(1, tcp(1000, "10.0.0.1", 80))) // proven
	tab.OnAccept(ev(2, tcp(80, "10.0.0.2", 1001)))  // proven
	u := udp(2000, "10.0.0.3", 53)
	tab.ObserveData(u, 0, 1, true, ev(3, u))                                                  // heuristic first-send
	tab.ObserveData(tcp(3000, "10.0.0.4", 80), 0, 1, false, ev(4, tcp(3000, "10.0.0.4", 80))) // unknown
	st := tab.FlowStats()
	if st.DirectionProvenRatio != 0.5 || st.DirectionHeuristicShare != 0.25 || st.DirectionKnownRatio != 0.75 {
		t.Fatalf("%+v", st)
	}
}

func TestConsumerGuardCounters(t *testing.T) {
	tab := New(0)
	tab.NoteConsumerNonOutbound(ConsumerBeacon)
	tab.NoteConsumerNonOutbound(ConsumerBeacon)
	tab.NoteConsumerNonOutbound(ConsumerIntel)
	st := tab.FlowStats()
	if st.ConsumerSawNonOutbound != 3 || st.ConsumerSawNonOutboundBy[ConsumerBeacon] != 2 {
		t.Fatalf("%+v", st)
	}
}

// BenchmarkInsertAtCap: one insert into a full 100k-row table (every insert
// evicts one row). The old evictOneLocked scanned all 100k rows under the
// write lock per insert.
func BenchmarkInsertAtCap(b *testing.B) {
	tab := New(100_000)
	tab.SetPerProcessQuota(100_000)
	for i := 0; i < 100_000; i++ {
		tup := udp(uint16(i), "192.0.2.1", uint16(i>>16)+1)
		tab.ObserveData(tup, 0, 1, true, evAt(uint32(i%500)+1, tup, t0))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tup := udp(uint16(i), "198.51.100.1", uint16(i>>16)+7)
		tab.ObserveData(tup, 0, 1, true, evAt(uint32(i%500)+1, tup, t0))
	}
}

// Mechanism behind the intermittent NETFLOW eviction_keeps_direction failure
// (fixture, not product): a recovered live connect row survives eviction
// pressure only while it is live. Once closed it is tier 0 (cheapest to lose);
// the peer end's close with no row inserts a closed row, which evicts the
// oldest tier-0 row, i.e. the closed recovered row. A fixture sampling the row
// after the owner closes therefore races that eviction.
func TestRecoveredRowSurvivesWhileLiveButClosedRowIsFirstVictim(t *testing.T) {
	tab := New(3)
	tab.SetPerProcessQuota(1000)
	long := tcp(41000, "127.0.0.1", 9000)
	peer := Tuple{Proto: ProtoTCP, SrcPort: 9000, DstAddr: long.DstAddr, DstPort: 41000}
	tab.OnConnect(evAt(50, long, t0))
	tab.ObserveData(long, 0, 5, false, evAt(50, long, t0))
	for i := 0; i < 4; i++ { // churn evicts the live connect row (stashing its origin)
		tab.OnConnect(evAt(60, tcp(uint16(42000+i), "127.0.0.1", 9100), t0.Add(time.Second)))
	}
	if _, ok := tab.Lookup(long); ok {
		t.Fatal("setup: long row should be evicted")
	}
	tab.ObserveData(long, 0, 2000, false, evAt(50, long, t0.Add(2*time.Second)))
	c, ok := tab.Lookup(long)
	if !ok || !c.Recovered || c.Origin != OriginConnect {
		t.Fatalf("not recovered: ok=%v %+v", ok, c)
	}
	// more low-tier inserts while live: the live connect row must survive
	for i := 0; i < 3; i++ {
		tab.OnAccept(evAt(60, tcp(uint16(43000+i), "127.0.0.1", 9100), t0.Add(3*time.Second)))
	}
	if _, ok := tab.Lookup(long); !ok {
		t.Fatal("live recovered connect row was evicted by low-tier inserts")
	}
	tab.ObserveClose(long, t0.Add(4*time.Second), evAt(50, long, t0.Add(4*time.Second)))
	tab.ObserveClose(peer, t0.Add(4*time.Second), evAt(50, peer, t0.Add(4*time.Second)))
	if _, ok := tab.Lookup(long); ok {
		t.Fatal("closed recovered row should be the first eviction victim (tier 0)")
	}
}
