package connstate

import (
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cgroupclass"
)

func mkTuple(srcIP string, srcPort uint16, dstIP string, dstPort uint16) Tuple {
	return Tuple{
		Proto:   ProtoTCP,
		SrcAddr: netip.MustParseAddr(srcIP),
		SrcPort: srcPort,
		DstAddr: netip.MustParseAddr(dstIP),
		DstPort: dstPort,
	}
}

func TestOnConnectInsertsAndIndexes(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 49152, "1.1.1.1", 443)
	tab.OnConnect(ConnectEvent{
		Time:        time.Unix(100, 0),
		PID:         42,
		Comm:        "curl",
		Exe:         "/usr/bin/curl",
		CGroupClass: cgroupclass.ClassUser,
		Unit:        "session-1.scope",
		UserID:      "1000",
		Tuple:       tup,
	})

	c, ok := tab.Lookup(tup)
	if !ok {
		t.Fatal("conn not in table")
	}
	if c.State != StateNew {
		t.Errorf("state = %s, want new", c.State)
	}
	if c.Direction != DirOutbound {
		t.Errorf("dir = %s, want outbound", c.Direction)
	}
	if c.PID != 42 || c.Comm != "curl" {
		t.Errorf("attribution wrong: %+v", c)
	}
	if c.CGroupClass != cgroupclass.ClassUser {
		t.Errorf("class = %s", c.CGroupClass)
	}

	byPID := tab.SnapshotByPID(42)
	if len(byPID) != 1 || byPID[0].Tuple != tup {
		t.Errorf("byPID index wrong: %+v", byPID)
	}
}

func TestUpdateBytesAttributedCreatesUDPFlow(t *testing.T) {
	tab := New(8)
	tup := Tuple{
		Proto: ProtoUDP, SrcPort: 53000,
		DstAddr: netip.MustParseAddr("2001:db8::53"), DstPort: 53,
	}
	now := time.Unix(123, 0)
	tab.UpdateBytesAttributed(tup, 0, 120, ConnectEvent{
		Time: now, PID: 42, Comm: "resolver", Exe: "/usr/bin/resolver",
	})
	c, ok := tab.Lookup(tup)
	if !ok {
		t.Fatal("first UDP byte event did not create a flow")
	}
	if c.BytesOut != 120 || c.BytesIn != 0 {
		t.Fatalf("byte counters = out:%d in:%d, want out:120 in:0", c.BytesOut, c.BytesIn)
	}
	if c.PID != 42 || c.Comm != "resolver" || c.Exe != "/usr/bin/resolver" {
		t.Fatalf("process attribution missing: %+v", c)
	}
	// P2b-B: a data record is not evidence of who opened the flow; a connected
	// UDP socket whose connect() was never seen is unknown, NOT outbound.
	if c.State != StateEstablished || c.Direction != DirUnknown || c.Origin != OriginUnknown || !c.Preexisting {
		t.Fatalf("new data-path flow state=%s direction=%s origin=%s preexisting=%v", c.State, c.Direction, c.Origin, c.Preexisting)
	}
	tab.UpdateBytesAttributed(tup, 1, 80, ConnectEvent{Time: now.Add(time.Second), PID: 42})
	c, _ = tab.Lookup(tup)
	if c.BytesIn != 80 || c.BytesOut != 120 {
		t.Fatalf("updated counters = out:%d in:%d", c.BytesOut, c.BytesIn)
	}
}

func TestStateTransitions(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 49152, "1.1.1.1", 443)
	t0 := time.Unix(100, 0)
	tab.OnConnect(ConnectEvent{Time: t0, PID: 1, Tuple: tup})

	tab.OnEstablished(tup, t0.Add(time.Millisecond))
	if c, _ := tab.Lookup(tup); c.State != StateEstablished {
		t.Fatalf("state after OnEstablished = %s", c.State)
	}

	tab.OnClose(tup, t0.Add(time.Second))
	if c, _ := tab.Lookup(tup); c.State != StateClosed {
		t.Fatalf("state after OnClose = %s", c.State)
	}
	if tab.Stats().Closed != 1 {
		t.Fatalf("Stats.Closed = %d", tab.Stats().Closed)
	}
}

func TestOnReset(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 1234, "8.8.8.8", 53)
	tab.OnConnect(ConnectEvent{PID: 7, Tuple: tup})
	tab.OnReset(tup, time.Unix(200, 0))
	c, _ := tab.Lookup(tup)
	if c.State != StateReset {
		t.Fatalf("state = %s, want reset", c.State)
	}
}

func TestSnapshotByClass(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ConnectEvent{
		PID: 1, CGroupClass: cgroupclass.ClassUser,
		Tuple: mkTuple("10.0.0.5", 1, "1.1.1.1", 443),
	})
	tab.OnConnect(ConnectEvent{
		PID: 2, CGroupClass: cgroupclass.ClassSystem,
		Tuple: mkTuple("10.0.0.5", 2, "2.2.2.2", 443),
	})
	tab.OnConnect(ConnectEvent{
		PID: 3, CGroupClass: cgroupclass.ClassContainer,
		Tuple: mkTuple("10.0.0.5", 3, "3.3.3.3", 443),
	})
	if got := len(tab.SnapshotByClass(cgroupclass.ClassUser)); got != 1 {
		t.Errorf("user = %d", got)
	}
	if got := len(tab.SnapshotByClass(cgroupclass.ClassSystem)); got != 1 {
		t.Errorf("system = %d", got)
	}
	if got := len(tab.SnapshotByClass(cgroupclass.ClassContainer)); got != 1 {
		t.Errorf("container = %d", got)
	}
}

func TestLateAttributionUpdatesIndex(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 5555, "1.1.1.1", 443)
	// First sighting: no pid yet (rare race — eBPF dropped it,
	// conntrack saw the flow first).
	tab.OnConnect(ConnectEvent{Tuple: tup})
	if len(tab.SnapshotByPID(99)) != 0 {
		t.Fatal("byPID populated before pid known")
	}
	// Second sighting fills in the pid.
	tab.OnConnect(ConnectEvent{PID: 99, Comm: "later", Tuple: tup})
	got := tab.SnapshotByPID(99)
	if len(got) != 1 {
		t.Fatalf("byPID after late attribution = %d", len(got))
	}
}

func TestSweepRemovesOldClosed(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 7777, "1.1.1.1", 80)
	t0 := time.Unix(1000, 0)
	tab.OnConnect(ConnectEvent{Time: t0, PID: 1, Tuple: tup})
	tab.OnClose(tup, t0)

	if n := tab.Sweep(t0.Add(30*time.Second), time.Minute, 0); n != 0 {
		t.Fatalf("early sweep removed %d, want 0", n)
	}
	if n := tab.Sweep(t0.Add(2*time.Minute), time.Minute, 0); n != 1 {
		t.Fatalf("late sweep removed %d, want 1", n)
	}
	if _, ok := tab.Lookup(tup); ok {
		t.Fatal("conn still present after sweep")
	}
}

func TestCapEvictsClosedFirst(t *testing.T) {
	tab := New(2)
	a := mkTuple("10.0.0.5", 1, "1.1.1.1", 443)
	b := mkTuple("10.0.0.5", 2, "2.2.2.2", 443)
	c := mkTuple("10.0.0.5", 3, "3.3.3.3", 443)

	tab.OnConnect(ConnectEvent{PID: 1, Tuple: a})
	tab.OnConnect(ConnectEvent{PID: 2, Tuple: b})
	tab.OnClose(a, time.Unix(50, 0))
	tab.OnConnect(ConnectEvent{PID: 3, Tuple: c})

	if _, ok := tab.Lookup(a); ok {
		t.Fatal("closed conn a should have been evicted")
	}
	if _, ok := tab.Lookup(b); !ok {
		t.Fatal("conn b should still be live")
	}
	if _, ok := tab.Lookup(c); !ok {
		t.Fatal("new conn c should be present")
	}
}

func TestStats(t *testing.T) {
	tab := New(0)
	tab.OnConnect(ConnectEvent{
		PID: 1, CGroupClass: cgroupclass.ClassUser,
		Tuple: mkTuple("10.0.0.5", 1, "1.1.1.1", 443),
	})
	tab.OnConnect(ConnectEvent{
		PID: 2, CGroupClass: cgroupclass.ClassSystem,
		Tuple: mkTuple("10.0.0.5", 2, "2.2.2.2", 443),
	})
	s := tab.Stats()
	if s.Live != 2 {
		t.Fatalf("live = %d", s.Live)
	}
	if s.ByState[StateNew] != 2 {
		t.Fatalf("byState[new] = %d", s.ByState[StateNew])
	}
	if s.ByClass[cgroupclass.ClassUser] != 1 || s.ByClass[cgroupclass.ClassSystem] != 1 {
		t.Fatalf("byClass = %+v", s.ByClass)
	}
}

func TestRecordDNSEnrichesNextConnect(t *testing.T) {
	tab := New(0)
	// DNS observation arrives first: pid 42 resolved example.com -> 1.2.3.4
	tab.RecordDNS(42, "example.com", []string{"1.2.3.4", "5.6.7.8"})

	// Now a connect from pid 42 to 1.2.3.4 should pick up the qname.
	tup := mkTuple("10.0.0.5", 49152, "1.2.3.4", 443)
	tab.OnConnect(ConnectEvent{
		PID:   42,
		Tuple: tup,
	})
	c, ok := tab.Lookup(tup)
	if !ok {
		t.Fatal("conn missing")
	}
	if c.DNSName != "example.com" {
		t.Fatalf("dns_name = %q, want example.com", c.DNSName)
	}

	// Different pid hitting same IP must NOT get the qname.
	tup2 := mkTuple("10.0.0.5", 49153, "1.2.3.4", 443)
	tab.OnConnect(ConnectEvent{PID: 99, Tuple: tup2})
	c2, _ := tab.Lookup(tup2)
	if c2.DNSName != "" {
		t.Fatalf("dns_name leaked across pids: %q", c2.DNSName)
	}
}

func TestRecordDNSIgnoresEmpty(t *testing.T) {
	tab := New(0)
	tab.RecordDNS(0, "x", []string{"1.2.3.4"}) // pid 0
	tab.RecordDNS(1, "", []string{"1.2.3.4"})  // empty qname
	tab.RecordDNS(1, "x", nil)                 // no IPs

	tab.OnConnect(ConnectEvent{PID: 1, Tuple: mkTuple("10.0.0.5", 1, "1.2.3.4", 443)})
	c, _ := tab.Lookup(mkTuple("10.0.0.5", 1, "1.2.3.4", 443))
	if c.DNSName != "" {
		t.Fatalf("dns_name = %q, want empty", c.DNSName)
	}
}

func TestAttachDNS(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 33333, "1.2.3.4", 443)
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: tup})
	tab.AttachDNS(tup, "example.com")
	if c, _ := tab.Lookup(tup); c.DNSName != "example.com" {
		t.Fatalf("dns = %q", c.DNSName)
	}
	// Second AttachDNS does not overwrite.
	tab.AttachDNS(tup, "evil.example")
	if c, _ := tab.Lookup(tup); c.DNSName != "example.com" {
		t.Fatalf("dns overwritten: %q", c.DNSName)
	}
}

func TestAttachALPN(t *testing.T) {
	tab := New(0)
	tup := mkTuple("10.0.0.5", 33333, "1.2.3.4", 443)
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: tup})
	tab.AttachALPN(tup, "grpc")
	if c, _ := tab.Lookup(tup); c.ALPN != "grpc" {
		t.Fatalf("alpn = %q", c.ALPN)
	}
	// Second AttachALPN does not overwrite.
	tab.AttachALPN(tup, "h2")
	if c, _ := tab.Lookup(tup); c.ALPN != "grpc" {
		t.Fatalf("alpn overwritten: %q", c.ALPN)
	}
}

func TestRecordDNSAnswerGenerationAndRetention(t *testing.T) {
	tab := New(0)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tab.now = func() time.Time { return now }
	tab.RecordDNSAnswer(42, 1000, "api.example.com", []string{"203.0.113.10"}, 90*time.Second)

	// Another generation of pid 42 (pid reuse) must not inherit the name.
	reused := mkTuple("10.0.0.5", 40000, "203.0.113.10", 443)
	tab.OnConnect(ConnectEvent{PID: 42, StartBootNS: 2000, Tuple: reused, Time: now})
	if c, _ := tab.Lookup(reused); c.DNSName != "" {
		t.Fatalf("name crossed process generations: %q", c.DNSName)
	}
	// Same generation, within TTL+grace (90s > the legacy 60s): named.
	same := mkTuple("10.0.0.5", 40001, "203.0.113.10", 443)
	tab.OnConnect(ConnectEvent{PID: 42, StartBootNS: 1000, Tuple: same, Time: now.Add(80 * time.Second)})
	if c, _ := tab.Lookup(same); c.DNSName != "api.example.com" {
		t.Fatalf("name within retention: %q", c.DNSName)
	}
	// After retention: not named.
	late := mkTuple("10.0.0.5", 40002, "203.0.113.10", 443)
	tab.OnConnect(ConnectEvent{PID: 42, StartBootNS: 1000, Tuple: late, Time: now.Add(91 * time.Second)})
	if c, _ := tab.Lookup(late); c.DNSName != "" {
		t.Fatalf("name after retention: %q", c.DNSName)
	}
}

func TestRecordDNSAnswerHardCapCountsEvictions(t *testing.T) {
	tab := New(0)
	var evicted uint64
	for i := 0; i < maxDNSHints+10; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
		evicted += tab.RecordDNSAnswer(uint32(7+i/1000), 1, "n.example.com", []string{ip}, time.Hour) // many generations: each under its quota
	}
	st := tab.Stats()
	if st.DNSHints > maxDNSHints || evicted != 10 || st.DNSHintEvicted != 10 {
		t.Fatalf("hints=%d evicted=%d stats=%d", st.DNSHints, evicted, st.DNSHintEvicted)
	}
}

// Review fix 3c: with the retention the dnscapture tracker hands out
// (max(TTL+Grace, Horizon+60s) = 11m for a 60s TTL), a connect 8 minutes
// after a 60s-TTL answer is still named.
func TestHintStillNamedAtMinuteEight(t *testing.T) {
	tab := New(0)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tab.now = func() time.Time { return now }
	retention := dnscapture.New(dnscapture.Config{}).HintRetention(60 * time.Second)
	tab.RecordDNSAnswer(42, 1000, "api.example.com", []string{"203.0.113.10"}, retention)
	c := mkTuple("10.0.0.5", 40000, "203.0.113.10", 443)
	tab.OnConnect(ConnectEvent{PID: 42, StartBootNS: 1000, Tuple: c, Time: now.Add(8 * time.Minute)})
	tab.now = func() time.Time { return now.Add(8 * time.Minute) }
	if got, _ := tab.Lookup(c); got.DNSName != "api.example.com" {
		t.Fatalf("name lost before the attribution horizon ended: %q", got.DNSName)
	}
}

// Review fix 4: one process generation exceeding its hint quota loses only
// ITS hints; another generation's hints survive and nothing is "evicted".
func TestHintQuotaPerGenerationIsolated(t *testing.T) {
	tab := New(0)
	tab.SetDNSHintQuota(8)
	var evicted, over uint64
	tab.RecordDNSAnswer(5, 50, "victim.example.com", []string{"198.51.100.5"}, time.Hour)
	for i := 0; i < 100; i++ {
		ip := netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}).String()
		e, o := tab.RecordDNSAnswerQuota(6, 60, "flood.example.com", []string{ip}, time.Hour)
		evicted += e
		over += o
	}
	st := tab.Stats()
	if over != 92 || st.DNSHintOverQuota != 92 || evicted != 0 || st.DNSHintEvicted != 0 {
		t.Fatalf("over=%d evicted=%d stats=%+v", over, evicted, st)
	}
	if st.DNSHints != 9 {
		t.Fatalf("hints %d, want 8 flooder + 1 victim", st.DNSHints)
	}
	tab.mu.RLock()
	got := tab.lookupDNSHintLocked(5, 50, netip.MustParseAddr("198.51.100.5"), time.Now())
	tab.mu.RUnlock()
	if got != "victim.example.com" {
		t.Fatalf("victim hint lost: %q", got)
	}
}

func TestALPNForDstMatchesSnapshotSemantics(t *testing.T) {
	tab := New(0)
	older := mkTuple("10.0.0.5", 33333, "1.2.3.4", 443)
	newer := mkTuple("10.0.0.5", 33334, "1.2.3.4", 443)
	noALPN := mkTuple("10.0.0.5", 33335, "1.2.3.4", 443)
	other := mkTuple("10.0.0.5", 33336, "9.9.9.9", 443)
	base := time.Now()
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: older, Time: base})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: newer, Time: base.Add(time.Second)})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: noALPN, Time: base.Add(2 * time.Second)})
	tab.OnConnect(ConnectEvent{PID: 1, Tuple: other, Time: base.Add(3 * time.Second)})
	tab.OnConnect(ConnectEvent{PID: 2, Tuple: mkTuple("10.0.0.6", 1, "1.2.3.4", 443), Time: base})
	tab.AttachALPN(older, "http/1.1")
	tab.AttachALPN(newer, "h2")
	tab.AttachALPN(other, "grpc")
	if got := tab.ALPNForDst(1, "1.2.3.4", 443); got != "h2" {
		t.Fatalf("want newest ALPN conn h2, got %q", got)
	}
	if got := tab.ALPNForDst(1, "9.9.9.9", 443); got != "grpc" {
		t.Fatalf("got %q", got)
	}
	if got := tab.ALPNForDst(2, "1.2.3.4", 443); got != "" {
		t.Fatalf("other pid leaked ALPN %q", got)
	}
	if got := tab.ALPNForDst(1, "1.2.3.4", 80); got != "" {
		t.Fatalf("wrong port matched %q", got)
	}
}
