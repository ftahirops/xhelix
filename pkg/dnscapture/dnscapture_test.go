package dnscapture

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	t0     = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	client = Process{PID: 4242, StartBootNS: 1_000_000, PIDNS: 4026531836, CGroupID: 77}
	other  = Process{PID: 4343, StartBootNS: 2_000_000, PIDNS: 4026531836, CGroupID: 77}
	stub   = netip.MustParseAddr("127.0.0.53")
)

func mustName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func buildQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: mustName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type rr struct {
	owner string
	typ   dnsmessage.Type
	val   string // IP or CNAME target
	ttl   uint32
}

func buildAnswer(t *testing.T, id uint16, qname string, typ dnsmessage.Type, rrs ...rr) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: mustName(qname), Type: typ, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	for _, r := range rrs {
		h := dnsmessage.ResourceHeader{Name: mustName(r.owner), Class: dnsmessage.ClassINET, TTL: r.ttl}
		var err error
		switch r.typ {
		case dnsmessage.TypeA:
			a := netip.MustParseAddr(r.val).As4()
			err = b.AResource(h, dnsmessage.AResource{A: a})
		case dnsmessage.TypeAAAA:
			a := netip.MustParseAddr(r.val).As16()
			err = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a})
		case dnsmessage.TypeCNAME:
			err = b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: mustName(r.val)})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func udp(dir Dir, p Process, sock uint64, data []byte, at time.Time) Record {
	return Record{Dir: dir, Proto: ProtoUDP, SockID: sock, LocalPort: 40001, Peer: stub, PeerPort: 53, PeerKnown: true,
		Total: uint32(len(data)), Data: data, Proc: p, Comm: "client", At: at}
}

func TestUDPAcceptedFollowsCNAMEChain(t *testing.T) {
	tr := New(Config{})
	if _, o := tr.Observe(udp(DirQuery, client, 9, buildQuery(t, 0x1234, "WwW.Example.COM.", dnsmessage.TypeA), t0)); o != OutcomeQuery {
		t.Fatalf("query outcome %s", o)
	}
	ans := buildAnswer(t, 0x1234, "WwW.Example.COM.", dnsmessage.TypeA,
		rr{"www.example.com.", dnsmessage.TypeCNAME, "edge.cdn.example.net.", 300},
		rr{"edge.cdn.example.net.", dnsmessage.TypeA, "93.184.216.34", 60},
		rr{"edge.cdn.example.net.", dnsmessage.TypeA, "93.184.216.35", 120},
		rr{"bank.example.org.", dnsmessage.TypeA, "6.6.6.6", 9999}, // off-chain: must be ignored
	)
	res, o := tr.Observe(udp(DirAnswer, client, 9, ans, t0.Add(20*time.Millisecond)))
	if o != OutcomeAccepted || len(res) != 1 {
		t.Fatalf("answer outcome %s res=%v", o, res)
	}
	r := res[0]
	if r.QName != "www.example.com" || r.Canonical != "edge.cdn.example.net" || r.QType != "A" || r.RCode != "Success" {
		t.Fatalf("names: %+v", r)
	}
	if len(r.IPs) != 2 || r.IPs[0].String() != "93.184.216.34" || r.IPs[1].String() != "93.184.216.35" {
		t.Fatalf("ips: %v", r.IPs)
	}
	if r.TTL != 60*time.Second || r.Retention != 660*time.Second { // max(TTL+Grace=360s, Horizon+60s=660s)
		t.Fatalf("ttl %v retention %v", r.TTL, r.Retention)
	}
	if r.Proc != client || r.Resolver != netip.AddrPortFrom(stub, 53) {
		t.Fatalf("attribution %+v", r)
	}
	if !tr.Observed(client, t0.Add(time.Second)) || tr.Observed(other, t0.Add(time.Second)) {
		t.Fatal("Observed must be true only for the resolving process generation")
	}
	// Same pid, different start time (pid reuse): not observed.
	reused := client
	reused.StartBootNS++
	if tr.Observed(reused, t0.Add(time.Second)) {
		t.Fatal("pid reuse inherited attribution")
	}
}

func TestSpoofedAndUnsolicitedRejected(t *testing.T) {
	q := func(tr *Tracker) {
		if _, o := tr.Observe(udp(DirQuery, client, 9, buildQuery(t, 7, "api.example.com.", dnsmessage.TypeA), t0)); o != OutcomeQuery {
			t.Fatalf("query %s", o)
		}
	}
	good := func() []byte {
		return buildAnswer(t, 7, "api.example.com.", dnsmessage.TypeA, rr{"api.example.com.", dnsmessage.TypeA, "203.0.113.10", 30})
	}
	cases := []struct {
		name  string
		setup func(*Tracker)
		rec   func() Record
		want  Outcome
	}{
		{"unsolicited (no query)", func(*Tracker) {}, func() Record { return udp(DirAnswer, client, 9, good(), t0) }, OutcomeUnsolicited},
		{"wrong txid", q, func() Record {
			return udp(DirAnswer, client, 9, buildAnswer(t, 8, "api.example.com.", dnsmessage.TypeA, rr{"api.example.com.", dnsmessage.TypeA, "6.6.6.6", 30}), t0)
		}, OutcomeMismatch},
		{"wrong question", q, func() Record {
			return udp(DirAnswer, client, 9, buildAnswer(t, 7, "evil.example.com.", dnsmessage.TypeA, rr{"evil.example.com.", dnsmessage.TypeA, "6.6.6.6", 30}), t0)
		}, OutcomeMismatch},
		{"wrong peer port", q, func() Record { r := udp(DirAnswer, client, 9, good(), t0); r.PeerPort = 5353; return r }, OutcomePeer},
		{"wrong peer addr", q, func() Record {
			r := udp(DirAnswer, client, 9, good(), t0)
			r.Peer = netip.MustParseAddr("127.0.0.1")
			return r
		}, OutcomePeer},
		{"peer unknown", q, func() Record { r := udp(DirAnswer, client, 9, good(), t0); r.PeerKnown = false; return r }, OutcomePeer},
		{"wrong local port", q, func() Record { r := udp(DirAnswer, client, 9, good(), t0); r.LocalPort = 40002; return r }, OutcomePeer},
		{"wrong transport", q, func() Record {
			r := udp(DirAnswer, client, 9, good(), t0)
			r.Proto = ProtoTCP
			r.Data = append([]byte{0, byte(len(r.Data))}, r.Data...)
			r.Total = uint32(len(r.Data))
			return r
		}, OutcomePeer},
		{"other socket", q, func() Record { return udp(DirAnswer, client, 10, good(), t0) }, OutcomeUnsolicited},
		{"other process", q, func() Record { return udp(DirAnswer, other, 9, good(), t0) }, OutcomeUnsolicited},
		{"expired query", q, func() Record { return udp(DirAnswer, client, 9, good(), t0.Add(11*time.Second)) }, OutcomeUnsolicited},
		{"query flag on answer", q, func() Record {
			return udp(DirAnswer, client, 9, buildQuery(t, 7, "api.example.com.", dnsmessage.TypeA), t0)
		}, OutcomeMalformed},
		{"too short", q, func() Record { return udp(DirAnswer, client, 9, []byte{0, 7, 0x80}, t0) }, OutcomeMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := New(Config{})
			c.setup(tr)
			res, o := tr.Observe(c.rec())
			if o != c.want || len(res) != 0 {
				t.Fatalf("outcome %s (want %s) res=%v", o, c.want, res)
			}
			if tr.Observed(client, t0.Add(time.Second)) {
				t.Fatal("a rejected response made the process observed")
			}
		})
	}
}

func TestQueryConsumedOnce(t *testing.T) {
	tr := New(Config{})
	tr.Observe(udp(DirQuery, client, 9, buildQuery(t, 7, "api.example.com.", dnsmessage.TypeA), t0))
	ans := buildAnswer(t, 7, "api.example.com.", dnsmessage.TypeA, rr{"api.example.com.", dnsmessage.TypeA, "203.0.113.10", 30})
	if _, o := tr.Observe(udp(DirAnswer, client, 9, ans, t0)); o != OutcomeAccepted {
		t.Fatalf("first: %s", o)
	}
	spoof := buildAnswer(t, 7, "api.example.com.", dnsmessage.TypeA, rr{"api.example.com.", dnsmessage.TypeA, "6.6.6.6", 30})
	if res, o := tr.Observe(udp(DirAnswer, client, 9, spoof, t0)); o != OutcomeUnsolicited || len(res) != 0 {
		t.Fatalf("second response to one query accepted: %s %v", o, res)
	}
}

// glibc sends A and AAAA on one socket (sendmmsg); both must match.
func TestParallelAAndAAAASameSocket(t *testing.T) {
	tr := New(Config{})
	tr.Observe(udp(DirQuery, client, 9, buildQuery(t, 11, "dual.example.com.", dnsmessage.TypeA), t0))
	tr.Observe(udp(DirQuery, client, 9, buildQuery(t, 11, "dual.example.com.", dnsmessage.TypeAAAA), t0))
	r6, o6 := tr.Observe(udp(DirAnswer, client, 9, buildAnswer(t, 11, "dual.example.com.", dnsmessage.TypeAAAA, rr{"dual.example.com.", dnsmessage.TypeAAAA, "2001:db8::1", 30}), t0))
	r4, o4 := tr.Observe(udp(DirAnswer, client, 9, buildAnswer(t, 11, "dual.example.com.", dnsmessage.TypeA, rr{"dual.example.com.", dnsmessage.TypeA, "198.51.100.7", 30}), t0))
	if o6 != OutcomeAccepted || o4 != OutcomeAccepted || r6[0].IPs[0].String() != "2001:db8::1" || r4[0].IPs[0].String() != "198.51.100.7" {
		t.Fatalf("a=%s %v aaaa=%s %v", o4, r4, o6, r6)
	}
}

func tcp(dir Dir, p Process, sock uint64, data []byte, total int, at time.Time) Record {
	return Record{Dir: dir, Proto: ProtoTCP, SockID: sock, LocalPort: 50001, Peer: stub, PeerPort: 53, PeerKnown: true,
		Total: uint32(total), Data: data, Proc: p, At: at}
}

func framed(m []byte) []byte { return append([]byte{byte(len(m) >> 8), byte(len(m))}, m...) }

func TestTCPReassembly(t *testing.T) {
	tr := New(Config{})
	q := framed(buildQuery(t, 99, "tcp.example.com.", dnsmessage.TypeA))
	// glibc writev(len, query): one sendmsg, both segments captured.
	if _, o := tr.Observe(tcp(DirQuery, client, 5, q, len(q), t0)); o != OutcomeQuery {
		t.Fatalf("tcp query %s", o)
	}
	a := framed(buildAnswer(t, 99, "tcp.example.com.", dnsmessage.TypeA, rr{"tcp.example.com.", dnsmessage.TypeA, "192.0.2.44", 30}))
	// glibc reads the 2-byte length, then the body.
	if res, o := tr.Observe(tcp(DirAnswer, client, 5, a[:2], 2, t0)); o != OutcomeBuffered || len(res) != 0 {
		t.Fatalf("length read: %s", o)
	}
	res, o := tr.Observe(tcp(DirAnswer, client, 5, a[2:], len(a)-2, t0))
	if o != OutcomeAccepted || len(res) != 1 || res[0].IPs[0].String() != "192.0.2.44" {
		t.Fatalf("body read: %s %v", o, res)
	}
	if tr.Stats().Streams != 0 {
		t.Fatalf("stream not released: %+v", tr.Stats())
	}
}

func TestTCPTruncatedCaptureParsedLeniently(t *testing.T) {
	tr := New(Config{})
	q := framed(buildQuery(t, 5, "big.example.com.", dnsmessage.TypeA))
	tr.Observe(tcp(DirQuery, client, 5, q, len(q), t0))
	var rrs []rr
	for i := 0; i < 60; i++ {
		rrs = append(rrs, rr{"big.example.com.", dnsmessage.TypeA, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String(), 30})
	}
	a := framed(buildAnswer(t, 5, "big.example.com.", dnsmessage.TypeA, rrs...))
	if len(a) <= 512 {
		t.Fatalf("fixture too small: %d", len(a))
	}
	res, o := tr.Observe(tcp(DirAnswer, client, 5, a[:512], len(a), t0)) // kernel cap
	if o != OutcomeAccepted || len(res) != 1 || !res[0].Truncated || len(res[0].IPs) == 0 || len(res[0].IPs) >= 60 {
		t.Fatalf("truncated: %s %+v", o, res)
	}
	if tr.Stats().Streams != 0 {
		t.Fatal("cut stream kept (would desynchronise)")
	}
}

func TestUnattributedRecordRejected(t *testing.T) {
	tr := New(Config{})
	p := client
	p.StartBootNS = 0
	if _, o := tr.Observe(udp(DirQuery, p, 9, buildQuery(t, 1, "a.example.com.", dnsmessage.TypeA), t0)); o != OutcomeUnattributed {
		t.Fatalf("%s", o)
	}
	if tr.Observed(p, t0) {
		t.Fatal("process without kernel start time observed")
	}
}

func accept(t *testing.T, tr *Tracker, p Process, id uint16, at time.Time) {
	t.Helper()
	tr.Observe(udp(DirQuery, p, 9, buildQuery(t, id, "h.example.com.", dnsmessage.TypeA), at))
	if _, o := tr.Observe(udp(DirAnswer, p, 9, buildAnswer(t, id, "h.example.com.", dnsmessage.TypeA, rr{"h.example.com.", dnsmessage.TypeA, "203.0.113.1", 30}), at)); o != OutcomeAccepted {
		t.Fatalf("accept: %s", o)
	}
}

func TestObservedHorizonAndLossBlank(t *testing.T) {
	tr := New(Config{Horizon: time.Minute, LossBlank: 5 * time.Minute})
	accept(t, tr, client, 1, t0)
	if !tr.Observed(client, t0.Add(59*time.Second)) || tr.Observed(client, t0.Add(61*time.Second)) {
		t.Fatal("horizon")
	}
	tr.NoteLoss(t0.Add(2 * time.Minute))
	accept(t, tr, client, 2, t0.Add(3*time.Minute))
	if tr.Observed(client, t0.Add(3*time.Minute)) {
		t.Fatal("observed inside the loss blanking window")
	}
	accept(t, tr, client, 3, t0.Add(7*time.Minute+time.Second))
	if !tr.Observed(client, t0.Add(7*time.Minute+2*time.Second)) {
		t.Fatal("not observed after the blanking window")
	}
	if tr.Stats().Lost() == 0 {
		t.Fatal("loss not counted")
	}
}

func TestBoundsAndEvictionCounters(t *testing.T) {
	tr := New(Config{MaxPending: 4, MaxProcesses: 2})
	for i := 0; i < 10; i++ {
		tr.Observe(udp(DirQuery, client, uint64(i), buildQuery(t, uint16(i), "x.example.com.", dnsmessage.TypeA), t0))
	}
	st := tr.Stats()
	if st.Pending > 4 || st.PendingEvicted != 6 || st.Lost() < 6 {
		t.Fatalf("pending bound: %+v", st)
	}
	for i := 0; i < 5; i++ {
		accept(t, tr, Process{PID: uint32(100 + i), StartBootNS: 5}, 1, t0)
	}
	if st := tr.Stats(); st.Processes > 2 || st.ProcsEvicted == 0 {
		t.Fatalf("process bound: %+v", st)
	}
	tr.Sweep(t0.Add(time.Hour))
	if st := tr.Stats(); st.Pending != 0 || st.Processes != 0 {
		t.Fatalf("sweep: %+v", st)
	}
}

func TestQueryToNonDNSPeerIgnored(t *testing.T) {
	tr := New(Config{})
	r := udp(DirQuery, client, 9, buildQuery(t, 1, "a.example.com.", dnsmessage.TypeA), t0)
	r.PeerPort = 5353
	if _, o := tr.Observe(r); o != OutcomeIgnoredQuery || tr.Stats().Pending != 0 {
		t.Fatalf("%s", o)
	}
}

func TestControlCharacterNamesRejected(t *testing.T) {
	if _, ok := normName(dnsmessage.Name{Data: [255]byte{'a', 0x01, 'b', '.'}, Length: 4}); ok {
		t.Fatal("control byte accepted")
	}
	if n, ok := normName(mustName("_Srv._TCP.Example.com.")); !ok || n != "_srv._tcp.example.com" {
		t.Fatalf("%q %v", n, ok)
	}
}

// Review fix 4: one flooding process generation cannot blank another's
// attribution; its overflow is per-process and never global loss.
func TestFlooderCannotBlankOtherProcess(t *testing.T) {
	tr := New(Config{MaxPendingPerProc: 8, MaxStreamsPerProc: 2})
	accept(t, tr, other, 1, t0)
	accept(t, tr, client, 9, t0)
	if !tr.Observed(other, t0.Add(time.Second)) || !tr.Observed(client, t0.Add(time.Second)) {
		t.Fatal("setup: not observed")
	}
	// client floods queries on many sockets.
	for i := 0; i < 500; i++ {
		tr.Observe(udp(DirQuery, client, uint64(1000+i), buildQuery(t, uint16(i), "flood.example.com.", dnsmessage.TypeA), t0.Add(2*time.Second)))
	}
	st := tr.Stats()
	if st.PendingProcOverflow == 0 || st.PendingEvicted != 0 || st.LossEvents != 0 || st.Lost() != 0 {
		t.Fatalf("flood accounted as global loss: %+v", st)
	}
	if st.Pending > 8 {
		t.Fatalf("flooder pending %d exceeds its quota", st.Pending)
	}
	if !tr.Observed(other, t0.Add(3*time.Second)) {
		t.Fatal("flooder blanked another process's attribution")
	}
	// The flooder itself is invalidated (it WAS observed before the flood).
	if tr.Observed(client, t0.Add(5*time.Second)) {
		t.Fatal("flooder still observed after overflowing its quota")
	}
	// Other process keeps resolving normally while the flooder is at quota.
	tr.Observe(udp(DirQuery, other, 77, buildQuery(t, 0x77, "ok.example.com.", dnsmessage.TypeA), t0.Add(6*time.Second)))
	if _, o := tr.Observe(udp(DirAnswer, other, 77, buildAnswer(t, 0x77, "ok.example.com.", dnsmessage.TypeA, rr{"ok.example.com.", dnsmessage.TypeA, "203.0.113.9", 30}), t0.Add(6*time.Second))); o != OutcomeAccepted {
		t.Fatalf("other process answer: %s", o)
	}
}

func TestStreamFloodIsPerProcess(t *testing.T) {
	tr := New(Config{MaxStreamsPerProc: 2})
	accept(t, tr, other, 1, t0)
	for i := 0; i < 20; i++ {
		tr.Observe(tcp(DirAnswer, client, uint64(500+i), framed(buildQuery(t, 1, "a.example.com.", dnsmessage.TypeA))[:5], 5000, t0.Add(time.Second)))
	}
	st := tr.Stats()
	if st.StreamProcOverflow == 0 || st.StreamsDropped != 0 || st.Lost() != 0 {
		t.Fatalf("%+v", st)
	}
	if !tr.Observed(other, t0.Add(2*time.Second)) {
		t.Fatal("stream flood blanked another process")
	}
}

// Review fix 3c: a name hint must outlive the attribution horizon: with a
// 60s TTL and default horizon (10m) the retention is Horizon+60s, not TTL+Grace.
func TestHintRetentionCoversHorizon(t *testing.T) {
	tr := New(Config{})
	if got := tr.HintRetention(60 * time.Second); got != 11*time.Minute {
		t.Fatalf("retention %v, want 11m0s", got)
	}
	// A long TTL still dominates.
	if got := tr.HintRetention(time.Hour); got != time.Hour+300*time.Second {
		t.Fatalf("retention %v", got)
	}
	tr2 := New(Config{Horizon: 30 * time.Minute})
	if got := tr2.HintRetention(10 * time.Second); got != 31*time.Minute {
		t.Fatalf("retention %v", got)
	}
}
