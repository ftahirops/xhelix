package shadowgate

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

var nameT0 = time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC)

func withNamed(p *cagepolicy.Policy) {
	p.EgressNamed = []cagepolicy.NamedAllow{{Name: "api.example.com", Port: 443, Proto: "tcp", Basis: basis(tier.Neutral)}}
}

func mustEval(t *testing.T, mut func(*cagepolicy.Policy), src NameAddrSource) *Evaluator {
	t.Helper()
	ev, err := NewEvaluatorWith(testPolicy(nameT0, mut), src)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func egressObs(ip string, port uint16, proto uint8, at time.Time) Observation {
	return Observation{Kind: KindEgress, Addr: netip.MustParseAddr(ip), Port: port, Proto: proto, At: at}
}

func cannotShadowHas(ev *Evaluator, sub string) bool {
	for _, c := range ev.CannotShadow {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

// Without a resolved-address source the named entry stays a visible gap.
func TestNamedEntryWithoutSourceStaysCannotShadow(t *testing.T) {
	ev := mustEval(t, withNamed, nil)
	if !cannotShadowHas(ev, "api.example.com") {
		t.Fatalf("a named entry the shadow cannot judge must be listed: %v", ev.CannotShadow)
	}
	if v := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, nameT0)); v.Result != WouldBlock {
		t.Fatalf("no source: %v", v)
	}
}

func TestNamedEntryJudgedAgainstAddressesAtEventTime(t *testing.T) {
	h := &NameHistory{}
	exp := nameT0.Add(5 * time.Minute)
	if err := h.Record("api.example.com", 443, "tcp", []netip.Addr{netip.MustParseAddr("203.0.113.50")}, nameT0, exp, nil); err != nil {
		t.Fatal(err)
	}
	// rotation: from nameT0+1h the name answers a different address
	if err := h.Record("api.example.com", 443, "tcp", []netip.Addr{netip.MustParseAddr("203.0.113.51")}, nameT0.Add(time.Hour), nameT0.Add(time.Hour+5*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	ev := mustEval(t, withNamed, h)
	if cannotShadowHas(ev, "api.example.com") {
		t.Fatalf("a named entry with a source must be judged: %v", ev.CannotShadow)
	}
	at := nameT0.Add(time.Minute)
	v := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, at))
	if v.Result != Allowed || v.Entry == 0 {
		t.Fatalf("resolved address at event time: %+v", v)
	}
	if got := ev.EgressEntries()[v.Entry-1]; got.Name != "api.example.com" || got.Key() != "name:api.example.com|443|tcp" {
		t.Fatalf("entry %+v", got)
	}
	// other address, other port, other protocol: blocked
	for _, o := range []Observation{
		egressObs("203.0.113.99", 443, protoTCP, at),
		egressObs("203.0.113.50", 8443, protoTCP, at),
		egressObs("203.0.113.50", 443, protoUDP, at),
	} {
		if r := ev.Eval(o).Result; r != WouldBlock {
			t.Fatalf("%+v: %v", o, r)
		}
	}
	// before the first answer, and long after expiry+stale: blocked
	if r := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, nameT0.Add(-time.Minute))).Result; r != WouldBlock {
		t.Fatalf("before any answer: %v", r)
	}
	if r := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, nameT0.Add(30*time.Minute))).Result; r != WouldBlock {
		t.Fatalf("past expiry plus staleness: %v", r)
	}
	// after the rotation the OLD address is no longer allowed, the new one is
	late := nameT0.Add(time.Hour + time.Minute)
	if r := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, late)).Result; r != WouldBlock {
		t.Fatalf("rotated-away address: %v", r)
	}
	if r := ev.Eval(egressObs("203.0.113.51", 443, protoTCP, late)).Result; r != Allowed {
		t.Fatalf("rotated-in address: %v", r)
	}
	// an event with no time is never judged allowed by a name
	if r := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, time.Time{})).Result; r != WouldBlock {
		t.Fatalf("zero event time: %v", r)
	}
	// unknown protocol: counted as ambiguous, never as coverage
	if v := ev.Eval(egressObs("203.0.113.50", 443, 0, at)); v.Result != AllowedAmbiguousProto || v.Entry != 0 {
		t.Fatalf("ambiguous: %+v", v)
	}
}

// A source (or a recorded answer) can never widen the signed policy.
func TestNamedEntryNeverWidensThePolicy(t *testing.T) {
	h := &NameHistory{}
	for _, bad := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1"} {
		if err := h.Record("api.example.com", 443, "tcp", []netip.Addr{netip.MustParseAddr(bad)}, nameT0, nameT0.Add(time.Hour), nil); err == nil {
			t.Fatalf("restricted answer %s accepted", bad)
		}
	}
	// a name the signed policy does not list is never consulted
	_ = h.Record("evil.example.com", 443, "tcp", []netip.Addr{netip.MustParseAddr("203.0.113.60")}, nameT0, nameT0.Add(time.Hour), nil)
	ev := mustEval(t, withNamed, h)
	if r := ev.Eval(egressObs("203.0.113.60", 443, protoTCP, nameT0.Add(time.Minute))).Result; r != WouldBlock {
		t.Fatalf("name not in the policy: %v", r)
	}
	// a hostile source that hands back loopback: the evaluator refuses it too
	ev = mustEval(t, withNamed, fixedSource{netip.MustParseAddr("127.0.0.1")})
	if r := ev.Eval(egressObs("127.0.0.1", 443, protoTCP, nameT0)).Result; r != WouldBlock {
		t.Fatalf("source returned loopback: %v", r)
	}
	// a name list pkg/cagedns refuses as a whole is never judged
	ev = mustEval(t, func(p *cagepolicy.Policy) {
		p.EgressNamed = []cagepolicy.NamedAllow{{Name: "*.example.com", Port: 443, Proto: "tcp", Basis: basis(tier.Neutral)}}
	}, fixedSource{netip.MustParseAddr("203.0.113.50")})
	if !cannotShadowHas(ev, "invalid") {
		t.Fatalf("invalid name list must be a visible gap: %v", ev.CannotShadow)
	}
	if r := ev.Eval(egressObs("203.0.113.50", 443, protoTCP, nameT0)).Result; r != WouldBlock {
		t.Fatalf("invalid list judged: %v", r)
	}
}

type fixedSource struct{ a netip.Addr }

func (f fixedSource) ResolvedAddrs(string, uint16, string, time.Time) []netip.Addr {
	return []netip.Addr{f.a}
}

func withPeerListen(p *cagepolicy.Policy) {
	p.Listen = []cagepolicy.ListenAllow{{Proto: "tcp", Port: 9000, PeerClass: "loopback", Basis: basis(tier.Neutral)}}
}

func acceptObs(port uint16, peer string) Observation {
	return Observation{Kind: KindListen, Port: port, Proto: protoTCP, Accept: true, PeerIP: peer}
}

func TestPeerScopedListenerJudgedAgainstPeerClass(t *testing.T) {
	ev := mustEval(t, withPeerListen, nil)
	if cannotShadowHas(ev, "peer-scoped") {
		t.Fatalf("peer-scoped listener must be judged: %v", ev.CannotShadow)
	}
	if r := ev.Eval(Observation{Kind: KindListen, Port: 9000, Proto: protoTCP}).Result; r != Allowed {
		t.Fatalf("bind of a port listed for some peer class: %v", r)
	}
	if r := ev.Eval(acceptObs(9000, "127.0.0.1")).Result; r != Allowed {
		t.Fatalf("loopback peer: %v", r)
	}
	if r := ev.Eval(acceptObs(9000, "::1")).Result; r != Allowed {
		t.Fatalf("loopback v6 peer: %v", r)
	}
	if v := ev.Eval(acceptObs(9000, "8.8.8.8")); v.Result != WouldBlock {
		t.Fatalf("public peer must be blocked: %+v", v)
	}
	if r := ev.Eval(acceptObs(9000, "10.0.0.7")).Result; r != WouldBlock {
		t.Fatalf("private peer must be blocked: %v", r)
	}
	// peer unknown: cannot be judged, never a pass
	if r := ev.Eval(acceptObs(9000, "")).Result; r != Unattributed {
		t.Fatalf("no peer: %v", r)
	}
	// an unlisted port stays blocked
	if r := ev.Eval(acceptObs(9001, "127.0.0.1")).Result; r != WouldBlock {
		t.Fatalf("unlisted port: %v", r)
	}
	if r := ev.Eval(Observation{Kind: KindListen, Port: 9001, Proto: protoTCP}).Result; r != WouldBlock {
		t.Fatalf("unlisted bind: %v", r)
	}
}

// A peer-scoped entry never widens a peer-less rejection of the same port.
func TestPeerScopedListenerDeniedPortStaysDenied(t *testing.T) {
	ev := mustEval(t, func(p *cagepolicy.Policy) {
		withPeerListen(p)
		p.NotAllowed = append(p.NotAllowed, cagepolicy.Denied{ItemID: "d9", Kind: tier.KindInbound, Key: "listen:tcp:9000", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "alice"})
	}, nil)
	if r := ev.Eval(acceptObs(9000, "127.0.0.1")).Result; r == Allowed {
		t.Fatalf("denied port allowed through a peer scope: %v", r)
	}
}

// Record-only items remain a visible, gate-holding gap.
func TestRecordOnlyStillCannotShadow(t *testing.T) {
	ev := mustEval(t, func(p *cagepolicy.Policy) {
		p.Records = []cagepolicy.RecordAllow{{Kind: tier.KindDB, Key: "db:x", Basis: basis(tier.Neutral)}}
	}, nil)
	if !cannotShadowHas(ev, "record-only") {
		t.Fatalf("%v", ev.CannotShadow)
	}
}

// End to end through the service: an event with a name-resolved destination
// is judged at its own time and covers the named entry.
func TestServiceJudgesNamedEntryAtEventTime(t *testing.T) {
	h := newHarness(t, withNamed)
	hist := &NameHistory{}
	if err := hist.Record("api.example.com", 443, "tcp", []netip.Addr{netip.MustParseAddr("203.0.113.50")}, h.clk.Wall().Add(-time.Hour), h.clk.Wall().Add(1000*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	h.svc.cfg.Names = hist
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.50", 443, true), sysObs(tSHA))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass || g.Shadow.UnexpectedBlocks != 0 || len(g.Shadow.CannotShadow) != 0 {
		t.Fatalf("%s %v %+v", g.Result, g.Blockers, g.Shadow)
	}
	found := false
	for _, e := range g.Coverage.Required {
		if e.Entry == "name:api.example.com|443" && e.Status == cagepolicy.CoverageCovered {
			found = true
		}
	}
	if !found {
		t.Fatalf("named entry not covered: %+v", g.Coverage.Required)
	}
}

// With no source wired the same soak HOLDS (visible, never a silent pass).
func TestServiceNamedEntryWithoutSourceHoldsTheGate(t *testing.T) {
	h := newHarness(t, withNamed)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.50", 443, true), sysObs(tSHA))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || len(g.Shadow.CannotShadow) == 0 {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}
