package shadowgate

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

// UDPJUDGE: an outbound UDP datagram (net_bytes, protocol udp, dir out) is
// judged exactly like a connect. Measured on the real kernel (VM 154,
// tests/vm/udpjudge): sendmsg to a destination outside the allow set is EPERM,
// also for a REPLY of a bound UDP server, so a reply on an inbound flow is
// judged too.

// dgramEv is the datagram record the production pipeline hands the shadow for
// an OUTBOUND flow (dst_* kept) or, for an inbound/unknown flow, the same
// record with the remote end moved to peer_* (pkg/pipeline/netflow.go).
func dgramEv(at time.Time, ip string, port int, outboundFlow bool) model.Event {
	t := map[string]string{"kind": "net_bytes", "protocol": "udp", "dir": "out", "bytes": "60", "udp_unconnected": "true"}
	if outboundFlow {
		t["dst_ip"], t["dst_port"] = ip, fmt.Sprint(port)
	} else {
		t["peer_ip"], t["peer_port"] = ip, fmt.Sprint(port)
	}
	return model.Event{Sensor: "ebpf.net", PID: 10, Time: at, Tags: t}
}

func outObs() baseline.UnitObservation { return flowObs(false) }

func udpEntryTraffic(extra func(now time.Time, h *harness)) func(h *harness) func(time.Time) {
	return func(h *harness) func(time.Time) {
		return func(now time.Time) {
			h.svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, true), sysObs(tSHA))
			h.svc.ObserveUnitEvent(connectEv(now, "192.0.2.10", 443, true), sysObs(tSHA))
			h.svc.ObserveUnitEvent(connectEv(now, "2001:db8::1", 443, true), sysObs(tSHA))
			h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
			h.svc.ObserveUnitEvent(fileWriteEv(now, "/var/log/worker.log"), sysObs(tSHA))
			if extra != nil {
				extra(now, h)
			}
		}
	}
}

func TestConvertJudgesOutboundUDPDatagramAsUDPEgress(t *testing.T) {
	at := time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)
	ev := udpBytesEv(at, "198.51.100.7", "53")
	o, ok := Convert(&ev, &baseline.UnitObservation{FlowKnown: true})
	if !ok || o.Kind != KindEgress || o.Proto != protoUDP || o.Port != 53 || o.Addr != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("datagram not converted to a udp egress observation: ok=%v %+v", ok, o)
	}
	e := mustEval(t, nil, nil)
	if v := e.Eval(o); v.Result != Allowed || v.Entry == 0 {
		t.Fatalf("listed udp entry not allowed: %+v", v)
	}
}

// a TCP entry for the same ip|port never covers a UDP datagram, and the
// protocol is known, so the ambiguity tolerance cannot apply
func TestUDPDatagramIsNotCoveredByATCPEntry(t *testing.T) {
	e := mustEval(t, nil, nil)
	ev := udpBytesEv(time.Now(), "10.0.0.5", "5432") // tcp-only in the policy
	o, ok := Convert(&ev, &baseline.UnitObservation{FlowKnown: true})
	if !ok {
		t.Fatal("datagram not judged")
	}
	v := e.Eval(o)
	if v.Result != WouldBlock || v.Proto != "udp" || v.Key != "egress:10.0.0.5|5432" {
		t.Fatalf("a tcp entry covered a udp datagram: %+v", v)
	}
}

func TestUDPDatagramFlowRules(t *testing.T) {
	at := time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		ev     model.Event
		obs    baseline.UnitObservation
		judged bool
		gap    bool
	}{
		{"known outbound flow", dgramEv(at, "198.51.100.7", 53, true), flowObs(false), true, false},
		// kernel: the reply of a bound server to a client outside the allow
		// set is EPERM, so a reply on an inbound flow is judged (peer_*)
		{"reply on an inbound flow", dgramEv(at, "198.51.100.7", 53, false), flowObs(true), true, false},
		// direction not established: not judged, but a NAMED gap
		{"unknown direction", dgramEv(at, "198.51.100.7", 53, false), sysObs(tSHA), false, true},
		{"unknown direction, dst_* still present", udpBytesEv(at, "198.51.100.7", "53"), sysObs(tSHA), false, true},
		{"datagram received", func() model.Event { e := dgramEv(at, "198.51.100.7", 53, true); e.Tags["dir"] = "in"; return e }(), flowObs(false), false, false},
		{"tcp bytes", func() model.Event { e := dgramEv(at, "198.51.100.7", 53, true); e.Tags["protocol"] = "tcp"; return e }(), flowObs(false), false, false},
		// no usable destination: judged, which Eval reports Unattributed
		// (counted, degrades the window), never allowed
		{"no destination", func() model.Event { e := dgramEv(at, "", 0, true); return e }(), flowObs(false), true, false},
	}
	for _, c := range cases {
		ev := c.ev
		_, ok := Convert(&ev, &c.obs)
		_, gap := udpBytesDest(&ev, &c.obs)
		if ok != c.judged || gap != c.gap {
			t.Errorf("%s: judged=%v (want %v) gap=%v (want %v)", c.name, ok, c.judged, gap, c.gap)
		}
	}
}

// the DNS-client shape: many sendto to one resolver, never a connect. The
// full 7 day soak passes with the udp entry covered by datagrams alone.
func TestSoakPassesWhenAUDPEntryIsExercisedOnlyByDatagrams(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, udpEntryTraffic(func(now time.Time, h *harness) {
		for i := 0; i < 5; i++ {
			h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, true), outObs())
		}
	})(h))
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("DNS-client shape must pass: %s %v", g.Result, g.Blockers)
	}
	if len(g.Coverage.UDPGaps) != 0 || g.Shadow.UnexpectedBlocks != 0 {
		t.Fatalf("gaps %v blocks %d", g.Coverage.UDPGaps, g.Shadow.UnexpectedBlocks)
	}
	found := false
	for _, e := range g.Coverage.Required {
		if e.Entry == "198.51.100.7|53" && e.Proto == "udp" && e.Status == cagepolicy.CoverageCovered && e.Observations > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("the udp entry is not reported covered by the datagrams: %+v", g.Coverage.Required)
	}
}

// a UDP destination the policy does not list is a would-block (named), the
// gate fails, and nothing else hides it
func TestSoakFailsOnUDPDatagramToAnUnlistedDestination(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(dgramEv(now, "203.0.113.4", 123, true), outObs())
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.UnexpectedBlocks == 0 {
		t.Fatalf("%s blocks=%d %v", g.Result, g.Shadow.UnexpectedBlocks, g.Blockers)
	}
	named := false
	for _, r := range g.Shadow.Unexpected {
		if r.Kind == "egress" && r.Key == "egress:203.0.113.4|123" && r.Proto == "udp" {
			named = true
		}
	}
	if !named {
		t.Fatalf("the would-block names the datagram destination: %+v", g.Shadow.Unexpected)
	}
}

// the reply of a bound server to a client the policy does not list: the real
// kernel says EPERM, so the shadow says would-block (never a quiet pass)
func TestSoakFailsOnBoundServerReplyToAnUnlistedClient(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(dgramEv(now, "203.0.113.4", 40123, false), flowObs(true))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.UnexpectedBlocks == 0 {
		t.Fatalf("%s blocks=%d %v", g.Result, g.Shadow.UnexpectedBlocks, g.Blockers)
	}
}

// a datagram whose flow direction cannot be established stays a named gap
func TestSoakUnknownDirectionDatagramStaysANamedGap(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(dgramEv(now, "203.0.113.8", 53, false), sysObs(tSHA))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "UDP coverage GAP: outbound UDP bytes to 203.0.113.8|53") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.Shadow.UnexpectedBlocks != 0 {
		t.Fatalf("an unknown-direction datagram must not be judged: %d", g.Shadow.UnexpectedBlocks)
	}
}

// a judged destination is not a gap: gaps are removed ONLY for destinations
// actually judged; a different destination of unknown direction stays one
func TestJudgedDestinationRemovesOnlyItsOwnGap(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, udpEntryTraffic(func(now time.Time, h *harness) {
		h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, false), sysObs(tSHA)) // unknown direction
		h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, true), outObs())      // judged, allowed
		h.svc.ObserveUnitEvent(dgramEv(now, "203.0.113.8", 53, false), sysObs(tSHA))  // unknown, other
	})(h))
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if len(g.Coverage.UDPGaps) != 1 || g.Coverage.UDPGaps[0] != "203.0.113.8|53" {
		t.Fatalf("only the unjudged destination stays a gap: %v", g.Coverage.UDPGaps)
	}
}

func namedUDP(p *cagepolicy.Policy) {
	p.EgressNamed = []cagepolicy.NamedAllow{{Name: "ntp.example.com", Port: 123, Proto: "udp", Basis: basis(tier.Neutral)}}
}

// a datagram to an address a policy NAME resolved to (NAMEWIRE history) is
// allowed and covers the named entry
func TestSoakNamedUDPEntryCoveredByDatagrams(t *testing.T) {
	h := newHarness(t, namedUDP)
	hist := &NameHistory{}
	rebuildWithNames(h, hist)
	h.start()
	a := netip.MustParseAddr("203.0.113.60")
	h.run(sevenDaysPlus, func(now time.Time) {
		_ = hist.RecordApplied("w", "ntp.example.com", 123, "udp", []netip.Addr{a}, now, now.Add(5*time.Minute), nil)
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(dgramEv(now, "203.0.113.60", 123, true), outObs())
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	ok := false
	for _, e := range g.Coverage.Required {
		if e.Entry == "name:ntp.example.com|123" && e.Proto == "udp" && e.Status == cagepolicy.CoverageCovered {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("named udp entry not covered: %+v", g.Coverage.Required)
	}
}

// many datagrams of one flow are ONE decision per (destination, proto) per
// window; a flood of distinct destinations is bounded and makes the window
// incomplete (never a silent pass)
func TestUDPDatagramDedupeAndBound(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	now := h.clk.Wall()
	for i := 0; i < 5000; i++ {
		h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, true), outObs())
	}
	st, err := h.svc.Status(tUnit, tSHA, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Open == nil || st.Open.Events != 1 || st.Open.Allowed != 1 {
		t.Fatalf("5000 datagrams of one destination must be one decision: %+v", st.Open)
	}
	// other destinations are separate decisions, up to the cap
	for i := 0; i < maxUDPJudgeKeys+50; i++ {
		ip := fmt.Sprintf("203.%d.%d.9", i/250, i%250)
		h.svc.ObserveUnitEvent(dgramEv(now, ip, 53, true), outObs())
	}
	st, _ = h.svc.Status(tUnit, tSHA, 1, false)
	if st.Open.Events != uint64(maxUDPJudgeKeys) {
		t.Fatalf("decisions %d, want exactly the cap %d", st.Open.Events, maxUDPJudgeKeys)
	}
	// the window must close incomplete with a named reason
	h.run(2*time.Hour, nil)
	st, _ = h.svc.Status(tUnit, tSHA, 1, false)
	var first *WindowBrief
	for i := range st.Windows {
		if st.Windows[i].Events > 0 {
			first = &st.Windows[i]
			break
		}
	}
	if first == nil || first.State != StateIncomplete || !strings.Contains(strings.Join(first.Reasons, ","), "udp_destinations_overflow") {
		t.Fatalf("overflow must make the window incomplete with a reason: %+v", first)
	}
}

// the dedupe table is per window: the next hour judges the destination again
func TestUDPDatagramDedupeIsPerWindow(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(3*time.Hour, func(now time.Time) {
		h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, true), outObs())
		h.svc.ObserveUnitEvent(dgramEv(now, "198.51.100.7", 53, true), outObs())
	})
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	full := 0
	for _, w := range st.Windows {
		if w.Events == 1 {
			full++
		}
		if w.Events > 1 {
			t.Fatalf("window %s judged one destination %d times", w.Hour, w.Events)
		}
	}
	if full < 2 {
		t.Fatalf("each window must carry its own decision: %+v", st.Windows)
	}
}
