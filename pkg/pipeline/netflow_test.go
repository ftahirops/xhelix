package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/beacon"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/egressledger"
	"github.com/xhelix/xhelix/pkg/flowstats"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
)

// P2b-B pipeline contract: accepted-socket (and unknown-origin) bytes/close
// never reach an outbound consumer; outbound flows still do.

type flowRig struct {
	p       *Pipeline
	led     *egressledger.Ledger
	det     *beacon.Detector
	fs      *flowstats.Counters
	badIP   int
	now     time.Time
	badAddr string
}

func newFlowRig(t *testing.T, bad string) *flowRig {
	t.Helper()
	led, err := egressledger.New(egressledger.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mgr := intel.NewManager(nil, "", nil)
	if mgr.AddStatic([]string{bad}) != 1 {
		t.Fatal("seed bad ip")
	}
	r := &flowRig{led: led, det: beacon.New(beacon.Config{}), fs: flowstats.New(time.Minute, 5*time.Second), now: time.Unix(1_800_000_000, 0), badAddr: bad}
	r.p = &Pipeline{
		ConnTable: connstate.New(0), IntelMgr: mgr, BeaconDet: r.det, FlowStats: r.fs, EgressLedger: led,
		Emit: func(a model.Alert) {
			if a.RuleID == "intel.bad_ip" {
				r.badIP++
			}
		},
	}
	return r
}

func (r *flowRig) ev(kind string, pid uint32, tags map[string]string) model.Event {
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Comm, ev.Image = pid, "app", "/usr/bin/app"
	ev.Time = r.now
	r.now = r.now.Add(time.Second)
	ev.Tags["kind"] = kind
	for k, v := range tags {
		ev.Tags[k] = v
	}
	return ev
}

func (r *flowRig) handle(ev model.Event) model.Event {
	// Handle receives the event by value; the (possibly cloned) tags are what
	// consumers see, which the Emit-less pipeline does not hand back, so also
	// return what the connstate resolution produced via a second pass.
	r.p.Handle(context.Background(), ev)
	return ev
}

func (r *flowRig) ledgerBytes() (rows int, out, in uint64) {
	for _, rec := range r.led.QueryLive(egressledger.FlowFilter{UID: -1, CGroupID: -1, DestPort: -1}) {
		rows++
		out += rec.Metrics.BytesOut
		in += rec.Metrics.BytesIn
	}
	return
}

func TestAcceptedSocketNeverFeedsOutboundConsumers(t *testing.T) {
	for _, fam := range []struct{ name, peer, local string }{
		{"v4", "203.0.113.66", "10.0.0.5"},
		{"v6", "2001:db8::66", "2001:db8::5"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			r := newFlowRig(t, fam.peer)
			base := map[string]string{"dst_ip": fam.peer, "dst_port": "51515", "src_port": "8080", "local_ip": fam.local, "protocol": "tcp"}
			clone := func(extra map[string]string) map[string]string {
				m := map[string]string{}
				for k, v := range base {
					m[k] = v
				}
				for k, v := range extra {
					m[k] = v
				}
				return m
			}
			acc := r.ev("net_accept", 100, clone(map[string]string{"direction": "inbound"}))
			r.handle(acc)
			// Handle moves dst_* to peer_* IN PLACE on the event's tag map (no
			// per-event clone; see observeNetFlow).
			if acc.Tags["dst_ip"] != "" || acc.Tags["peer_ip"] != fam.peer {
				t.Fatalf("accepted record kept dst_*: %+v", acc.Tags)
			}
			var evs []model.Event
			for i := 0; i < 6; i++ {
				evs = append(evs,
					r.ev("net_bytes", 100, clone(map[string]string{"bytes": "1000", "dir": "in"})),
					r.ev("net_bytes", 100, clone(map[string]string{"bytes": "9000", "dir": "out"})))
			}
			evs = append(evs, r.ev("net_close", 100, clone(nil)))
			for _, ev := range evs {
				r.handle(ev)
			}
			if r.badIP != 0 {
				t.Fatalf("accepted flow raised intel.bad_ip %d times", r.badIP)
			}
			if n := r.det.Stats().Observed; n != 0 {
				t.Fatalf("accepted flow fed the beacon detector: %d", n)
			}
			if s := r.fs.Sum("/usr/bin/app", flowstats.DirOut, r.now); s != 0 {
				t.Fatalf("accepted-socket bytes counted as outbound flowstats: %d", s)
			}
			if s := r.fs.Sum("/usr/bin/app", flowstats.DirIn, r.now); s != 0 {
				t.Fatalf("accepted-socket bytes counted in flowstats: %d", s)
			}
			if rows, o, i := r.ledgerBytes(); rows != 0 || o != 0 || i != 0 {
				t.Fatalf("accepted flow reached the egress ledger: rows=%d out=%d in=%d", rows, o, i)
			}
			st := r.p.ConnTable.FlowStats()
			if st.ConsumerSawNonOutbound != 0 {
				t.Fatalf("a non-outbound record reached an outbound consumer: %+v", st.ConsumerSawNonOutboundBy)
			}
			if st.AcceptedCountedOutbound != 0 || st.FlowsTotal != 1 || st.FlowsByOrigin.Accept != 1 || st.FlowsByOrigin.Connect != 0 || st.FlowsByOrigin.Unknown != 0 {
				t.Fatalf("%+v", st)
			}
			if st.WithheldInbound != 14 { // accept + 12 bytes + close
				t.Fatalf("withheld inbound = %d", st.WithheldInbound)
			}
			c, ok := r.p.ConnTable.SnapshotByPID(100), true
			if !ok || len(c) != 1 || c[0].Direction != connstate.DirInbound || c[0].BytesIn != 6000 || c[0].BytesOut != 54000 {
				t.Fatalf("%+v", c)
			}
		})
	}
}

// Tags a downstream consumer sees: origin/direction stamped, dst_* moved to peer_*.
func TestNetFlowTagsAndPeerMove(t *testing.T) {
	r := newFlowRig(t, "198.51.100.1")
	r.p.observeNetFlow(ptr(r.ev("net_connect", 7, map[string]string{"dst_ip": "10.1.1.1", "dst_port": "443", "outbound": "true"})))

	conn := r.ev("net_connect", 7, map[string]string{"dst_ip": "10.1.1.1", "dst_port": "443", "src_port": "40000", "protocol": "tcp"})
	feedConnstate(r.p.ConnTable, nil, conn)
	by := r.ev("net_bytes", 7, map[string]string{"dst_ip": "10.1.1.1", "dst_port": "443", "src_port": "40000", "bytes": "10", "dir": "out", "protocol": "tcp"})
	r.p.observeNetFlow(&by)
	if by.Tags["flow_origin"] != "connect" || by.Tags["flow_direction"] != "outbound" || by.Tags["dst_ip"] != "10.1.1.1" || by.Tags["peer_ip"] != "" {
		t.Fatalf("outbound: %+v", by.Tags)
	}
	if !r.p.flowOutbound(by) {
		t.Fatal("outbound bytes refused")
	}

	acc := r.ev("net_accept", 8, map[string]string{"dst_ip": "10.2.2.2", "dst_port": "50000", "src_port": "80", "protocol": "tcp"})
	r.p.observeNetFlow(&acc)
	if acc.Tags["flow_origin"] != "accept" || acc.Tags["flow_direction"] != "inbound" || acc.Tags["dst_ip"] != "" || acc.Tags["peer_ip"] != "10.2.2.2" || acc.Tags["peer_port"] != "50000" {
		t.Fatalf("accept: %+v", acc.Tags)
	}
	if r.p.flowOutbound(acc) {
		t.Fatal("accept allowed outbound")
	}

	unk := r.ev("net_bytes", 9, map[string]string{"dst_ip": "10.3.3.3", "dst_port": "443", "src_port": "41000", "bytes": "10", "dir": "out", "protocol": "tcp"})
	r.p.observeNetFlow(&unk)
	if unk.Tags["flow_origin"] != "unknown" || unk.Tags["flow_direction"] != "unknown" || unk.Tags["dst_ip"] != "" || unk.Tags["peer_ip"] != "10.3.3.3" {
		t.Fatalf("unknown: %+v", unk.Tags)
	}
	if r.p.flowOutbound(unk) {
		t.Fatal("unknown-origin flow allowed outbound")
	}
	st := r.p.ConnTable.FlowStats()
	if st.FlowsOriginUnknown != 1 || st.WithheldUnknown != 1 || st.AcceptedCountedOutbound != 0 {
		t.Fatalf("%+v", st)
	}
}

func ptr(e model.Event) *model.Event { return &e }

func unitObsFor(p *Pipeline, ev model.Event) baseline.UnitObservation {
	var o baseline.UnitObservation
	p.unitFlowContext(ev, &o)
	return o
}

// An unknown-origin flow (no connect seen) to a known-bad IP is NOT an
// outbound bad-IP finding / beacon sample / ledger row; the same flow seen
// from its connect IS.
func TestUnknownOriginNotOutboundForDetection(t *testing.T) {
	const bad = "203.0.113.50"
	r := newFlowRig(t, bad)
	tags := map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "42000", "bytes": "4000", "dir": "out", "protocol": "tcp"}
	for i := 0; i < 4; i++ {
		r.handle(r.ev("net_bytes", 55, tags))
	}
	r.handle(r.ev("net_close", 55, map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "42000", "protocol": "tcp"}))
	if r.badIP != 0 || r.det.Stats().Observed != 0 {
		t.Fatalf("unknown-origin flow treated as outbound: bad_ip=%d beacon=%d", r.badIP, r.det.Stats().Observed)
	}
	if rows, _, _ := r.ledgerBytes(); rows != 0 {
		t.Fatalf("unknown-origin bytes in ledger rows=%d", rows)
	}
	if s := r.fs.Sum("/usr/bin/app", flowstats.DirOut, r.now); s != 0 {
		t.Fatalf("flowstats %d", s)
	}
	st := r.p.ConnTable.FlowStats()
	if st.FlowsTotal != 1 || st.FlowsOriginUnknown != 1 || st.DirectionKnownRatio != 0 || st.PreexistingFlows != 1 {
		t.Fatalf("%+v", st)
	}

	// Seen from its connect: outbound everywhere.
	conn := r.ev("net_connect", 56, map[string]string{"dst_ip": bad, "dst_port": "443", "outbound": "true", "protocol": "tcp"})
	r.handle(conn)
	conn2 := r.ev("net_connect", 56, map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "43000", "outbound": "true", "protocol": "tcp"})
	r.handle(conn2)
	before := r.badIP
	r.handle(r.ev("net_bytes", 56, map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "43000", "bytes": "7000", "dir": "out", "protocol": "tcp"}))
	if r.badIP <= before {
		t.Fatal("outbound bytes to a bad IP lost its intel alert")
	}
	if rows, out, _ := r.ledgerBytes(); rows == 0 || out < 7000 {
		t.Fatalf("outbound bytes missing from ledger rows=%d out=%d", rows, out)
	}
	if s := r.fs.Sum("/usr/bin/app", flowstats.DirOut, r.now); s != 7000 {
		t.Fatalf("flowstats out=%d", s)
	}
	if r.det.Stats().Observed == 0 {
		t.Fatal("outbound flow not observed by beacon detector")
	}
	st = r.p.ConnTable.FlowStats()
	if st.FlowsByOrigin.Connect != 1 || st.AcceptedCountedOutbound != 0 {
		t.Fatalf("%+v", st)
	}
}

// Unit learning derives FlowKnown from the origin: an unknown flow is not
// "known" (never an outbound destination); an accepted one is known+inbound.
func TestUnitFlowContextUsesOrigin(t *testing.T) {
	r := newFlowRig(t, "198.51.100.1")
	acc := r.ev("net_accept", 8, map[string]string{"dst_ip": "10.2.2.2", "dst_port": "50000", "src_port": "80", "protocol": "tcp"})
	r.p.observeNetFlow(&acc)
	by := r.ev("net_bytes", 8, map[string]string{"dst_ip": "10.2.2.2", "dst_port": "50000", "src_port": "80", "bytes": "5", "dir": "out", "protocol": "tcp"})
	r.p.observeNetFlow(&by)
	var obs = unitObsFor(r.p, by)
	if !obs.FlowKnown || !obs.FlowInbound {
		t.Fatalf("accepted flow obs %+v", obs)
	}
	unk := r.ev("net_bytes", 9, map[string]string{"dst_ip": "10.3.3.3", "dst_port": "443", "src_port": "41000", "bytes": "5", "dir": "out", "protocol": "tcp"})
	r.p.observeNetFlow(&unk)
	if o := unitObsFor(r.p, unk); o.FlowKnown {
		t.Fatalf("unknown-origin flow reported known: %+v", o)
	}
}
