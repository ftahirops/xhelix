package pipeline

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Review fix 2: an unknown-direction flow to a listed IP still matches the
// threat list (weak-signal rule, tags, capped severity) but never feeds the
// outbound-only consumers; an accepted flow is not alerted but is counted.
func TestUnknownDirectionStillThreatListMatched(t *testing.T) {
	const bad = "203.0.113.50"
	r := newFlowRig(t, bad)
	var unk []model.Alert
	prev := r.p.Emit
	r.p.Emit = func(a model.Alert) {
		prev(a)
		if a.RuleID == "intel.bad_ip_unknown_direction" {
			unk = append(unk, a)
		}
	}
	tags := map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "42000", "bytes": "4000", "dir": "out", "protocol": "tcp"}
	e := r.ev("net_bytes", 55, tags)
	e.Severity = model.SeverityCritical
	r.handle(e)
	r.handle(r.ev("net_bytes", 55, tags))
	if len(unk) != 2 {
		t.Fatalf("unknown-direction listed peer alerts = %d", len(unk))
	}
	a := unk[0]
	if a.Event.Tags["flow_direction"] != "unknown" || a.Event.Tags["outbound_capable"] != "unknown" || a.Event.Tags["peer_ip"] != bad ||
		a.Event.Severity > model.SeverityNotice || a.Event.Tags["dst_ip"] != "" {
		t.Fatalf("alert event %+v sev=%v", a.Event.Tags, a.Event.Severity)
	}
	if r.badIP != 0 || r.det.Stats().Observed != 0 {
		t.Fatalf("unknown flow fed outbound consumers: intel=%d beacon=%d", r.badIP, r.det.Stats().Observed)
	}
	if rows, _, _ := r.ledgerBytes(); rows != 0 {
		t.Fatal("unknown flow in ledger")
	}
	st := r.p.ConnTable.FlowStats()
	if st.UnknownBytes != 8000 || st.UnknownBytesShare != 1 || st.ConsumerSawNonOutbound != 0 {
		t.Fatalf("%+v", st)
	}

	// Accepted flow from a listed peer: no alert, counted.
	n := len(unk)
	acc := r.ev("net_accept", 60, map[string]string{"dst_ip": bad, "dst_port": "51000", "src_port": "8080", "protocol": "tcp"})
	r.handle(acc)
	r.handle(r.ev("net_bytes", 60, map[string]string{"dst_ip": bad, "dst_port": "51000", "src_port": "8080", "bytes": "10", "dir": "in", "protocol": "tcp"}))
	if len(unk) != n || r.badIP != 0 {
		t.Fatal("accepted flow from listed peer raised an alert")
	}
	if st := r.p.ConnTable.FlowStats(); st.InboundListedPeer != 1 {
		t.Fatalf("inbound_listed_peer=%d", st.InboundListedPeer)
	}
}

// Review fix 9: the guard counter is real. A record of a non-outbound flow that
// reaches an outbound consumer block increments it; outbound ones do not.
func TestGuardConsumerCountsNonOutboundReachingConsumer(t *testing.T) {
	r := newFlowRig(t, "198.51.100.1")
	out := r.ev("net_bytes", 1, map[string]string{"flow_direction": "outbound"})
	bidi := r.ev("net_bytes", 1, map[string]string{"flow_direction": "bidirectional"})
	conn := r.ev("net_connect", 1, nil)
	for _, e := range []model.Event{out, bidi, conn} {
		r.p.guardConsumer(e, connstate.ConsumerBeacon)
	}
	if n := r.p.ConnTable.FlowStats().ConsumerSawNonOutbound; n != 0 {
		t.Fatalf("outbound counted: %d", n)
	}
	for i, d := range []string{"inbound", "unknown", ""} {
		r.p.guardConsumer(r.ev("net_bytes", 1, map[string]string{"flow_direction": d}), connstate.ConsumerBeacon)
		if n := r.p.ConnTable.FlowStats().ConsumerSawNonOutbound; n != uint64(i+1) {
			t.Fatalf("%q: guard=%d", d, n)
		}
	}
	r.p.guardConsumer(r.ev("net_accept", 1, map[string]string{"flow_direction": "outbound"}), connstate.ConsumerLedger)
	st := r.p.ConnTable.FlowStats()
	if st.ConsumerSawNonOutboundBy[connstate.ConsumerBeacon] != 3 {
		t.Fatalf("%+v", st.ConsumerSawNonOutboundBy)
	}
}

// Unconnected UDP end to end through the pipeline: a bound server's clients
// stay inbound; an ephemeral client that receives first then sends is
// bidirectional and outbound-capable (feeds the ledger / flowstats).
func TestUDPBoundVsEphemeralThroughPipeline(t *testing.T) {
	const peer = "203.0.113.77"
	r := newFlowRig(t, peer)
	srv := map[string]string{"dst_ip": "10.9.9.9", "dst_port": "40000", "src_port": "5353", "protocol": "udp", "udp_unconnected": "true", "udp_bound": "true", "bytes": "50"}
	rx := srv
	rx["dir"] = "in"
	e1 := r.ev("net_bytes", 70, rx)
	r.handle(e1)
	tx := map[string]string{}
	for k, v := range srv {
		tx[k] = v
	}
	tx["dir"] = "out"
	e2 := r.ev("net_bytes", 70, tx)
	r.handle(e2)
	for _, e := range []model.Event{e1, e2} {
		if e.Tags["flow_direction"] != "inbound" || e.Tags["flow_origin_basis"] != "udp_first_recv_bound" || e.Tags["dst_ip"] != "" {
			t.Fatalf("bound server record: %+v", e.Tags)
		}
	}
	if rows, _, _ := r.ledgerBytes(); rows != 0 {
		t.Fatal("DNS-server-like bound listener made its client an egress destination")
	}

	cli := map[string]string{"dst_ip": peer, "dst_port": "5353", "src_port": "50500", "protocol": "udp", "udp_unconnected": "true", "bytes": "70"}
	c1 := map[string]string{"dir": "in"}
	for k, v := range cli {
		c1[k] = v
	}
	f1 := r.ev("net_bytes", 71, c1)
	r.handle(f1)
	if f1.Tags["flow_direction"] != "unknown" || f1.Tags["flow_origin"] != "unknown_bidirectional" || f1.Tags["peer_ip"] != peer {
		t.Fatalf("ephemeral recv-first: %+v", f1.Tags)
	}
	c2 := map[string]string{"dir": "out"}
	for k, v := range cli {
		c2[k] = v
	}
	f2 := r.ev("net_bytes", 71, c2)
	r.handle(f2)
	if f2.Tags["flow_direction"] != "bidirectional" || f2.Tags["dst_ip"] != peer {
		t.Fatalf("after send: %+v", f2.Tags)
	}
	if rows, out, _ := r.ledgerBytes(); rows == 0 || out < 70 {
		t.Fatalf("bidirectional flow not outbound-capable for the ledger: rows=%d out=%d", rows, out)
	}
	if r.badIP == 0 {
		t.Fatal("bidirectional flow to a listed IP missed the threat list")
	}
	if st := r.p.ConnTable.FlowStats(); st.ConsumerSawNonOutbound != 0 || st.FlowsByOrigin.Bidirectional != 1 {
		t.Fatalf("%+v", st)
	}
}

// recv()/read() on an unconnected UDP socket with no msg_name has no peer:
// counted as udp_peer_unknown bytes.
func TestUDPPeerUnknownBytesCounted(t *testing.T) {
	r := newFlowRig(t, "198.51.100.1")
	r.handle(r.ev("net_bytes", 80, map[string]string{"dst_port": "0", "src_port": "50600", "protocol": "udp", "udp_unconnected": "true", "peer_unknown": "true", "bytes": "123", "dir": "in"}))
	st := r.p.ConnTable.FlowStats()
	if st.UDPPeerUnknownBytes != 123 || st.UnknownBytesShare != 1 || st.FlowsTotal != 0 {
		t.Fatalf("%+v", st)
	}
}

// Review fix 5: a forked child doing I/O on its parent's socket still records
// outbound destination signals (intel) in the unit window.
func TestChildIOOnParentSocketKeepsDestinationSignals(t *testing.T) {
	const bad = "203.0.113.99"
	p, _ := unitPipelineFixture(t)
	mgr := intel.NewManager(nil, "", nil)
	if mgr.AddStatic([]string{bad}) != 1 {
		t.Fatal("seed")
	}
	p.IntelMgr = mgr
	p.Emit = func(model.Alert) {}
	ctx := context.Background()

	fork := kev("ebpf.fork", "proc_fork", 101, 200, nil)
	fork.ParentPID = 100
	fork.KernelIdentity.ParentStartBootNS, fork.KernelIdentity.ParentCGroupID = 100, 50
	p.Handle(ctx, fork)

	conn := kev("ebpf.net", "net_connect", 100, 100, map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "40100", "outbound": "true", "protocol": "tcp"})
	p.Handle(ctx, conn)
	by := kev("ebpf.net", "net_bytes", 101, 200, map[string]string{"dst_ip": bad, "dst_port": "443", "src_port": "40100", "bytes": "900", "dir": "out", "protocol": "tcp"})
	p.Handle(ctx, by)

	ws := p.UnitBaselineAgg.FlushAll()
	if len(ws) != 1 {
		t.Fatalf("windows %d", len(ws))
	}
	d := ws[0].NetOut[bad+"|443|tcp"]
	if d == nil || d.BytesOut != 900 || d.Signals[tier.FlagIntelBadIP] == 0 {
		t.Fatalf("child's I/O on the parent's flow lost its destination signals: dest=%+v unattributed=%d", d, ws[0].UnattributedFlowBytes)
	}
}

func BenchmarkObserveNetFlowInbound(b *testing.B) {
	p := &Pipeline{ConnTable: connstate.New(0)}
	base := model.NewEvent("ebpf.net", model.SeverityInfo)
	for k, v := range map[string]string{
		"kind": "net_bytes", "dst_ip": "10.0.0.9", "dst_port": "50000", "src_port": "8080", "protocol": "tcp",
		"bytes": "100", "dir": "in", "local_ip": "10.0.0.5", "family": "inet", "ts_ns": "123456789", "exe_sha256": "abcdef0123456789",
		"cgroup_id": "77", "kernel_pid_ns": "4026531836", "start_boot_ns": "1234567890", "byte_count_basis": "kernel_successful_return",
		"x1": "a", "x2": "b", "x3": "c", "x4": "d", "x5": "e", "x6": "f",
	} {
		base.Tags[k] = v
	}
	p.ConnTable.OnAccept(connstate.AcceptEvent{PID: 1})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev := base
		ev.Tags = make(map[string]string, len(base.Tags))
		for k, v := range base.Tags {
			ev.Tags[k] = v
		}
		p.observeNetFlow(&ev)
	}
}
