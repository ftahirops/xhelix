package shadowgate

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/tier"
)

type pipeSink struct {
	obs  baseline.UnitObservation
	have bool
}

func (s *pipeSink) ObserveUnitEvent(_ model.Event, o baseline.UnitObservation) {
	s.obs, s.have = o, true
}

// A DNS-client-style workload (unconnected sendto to one resolver, five
// datagrams per tick, no connect ever) goes through the REAL pipeline
// (connstate flow resolution -> unit observation), is LEARNED by the real unit
// learner, the policy carries what it learned, and the full 7-day shadow soak
// of the same events passes the gate with the learned udp entry covered.
func TestRealPipelineDNSClientIsLearnedAndPassesTheGate(t *testing.T) {
	const slice = "/xhelix.slice/xhelix-dnsclient.slice/app.service"
	pipe := &pipeline.Pipeline{ConnTable: connstate.New(0)}
	sink := &pipeSink{}
	pipe.UnitShadow = sink
	// every event of the workload, stamped by the real pipeline
	stamp := func(at time.Time, i int) (model.Event, baseline.UnitObservation) {
		ev := model.NewEvent("ebpf.net", model.SeverityInfo)
		ev.PID, ev.Time = 4242, at
		for k, v := range map[string]string{"kind": "net_bytes", "dst_ip": "198.51.100.7", "dst_port": "53", "src_port": strconv.Itoa(50321 + i),
			"protocol": "udp", "udp_unconnected": "true", "dir": "out", "bytes": "40"} {
			ev.Tags[k] = v
		}
		sink.have = false
		pipe.Handle(context.Background(), ev)
		if !sink.have {
			t.Fatal("the pipeline did not hand the event to the unit sink")
		}
		o := sink.obs
		o.CGroupClass, o.CGroupPath, o.ExeSHA256, o.ShaSource, o.ExePath = "system", slice, tSHA, "exec_bound", "/usr/bin/worker"
		return ev, o
	}
	// the stamped records come out of the pipeline with their flow knowledge
	// (dst_* moved to peer_* is the pipeline's rule for non-outbound flows)
	probe, po := stamp(time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC), 0)
	if !po.FlowKnown || po.FlowInbound {
		t.Fatalf("the real pipeline must call an unconnected first send outbound: %+v (tags %v)", po, probe.Tags)
	}

	// LEARN through the real learner
	agg := baseline.NewAggregator(baseline.Config{UnitLearning: true, KeepHours: 1,
		WorkloadResolver: func(p string) (string, bool) {
			if strings.HasPrefix(p, "/xhelix.slice/xhelix-dnsclient.slice") {
				return "dnsclient", true
			}
			return "", false
		}})
	at0 := time.Date(2030, 3, 1, 9, 5, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		ev, o := stamp(at0, i)
		agg.ObserveUnit(ev, o)
	}
	var learned []string
	for _, w := range agg.FlushAll() {
		for k := range w.NetOut {
			learned = append(learned, k)
		}
	}
	if len(learned) != 1 || learned[0] != "198.51.100.7|53|udp" {
		t.Fatalf("the learner must learn the resolver as a udp destination: %v", learned)
	}

	// the policy carries exactly what was learned
	h := newHarness(t, func(p *cagepolicy.Policy) {
		p.Egress = nil
		for _, k := range learned {
			f := strings.Split(k, "|")
			port, _ := strconv.Atoi(f[1])
			p.Egress = append(p.Egress, cagepolicy.EgressAllow{IP: f[0], Port: uint16(port), Proto: f[2], Basis: basis(tier.Safe)})
		}
	})
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
		h.svc.ObserveUnitEvent(fileWriteEv(now, "/var/log/worker.log"), sysObs(tSHA))
		for i := 0; i < 5; i++ {
			ev, o := stamp(now, i)
			o.CGroupPath = tCG
			h.svc.ObserveUnitEvent(ev, o)
		}
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("real-pipeline DNS client must pass: %s %v", g.Result, g.Blockers)
	}
	if len(g.Coverage.UDPGaps) != 0 || g.Shadow.UnexpectedBlocks != 0 || g.Coverage.Uncovered != 0 {
		t.Fatalf("gaps %v blocks %d uncovered %d", g.Coverage.UDPGaps, g.Shadow.UnexpectedBlocks, g.Coverage.Uncovered)
	}
}
