package shadowgate

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func TestClassifyWindowTable(t *testing.T) {
	mk := func(l Loss, ev, un uint64) Window {
		return Window{Evaluated: map[string]uint64{"egress": ev}, Unattributed: un, Loss: l}
	}
	cases := []struct {
		name  string
		w     Window
		holes []string
		reset bool
		unh   bool
		want  State
	}{
		{"clean", mk(Loss{}, 100, 0), nil, false, false, StateComplete},
		{"argv unavailable is informational", mk(Loss{ArgvUnavailable: 50}, 100, 0), nil, false, false, StateComplete},
		{"kernel high", mk(Loss{KernelHigh: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"consumer high", mk(Loss{ConsumerHigh: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"high total", mk(Loss{HighTotal: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"decode", mk(Loss{Decode: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"fork rate", mk(Loss{ForkRateLimited: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"ringbuf explained by low shed", mk(Loss{Ringbuf: 5, KernelLow: 5}, 100, 0), nil, false, false, StateDegraded},
		{"ringbuf beyond low shed", mk(Loss{Ringbuf: 6, KernelLow: 5}, 100, 0), nil, false, false, StateIncomplete},
		{"low shed", mk(Loss{KernelLow: 1}, 100, 0), nil, false, false, StateDegraded},
		{"consumer low", mk(Loss{ConsumerLow: 1}, 100, 0), nil, false, false, StateDegraded},
		{"flood alarm", mk(Loss{FloodAlarms: 1}, 100, 0), nil, false, false, StateDegraded},
		{"low shed + high loss: incomplete wins", mk(Loss{KernelLow: 1, KernelHigh: 1}, 100, 0), nil, false, false, StateIncomplete},
		{"unattributed few events ok", mk(Loss{}, 3, 5), nil, false, false, StateComplete},
		{"unattributed ratio over 5%", mk(Loss{}, 100, 10), nil, false, false, StateDegraded},
		{"unattributed ratio under 5%", mk(Loss{}, 1000, 10), nil, false, false, StateComplete},
		{"hole", mk(Loss{}, 100, 0), []string{"daemon_restart"}, false, false, StateIncomplete},
		{"counter reset", mk(Loss{}, 100, 0), nil, true, false, StateIncomplete},
		{"unhealthy sensor", mk(Loss{}, 100, 0), nil, false, true, StateIncomplete},
		{"attribution loss", mk(Loss{AttrLoss: 1}, 100, 0), nil, false, false, StateIncomplete},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reasons := ClassifyWindow(c.w, c.holes, c.reset, c.unh)
			if got != c.want || (got != StateComplete) == (len(reasons) == 0) {
				t.Fatalf("state %s reasons %v want %s", got, reasons, c.want)
			}
		})
	}
}

func TestLossSubDetectsReset(t *testing.T) {
	d, reset := Loss{KernelHigh: 5}.Sub(Loss{KernelHigh: 9})
	if !reset || d.KernelHigh != 0 {
		t.Fatalf("%+v %v", d, reset)
	}
	d, reset = Loss{KernelHigh: 9, Decode: 2}.Sub(Loss{KernelHigh: 5, Decode: 2})
	if reset || d.KernelHigh != 4 || d.Decode != 0 {
		t.Fatalf("%+v %v", d, reset)
	}
}

func TestComputeReportGapBreaksTheRun(t *testing.T) {
	start := time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)
	p := testPolicy(start.Add(-time.Hour), nil)
	rec := Record{ID: "r", Unit: tUnit, SHA: tSHA, PolicyVersion: 1, PolicyHash: p.Hash, MachineID: tMachine, StartedAt: start}
	var ws []Window
	for h := 0; h < 200; h++ {
		if h == 60 {
			continue // a missing hour (e.g. daemon down)
		}
		ws = append(ws, Window{Format: WindowFormat, Hour: start.Add(time.Duration(h) * time.Hour), State: StateComplete, Evaluated: map[string]uint64{"egress": 5}, Allowed: 5, EgressCovered: allCovered()})
	}
	g := ComputeReport(ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws, Machine: tMachine, Now: start.Add(200 * time.Hour)})
	if g.Shadow.RunWindows != 139 || g.Result != cagepolicy.GateFail {
		t.Fatalf("run=%d %s %v", g.Shadow.RunWindows, g.Result, g.Blockers)
	}
	// without the gap, 200 consecutive windows pass
	ws2 := append(append([]Window(nil), ws[:60]...), Window{Format: WindowFormat, Hour: start.Add(60 * time.Hour), State: StateComplete, Evaluated: map[string]uint64{"egress": 5}, EgressCovered: allCovered()})
	ws2 = append(ws2, ws[60:]...)
	g = ComputeReport(ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws2, Machine: tMachine, Now: start.Add(200 * time.Hour)})
	if g.Result != cagepolicy.GatePass || g.Shadow.RunWindows != 200 {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}

func TestComputeReportWindowsBeforePolicyDoNotCount(t *testing.T) {
	start := time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)
	p := testPolicy(start.Add(60*time.Hour), nil) // created 60h after the first window
	rec := Record{ID: "r", Unit: tUnit, SHA: tSHA, PolicyVersion: 1, PolicyHash: p.Hash, MachineID: tMachine, StartedAt: start}
	var ws []Window
	for h := 0; h < 200; h++ {
		ws = append(ws, Window{Format: WindowFormat, Hour: start.Add(time.Duration(h) * time.Hour), State: StateComplete, Evaluated: map[string]uint64{"egress": 5}})
	}
	g := ComputeReport(ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws, Machine: tMachine, Now: start.Add(200 * time.Hour)})
	if g.Shadow.RunWindows != 140 || g.Result != cagepolicy.GateFail || !hasBlocker(g, "started before the policy was created") {
		t.Fatalf("run=%d %v", g.Shadow.RunWindows, g.Blockers)
	}
}

func TestComputeReportStaleRunFails(t *testing.T) {
	start := time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)
	p := testPolicy(start.Add(-time.Hour), nil)
	rec := Record{ID: "r", Unit: tUnit, SHA: tSHA, PolicyVersion: 1, PolicyHash: p.Hash, MachineID: tMachine, StartedAt: start}
	var ws []Window
	for h := 0; h < 200; h++ {
		ws = append(ws, Window{Format: WindowFormat, Hour: start.Add(time.Duration(h) * time.Hour), State: StateComplete, Evaluated: map[string]uint64{"egress": 5}})
	}
	g := ComputeReport(ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws, Machine: tMachine, Now: start.Add(200*time.Hour + 30*time.Hour)})
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "ended more than") {
		t.Fatalf("%v", g.Blockers)
	}
}

// allCovered is an EgressCovered map exercising every egress tuple of testPolicy.
func allCovered() map[string]uint64 {
	m := map[string]uint64{}
	for _, e := range allEntries {
		m[e] = 1
	}
	return m
}
