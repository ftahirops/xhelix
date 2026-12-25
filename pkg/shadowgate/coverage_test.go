package shadowgate

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

var covStart = time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)

// covInput builds a report input of `hours` consecutive complete windows
// from covStart; mut shapes every window.
func covInput(hours int, mut func(h int, w *Window)) ReportInput {
	p := testPolicy(covStart.Add(-time.Hour), nil)
	rec := Record{ID: "r", Unit: tUnit, SHA: tSHA, PolicyVersion: 1, PolicyHash: p.Hash, MachineID: tMachine, StartedAt: covStart}
	ws := make([]Window, 0, hours)
	for h := 0; h < hours; h++ {
		w := Window{Format: WindowFormat, Hour: covStart.Add(time.Duration(h) * time.Hour), State: StateComplete, Evaluated: map[string]uint64{}}
		if mut != nil {
			mut(h, &w)
		}
		ws = append(ws, w)
	}
	return ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws, Machine: tMachine, Now: covStart.Add(time.Duration(hours) * time.Hour)}
}

// F1: the review fixture. Seven days of 7,614 allowed listener events and
// zero outbound observations against a policy with required egress edges.
func TestF1ListenerOnlyActivityHoldsPolicyWithRequiredEgress(t *testing.T) {
	in := covInput(7*24+2, func(h int, w *Window) {
		n := uint64(45)
		if h < 54 {
			n = 46 // 54*46 + 116*45 = 7,704 ~ the review's 7,614 order of magnitude
		}
		w.Evaluated["listen"] = n
		w.Allowed = n
	})
	g := ComputeReport(in)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "Outbound dependency coverage INSUFFICIENT") {
		t.Fatalf("listener-only soak must HOLD: %s %v", g.Result, g.Blockers)
	}
	if g.Shadow.ActiveDays < MinActiveDays {
		t.Fatalf("fixture must prove the app is alive (active days %d)", g.Shadow.ActiveDays)
	}
}

// F2: ambiguous-protocol connects to a TCP-approved endpoint are recorded but
// are not known-transport coverage and not liveness.
func TestF2AmbiguousOnlyEgressHolds(t *testing.T) {
	in := covInput(7*24+2, func(h int, w *Window) {
		w.Evaluated["egress"] = 60
		w.AmbiguousProto = 60
	})
	g := ComputeReport(in)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "Outbound dependency coverage INSUFFICIENT") {
		t.Fatalf("ambiguous-only soak must HOLD: %s %v", g.Result, g.Blockers)
	}
	if g.Shadow.ActiveDays != 0 {
		t.Fatalf("ambiguous events must not make a day active (active days %d)", g.Shadow.ActiveDays)
	}
	if g.Shadow.AmbiguousProto == 0 {
		t.Fatalf("ambiguity must still be recorded")
	}
	if g.Shadow.Allowed != 0 {
		t.Fatalf("ambiguous must not be positive (allowed) evidence, got %d", g.Shadow.Allowed)
	}
}

// F11: the trailing-run slice must equal the old prepend algorithm.
func oldRun(in ReportInput) []Window {
	p := in.Policy
	var run []Window
	for i := len(in.Windows) - 1; i >= 0; i-- {
		w := in.Windows[i]
		if w.State != StateComplete {
			break
		}
		if len(run) > 0 && !w.Hour.Add(time.Hour).Equal(run[0].Hour) {
			break
		}
		if w.Hour.Before(p.CreatedAt) {
			break
		}
		run = append([]Window{w}, run...)
	}
	return run
}

func TestF11TrailingRunMatchesOldAlgorithm(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for iter := 0; iter < 300; iter++ {
		n := rng.Intn(60)
		in := covInput(0, nil)
		in.Policy.CreatedAt = covStart.Add(time.Duration(rng.Intn(30)) * time.Hour)
		hour := covStart
		for k := 0; k < n; k++ {
			hour = hour.Add(time.Hour)
			if rng.Intn(10) == 0 {
				hour = hour.Add(time.Duration(1+rng.Intn(3)) * time.Hour) // gap
			}
			st := StateComplete
			switch rng.Intn(12) {
			case 0:
				st = StateDegraded
			case 1:
				st = StateIncomplete
			}
			in.Windows = append(in.Windows, Window{Format: WindowFormat, Hour: hour, State: st, Evaluated: map[string]uint64{"listen": 60}})
		}
		want := oldRun(in)
		got := trailingRun(in.Windows, in.Policy.CreatedAt)
		if len(got) != len(want) {
			t.Fatalf("iter %d: run %d want %d", iter, len(got), len(want))
		}
		for i := range got {
			if !got[i].Hour.Equal(want[i].Hour) {
				t.Fatalf("iter %d: window %d differs", iter, i)
			}
		}
	}
}

func TestF11ReportRunWindowsUnchanged(t *testing.T) {
	in := covInput(200, func(h int, w *Window) {
		if h == 60 {
			w.State = StateDegraded
		}
		w.Evaluated["listen"] = 60
	})
	g := ComputeReport(in)
	if g.Shadow.RunWindows != 139 {
		t.Fatalf("run %d", g.Shadow.RunWindows)
	}
	_ = fmt.Sprint
	_ = strings.Contains
}
