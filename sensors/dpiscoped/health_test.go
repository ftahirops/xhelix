package dpiscoped

import (
	"errors"
	"strings"
	"testing"
)

func wl(seen uint64, mut func(*WorkloadStats)) Stats {
	w := WorkloadStats{Name: "w", Seen: seen}
	mut(&w)
	return Stats{Workloads: []WorkloadStats{w}}
}

func TestHealthWarnRule(t *testing.T) {
	cases := []struct {
		name string
		st   Stats
		warn bool
	}{
		{"clean", wl(1000, func(w *WorkloadStats) {}), false},
		{"a handful on an idle workload", wl(20, func(w *WorkloadStats) { w.User.GaveUp = 5 }), false},
		{"below 1 percent of a busy workload", wl(100000, func(w *WorkloadStats) { w.User.GaveUp = 500 }), false},
		{"10 and 1 percent: gave up", wl(1000, func(w *WorkloadStats) { w.User.GaveUp = 10 }), true},
		{"ring lost", wl(1000, func(w *WorkloadStats) { w.Lost = 50 }), true},
		{"summed across causes", wl(1000, func(w *WorkloadStats) { w.Lost, w.User.GaveUp, w.User.PendingDropped = 4, 3, 3 }), true},
		{"rate limited", wl(1000, func(w *WorkloadStats) { w.RateLimited = 200 }), true},
	}
	for _, c := range cases {
		h := BuildHealth(c.st, nil)
		if got := h.Workloads[0].Warn != ""; got != c.warn {
			t.Errorf("%s: warn=%v want %v (%+v)", c.name, got, c.warn, h.Workloads[0])
		}
		if (h.Warn != "") != c.warn {
			t.Errorf("%s: top-level warn=%q want %v", c.name, h.Warn, c.warn)
		}
	}
}

func TestHealthNotRunningWarns(t *testing.T) {
	h := BuildHealth(Stats{}, errors.New("dpiscoped: eBPF scope maps not ready"))
	if h.Running || !strings.Contains(h.Warn, "not running") || h.Reason == "" {
		t.Fatalf("%+v", h)
	}
}
