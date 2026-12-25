package shadowgate

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// The 7-day soak is wall-clock evidence. These tests prove that no clock
// event in the MIDDLE of a soak can silently shorten it: after each
// disturbance the gate must still fail at the original 7-day mark (the soak
// restarted), and must pass again only after a further clean week.
func TestMidSoakClockEventsRestartTheSoakNeverShortenIt(t *testing.T) {
	cases := map[string]func(h *harness){
		"ntp step forward one hour":          func(h *harness) { h.clk.Jump(time.Hour) },
		"vm resume steps wall forward 3d":    func(h *harness) { h.clk.Jump(72 * time.Hour) },
		"wall stepped back two hours":        func(h *harness) { h.clk.Jump(-2 * time.Hour) },
		"wall stepped forward 20 seconds":    func(h *harness) { h.clk.Jump(20 * time.Second) },
		"daemon down 90 minutes then resume": func(h *harness) { h.clk.Advance(90 * time.Minute); h.build() },
		"daemon down 3 days then resume":     func(h *harness) { h.clk.Advance(72 * time.Hour); h.build() },
		"daemon hung 10 minutes between ticks": func(h *harness) {
			h.clk.Advance(10 * time.Minute)
		},
		"exactly one missed hourly window": func(h *harness) { h.clk.Advance(time.Hour); h.build() },
	}
	for name, disturb := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.start()
			h.run(4*24*time.Hour, h.goodTraffic)
			disturb(h)
			// traffic and ticks continue to the original 7 day + 70 min mark
			h.run(sevenDaysPlus-4*24*time.Hour, h.goodTraffic)
			g := mustGate(t, h)
			if g.Result == cagepolicy.GatePass {
				t.Fatalf("soak PASSED although a clock disturbance happened on day 4 (run windows %d)", g.Shadow.RunWindows)
			}
			if g.Shadow.RunWindows >= MinRunWindows {
				t.Fatalf("run windows %d >= %d after the disturbance", g.Shadow.RunWindows, MinRunWindows)
			}
			// the soak is restarted, not broken for good: another clean week passes
			h.run(sevenDaysPlus, h.goodTraffic)
			if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
				t.Fatalf("a further clean week did not pass: %v", g.Blockers)
			}
		})
	}
}
