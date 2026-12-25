package cagepivot

import (
	"net/netip"
	"testing"
	"time"
)

func sweepEnv(t *testing.T, cfg RelayConfig) (*Relay, *fakeProc, *int, *time.Time) {
	r, f, _ := relayEnv(t, nil)
	cfg.Root = f.root
	cfg.Polls = []time.Duration{time.Nanosecond}
	if cfg.Allowed == nil {
		cfg.Allowed = func(string, Dest) bool { return false }
	}
	sheds := 0
	cfg.OnShed = func(string, int) { sheds++ }
	r2 := NewRelay(cfg, inCage, func(RelayFinding) {})
	r2.Go = func(fn func()) { fn() }
	now := t0
	r2.Now = func() time.Time { return now }
	r2.Sleep = func(d time.Duration) { now = now.Add(d) }
	_ = r
	return r2, f, &sheds, &now
}

// F11 bypass: closed-port connects must cost no budget, so a sweep of closed
// ports cannot starve the lookup of the real relay port.
func TestRelaySweepOfClosedPortsDoesNotStarveRealLookup(t *testing.T) {
	r, _, sheds, _ := sweepEnv(t, RelayConfig{WorkloadBudget: 3, MaxLookupsPerSec: 2})
	for p := 20000; p < 20200; p++ {
		r.CagedConnect("app1", 100, lo, uint16(p), t0)
	}
	l := r.CagedConnect("app1", 100, lo, 5432, t0)
	if l == nil || l.PID != 200 {
		t.Fatalf("the real relay port must still be looked up after a closed-port sweep: %+v (stats %+v)", l, r.Stats())
	}
	if *sheds != 0 {
		t.Fatalf("closed ports are free, nothing to shed (sheds=%d)", *sheds)
	}
}

// Listener ports over budget are not discarded: they are deferred, ONE shed
// finding is raised for the workload in that window, and they are looked up
// in the next window.
func TestRelayOverBudgetIsDeferredNotDiscarded(t *testing.T) {
	r, f, sheds, _ := sweepEnv(t, RelayConfig{WorkloadBudget: 5, MaxLookupsPerSec: 100})
	var drain func()
	r.Go = func(fn func()) {
		if drain == nil {
			drain = fn // hold the drain so the 8 connects form one batch
			return
		}
		fn()
	}
	for i := 0; i < 8; i++ {
		port := uint16(6000 + i)
		f.row(lo, port, netip.MustParseAddr("0.0.0.0"), 0, 0x0A, uint64(9000+i))
		f.fd(200, 20+i, uint64(9000+i))
	}
	for i := 0; i < 8; i++ {
		r.CagedConnect("app1", 100, lo, uint16(6000+i), t0)
	}
	drain()
	if *sheds != 1 {
		t.Fatalf("exactly one shed finding per workload per window, got %d", *sheds)
	}
	for i := 0; i < 8; i++ {
		if l := r.CagedConnect("app1", 100, lo, uint16(6000+i), t0.Add(time.Second)); l == nil {
			t.Fatalf("port %d was discarded, not deferred (stats %+v)", 6000+i, r.Stats())
		}
	}
	if st := r.Stats(); st.Deferred != 0 || st.Lookups != 8 {
		t.Fatalf("all deferred lookups must complete in later windows: %+v", st)
	}
}
