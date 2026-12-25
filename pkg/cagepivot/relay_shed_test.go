package cagepivot

import (
	"net/netip"
	"testing"
	"time"
)

// A workload looping connect() across many loopback ports must not make the
// calling (pipeline) goroutine scan /proc: lookups are queued, bounded, rate
// limited, and the excess is counted and dropped.
func TestRelayCagedConnectNeverScansInline(t *testing.T) {
	r := NewRelay(RelayConfig{Root: t.TempDir()}, func(string) (string, bool) { return "", false }, nil)
	var held []func()
	r.Go = func(f func()) { held = append(held, f) } // the drain goroutine is not run yet
	lo := netip.MustParseAddr("127.0.0.1")
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	for p := 1000; p < 6000; p++ {
		r.CagedConnect("app1", 100, lo, uint16(p), at)
	}
	st := r.Stats()
	if st.Lookups != 0 {
		t.Fatalf("the caller scanned /proc inline: %+v", st)
	}
	if st.DroppedLookups == 0 || len(r.queue) > r.cfg.MaxQueue {
		t.Fatalf("excess must be dropped and counted, queue bounded: queued=%d %+v", len(r.queue), st)
	}
	if len(held) != 1 {
		t.Fatalf("exactly one drain goroutine, got %d", len(held))
	}
	held[0]()
	if got := r.Stats().Lookups; got == 0 || got > r.cfg.MaxQueue {
		t.Fatalf("drain performed %d lookups, want 1..%d", got, r.cfg.MaxQueue)
	}
}

// The per-workload budget stops one workload from using the whole rate.
func TestRelayWorkloadBudget(t *testing.T) {
	r := NewRelay(RelayConfig{Root: t.TempDir(), MaxLookupsPerSec: 1000, MaxQueue: 1000, WorkloadBudget: 5}, func(string) (string, bool) { return "", false }, nil)
	r.Go = func(f func()) { f() }
	lo := netip.MustParseAddr("127.0.0.1")
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	for p := 1000; p < 1100; p++ {
		r.CagedConnect("noisy", 100, lo, uint16(p), at)
	}
	r.CagedConnect("quiet", 200, lo, 2000, at)
	st := r.Stats()
	if st.Lookups != 6 || st.DroppedLookups != 95 {
		t.Fatalf("noisy gets 5, quiet still gets its 1: %+v", st)
	}
}
