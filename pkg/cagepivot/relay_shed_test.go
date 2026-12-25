package cagepivot

import (
	"net/netip"
	"testing"
	"time"
)

// A workload looping connect() across many loopback ports must not make the
// calling (pipeline) goroutine scan /proc: lookups are queued and bounded,
// the excess is counted.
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
	if st.DroppedLookups == 0 || len(r.pending) > r.cfg.MaxPending {
		t.Fatalf("excess must be dropped and counted, pending bounded: pending=%d %+v", len(r.pending), st)
	}
	if len(held) != 1 {
		t.Fatalf("exactly one drain goroutine, got %d", len(held))
	}
}
