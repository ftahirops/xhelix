//go:build linux

package ebpf

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"unsafe"
)

// Mirrors struct xh_unix_budget_val {window_start, n, hi, over}.
func TestUnixBudgetValLayout(t *testing.T) {
	if unsafe.Sizeof(unixBudgetVal{}) != 40 {
		t.Fatalf("unixBudgetVal is %d bytes, kernel struct is 40", unsafe.Sizeof(unixBudgetVal{}))
	}
}

// The refused-report counter is cumulative in the kernel; a report is made only
// when it GREW for a slice, with the growth, and a counter that restarts (slice
// recreated, map entry evicted) is not a negative or a false alarm.
func TestUnixOverDeltas(t *testing.T) {
	seen := map[uint64]uint64{}
	if d := unixOverDeltas(seen, map[uint64]uint64{10: 0, 11: 0}); len(d) != 0 {
		t.Fatalf("no refusals reported as %v", d)
	}
	d := unixOverDeltas(seen, map[uint64]uint64{10: 5, 11: 0})
	if len(d) != 1 || d[10] != 5 {
		t.Fatalf("first growth: %v", d)
	}
	if d := unixOverDeltas(seen, map[uint64]uint64{10: 5, 11: 0}); len(d) != 0 {
		t.Fatalf("an unchanged counter was reported again: %v", d)
	}
	d = unixOverDeltas(seen, map[uint64]uint64{10: 9, 11: 2})
	if len(d) != 2 || d[10] != 4 || d[11] != 2 {
		t.Fatalf("second growth: %v", d)
	}
	// counter restarted lower: treat the new value as new refusals, never negative
	d = unixOverDeltas(seen, map[uint64]uint64{10: 3})
	if len(d) != 1 || d[10] != 3 {
		t.Fatalf("restart: %v", d)
	}
}

func TestUnixOverEvent(t *testing.T) {
	ev := unixOverEvent(777, 12)
	if ev.Sensor != "ebpf.unix" || ev.Tags["kind"] != "unix_over_budget" || ev.Tags["src_slice_id"] != "777" || ev.Tags["unix_refused"] != "12" {
		t.Fatalf("%+v", ev)
	}
}

func TestUnixHiOverEventIsCriticalAndDistinct(t *testing.T) {
	ev := unixHiOverEvent(5, 3)
	if ev.Sensor != "ebpf.unix" || ev.Tags["kind"] != "unix_hi_over_budget" || ev.Tags["src_slice_id"] != "5" || ev.Severity != model.SeverityCritical {
		t.Fatalf("%+v", ev)
	}
}
