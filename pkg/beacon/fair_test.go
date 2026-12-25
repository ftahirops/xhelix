package beacon

import (
	"fmt"
	"testing"
	"time"
)

// One workload's flood of distinct destinations may not take the whole track
// table: a benign workload next to it must still get its tracks, and the
// flooder's loss is attributed to the flooder.
func TestTrackQuotaPerGroup(t *testing.T) {
	d := New(Config{})
	now := time.Now()
	for i := 0; i < maxTrackedKeys*2; i++ {
		d.Observe(Event{PID: 100, Group: "flooder", Comm: "f", DstIP: fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), DstPort: 443, At: now})
	}
	for i := 0; i < 20; i++ {
		if d.Observe(Event{PID: 200, Group: "benign", Comm: "b", DstIP: fmt.Sprintf("192.0.2.%d", i), DstPort: 443, At: now}); false {
		}
	}
	s := d.Stats()
	var fl, bn *GroupStats
	for i := range s.Groups {
		switch s.Groups[i].Group {
		case "flooder":
			fl = &s.Groups[i]
		case "benign":
			bn = &s.Groups[i]
		}
	}
	if fl == nil || bn == nil {
		t.Fatalf("missing per-group stats: %+v", s.Groups)
	}
	if fl.Tracks != maxTracksPerGroup {
		t.Errorf("flooder holds %d tracks, want the quota %d", fl.Tracks, maxTracksPerGroup)
	}
	if fl.Rejected == 0 {
		t.Errorf("flooder rejections not counted")
	}
	if bn.Tracks != 20 || bn.Rejected != 0 {
		t.Errorf("benign group lost tracks: %+v", *bn)
	}
}

// Without a group the key is the process, so an ungrouped flood is still
// confined to its own quota.
func TestTrackQuotaUngroupedByPID(t *testing.T) {
	d := New(Config{})
	now := time.Now()
	for i := 0; i < maxTracksPerGroup+10; i++ {
		d.Observe(Event{PID: 5, Comm: "f", DstIP: fmt.Sprintf("10.9.%d.%d", i>>8, i&255), DstPort: 1, At: now})
	}
	d.Observe(Event{PID: 6, Comm: "ok", DstIP: "192.0.2.1", DstPort: 1, At: now})
	if s := d.Stats(); s.Tracks != maxTracksPerGroup+1 {
		t.Fatalf("tracks=%d want %d", s.Tracks, maxTracksPerGroup+1)
	}
}
