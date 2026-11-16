package beacon

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestPeriodicBeaconDetected(t *testing.T) {
	d := New(Config{
		MinSamples:  8,
		MaxJitterCV: 0.35,
		MinSpan:     time.Minute,
	})
	t0 := time.Now()
	r := rand.New(rand.NewSource(1))
	var v *Verdict
	for i := 0; i < 20; i++ {
		// 30s sleep + ±5s jitter: CV ≈ 5/30 ≈ 0.17, well under 0.35
		jitter := time.Duration(r.Intn(10)-5) * time.Second
		ev := Event{
			PID:     1234,
			Comm:    "implant",
			DstIP:   "203.0.113.10",
			DstPort: 443,
			At:      t0.Add(time.Duration(i)*30*time.Second + jitter),
		}
		if got := d.Observe(ev); got != nil && v == nil {
			v = got
		}
	}
	if v == nil {
		t.Fatal("expected a verdict for periodic beacon")
	}
	if v.Comm != "implant" {
		t.Errorf("comm = %q", v.Comm)
	}
	if v.JitterCV > 0.35 {
		t.Errorf("CV = %f, want <0.35", v.JitterCV)
	}
}

func TestBurstyTrafficNotABeacon(t *testing.T) {
	d := New(Config{MinSamples: 8, MaxJitterCV: 0.35, MinSpan: time.Minute})
	t0 := time.Now()
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 30; i++ {
		// random gaps from 0..120s — high CV
		gap := time.Duration(r.Intn(120)) * time.Second
		t0 = t0.Add(gap)
		ev := Event{PID: 1, Comm: "browser", DstIP: "1.1.1.1", DstPort: 443, At: t0}
		if v := d.Observe(ev); v != nil {
			t.Fatalf("false positive on bursty traffic: %+v", v)
		}
	}
}

func TestAllowList(t *testing.T) {
	d := New(Config{
		MinSamples: 4, MaxJitterCV: 0.5, MinSpan: time.Second,
		AllowList: map[string]bool{"169.254.169.254": true},
	})
	t0 := time.Now()
	for i := 0; i < 20; i++ {
		ev := Event{PID: 1, DstIP: "169.254.169.254", DstPort: 80,
			At: t0.Add(time.Duration(i) * time.Second)}
		if v := d.Observe(ev); v != nil {
			t.Fatal("allow-listed dst fired")
		}
	}
}

func TestDedup(t *testing.T) {
	d := New(Config{MinSamples: 4, MaxJitterCV: 0.5, MinSpan: time.Second, IdleTTL: time.Hour})
	t0 := time.Now()
	verdicts := 0
	for i := 0; i < 50; i++ {
		ev := Event{PID: 9, Comm: "x", DstIP: "8.8.8.8", DstPort: 53,
			At: t0.Add(time.Duration(i) * time.Second)}
		if d.Observe(ev) != nil {
			verdicts++
		}
	}
	if verdicts != 1 {
		t.Errorf("expected 1 verdict (de-duped), got %d", verdicts)
	}
}

func TestSweepPurges(t *testing.T) {
	d := New(Config{IdleTTL: time.Minute})
	d.tracks[Key{PID: 1, DstIP: "x"}] = &track{last: time.Now().Add(-2 * time.Hour)}
	d.Sweep(time.Now())
	if len(d.tracks) != 0 {
		t.Error("sweep didn't purge")
	}
}

func TestInventoryAccountsAndReleasesTrackSamplesAndVerdicts(t *testing.T) {
	inv := budget.NewInventory(8)
	d, err := NewWithInventory(Config{MinSamples: 2, MaxSamples: 3, MinSpan: time.Second, IdleTTL: time.Minute}, inv)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		d.Observe(Event{PID: 42, Comm: "worker", DstIP: "203.0.113.2", DstPort: 443, At: base.Add(time.Duration(i) * time.Second)})
	}
	if s := d.Stats(); s.Tracks != 1 || s.GapSamples != 2 || s.VerdictRecords != 1 {
		t.Fatalf("unexpected detector state: %+v", s)
	}
	if got := beaconInventoryUsed(t, inv, trackResource); got != 1 {
		t.Fatalf("track reservation=%d, want 1", got)
	}
	if got := beaconInventoryUsed(t, inv, gapSampleResource); got != 3 {
		t.Fatalf("reserved gap slots=%d, want 3", got)
	}
	wantBytes := d.trackReservationBytes() + verdictStateBytes
	if got := beaconInventoryUsed(t, inv, budget.EngineEstimatedBytesResource); got != wantBytes {
		t.Fatalf("reserved bytes=%d, want %d", got, wantBytes)
	}
	d.Sweep(base.Add(2 * time.Minute))
	if s := d.Stats(); s.Tracks != 0 || s.GapSamples != 0 || s.VerdictRecords != 0 {
		t.Fatalf("sweep retained stale state: %+v", s)
	}
	for _, resource := range []string{budget.EngineEstimatedBytesResource, trackResource, gapSampleResource, verdictResource} {
		if got := beaconInventoryUsed(t, inv, resource); got != 0 {
			t.Fatalf("resource %q after sweep=%d, want 0", resource, got)
		}
	}
}

func TestTrackAdmissionBudgetFailureDoesNotPartiallyRetainState(t *testing.T) {
	inv := budget.NewInventory(8)
	bytes := uint64(trackBaseStateBytes + gapSampleStateBytes - 1)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", bytes); err != nil {
		t.Fatal(err)
	}
	d, err := NewWithInventory(Config{MinSamples: 1, MaxSamples: 1}, inv)
	if err != nil {
		t.Fatal(err)
	}
	d.Observe(Event{PID: 7, DstIP: "198.51.100.4", DstPort: 53, At: time.Unix(1, 0)})
	if s := d.Stats(); s.Tracks != 0 || s.TrackAdmissionAttempts != 1 || s.TrackAdmissionRejected != 1 {
		t.Fatalf("budget rejection not visible: %+v", s)
	}
	if got := beaconInventoryUsed(t, inv, trackResource); got != 0 {
		t.Fatalf("partial track reservation=%d, want 0", got)
	}
	if got := beaconInventoryUsed(t, inv, gapSampleResource); got != 0 {
		t.Fatalf("partial gap reservation=%d, want 0", got)
	}
}

func TestTrackCapacityRejectsAndSweepRestoresAdmission(t *testing.T) {
	d := New(Config{IdleTTL: time.Minute})
	d.maxTracks = 1
	base := time.Unix(1000, 0)
	d.Observe(Event{PID: 1, DstIP: "192.0.2.1", DstPort: 443, At: base})
	d.Observe(Event{PID: 2, DstIP: "192.0.2.2", DstPort: 443, At: base.Add(time.Second)})
	if s := d.Stats(); s.Tracks != 1 || s.TrackAdmissionAttempts != 2 || s.TrackAdmissionRejected != 1 {
		t.Fatalf("track cap not enforced/reported: %+v", s)
	}
	d.Sweep(base.Add(2 * time.Minute))
	d.Observe(Event{PID: 2, DstIP: "192.0.2.2", DstPort: 443, At: base.Add(3 * time.Minute)})
	if s := d.Stats(); s.Tracks != 1 {
		t.Fatalf("sweep did not restore track capacity: %+v", s)
	}
}

func TestTrackAndGapBuffersAreBoundedAndVerdictSurvivesDebounceCap(t *testing.T) {
	d := New(Config{MinSamples: 1, MaxSamples: 2, MaxJitterCV: 0.5, MinSpan: time.Nanosecond, IdleTTL: time.Hour})
	d.maxTracks = 4
	d.maxVerdicts = 1
	base := time.Unix(1000, 0)
	for i := 0; i < 5; i++ {
		d.Observe(Event{PID: 1, DstIP: "192.0.2.1", DstPort: 443, At: base.Add(time.Duration(i) * time.Second)})
	}
	if got := len(d.tracks[Key{PID: 1, DstIP: "192.0.2.1", DstPort: 443}].gaps); got != 2 {
		t.Fatalf("gap history length=%d, want 2", got)
	}
	d.Observe(Event{PID: 2, DstIP: "192.0.2.2", DstPort: 443, At: base})
	v := d.Observe(Event{PID: 2, DstIP: "192.0.2.2", DstPort: 443, At: base.Add(time.Second)})
	if v == nil {
		t.Fatal("verdict cache capacity suppressed a detection")
	}
	if s := d.Stats(); s.Tracks != 2 || s.GapSamples != 3 || s.VerdictRecords != 1 || s.VerdictAdmissionRejected != 1 {
		t.Fatalf("bounded state or rejection counter wrong: %+v", s)
	}
}

func TestInvalidDestinationAndConfigurationAreVisible(t *testing.T) {
	d := New(Config{})
	d.Observe(Event{PID: 1, DstIP: strings.Repeat("x", maxDestinationBytes+1), At: time.Unix(1, 0)})
	if s := d.Stats(); s.Tracks != 0 || s.MalformedDestinations != 1 {
		t.Fatalf("invalid destination handling: %+v", s)
	}
	d.Observe(Event{PID: 2, Comm: strings.Repeat("c", maxCommandBytes+20), DstIP: "192.0.2.20", At: time.Unix(2, 0)})
	if s := d.Stats(); s.Tracks != 1 || s.TruncatedCommands != 1 || len(d.tracks[Key{PID: 2, DstIP: "192.0.2.20"}].comm) != maxCommandBytes {
		t.Fatalf("command field was not bounded/reported: %+v", s)
	}
	if _, err := NewWithInventory(Config{MaxSamples: maxSamplesPerTrack + 1}, budget.NewInventory(8)); err == nil {
		t.Fatal("constructor accepted an unbounded sample configuration")
	}
	if _, err := NewWithInventory(Config{IdleTTL: -time.Second}, budget.NewInventory(8)); err == nil {
		t.Fatal("constructor accepted a negative idle TTL")
	}
}

func beaconInventoryUsed(t *testing.T, inv *budget.Inventory, name string) uint64 {
	t.Helper()
	for _, resource := range inv.Snapshot() {
		if resource.Name == name {
			return resource.Used
		}
	}
	t.Fatalf("resource %q is not registered", name)
	return 0
}
