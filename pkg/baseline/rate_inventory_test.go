package baseline

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestRateDetectorInventoryTracksNewAndRestoredExpectationProfiles(t *testing.T) {
	inv := budget.NewInventory(8)
	d := NewRateDetector(RateConfig{Inventory: inv, MinHistory: 2, MinAbsoluteEvents: 1})
	now := time.Now().UTC().Truncate(time.Hour)
	w := &Window{Binary: "api", Hour: now, Events: 10}
	d.Observe(w)
	if got := d.Stats(); got.Binaries != 1 || got.SharedBudgetBlocked {
		t.Fatalf("rate expectation was not retained/accounted: %+v", got)
	}
	key := ProfileKey(w)
	wantBytes := rateTrackInventoryBytes(key, d.tracks[key])
	assertRateInventory(t, inv, wantBytes, 1)
	for hour := 1; hour <= 32; hour++ {
		next := *w
		next.Hour = now.Add(time.Duration(hour) * time.Hour)
		d.Observe(&next)
	}
	// Each track reserves its bounded 1,024 sample capacity up front, so
	// admitted history growth does not create unaccounted retained memory.
	assertRateInventory(t, inv, wantBytes, 1)

	path := t.TempDir() + "/rate.jsonl"
	persisted, err := OpenRateDetector(RateConfig{Path: path, MinHistory: 2, MinAbsoluteEvents: 1})
	if err != nil {
		t.Fatal(err)
	}
	persisted.Observe(w)
	if err := persisted.Close(); err != nil {
		t.Fatal(err)
	}
	restoredInventory := budget.NewInventory(8)
	restored, err := OpenRateDetector(RateConfig{Path: path, MinHistory: 2, MinAbsoluteEvents: 1, Inventory: restoredInventory})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	track := restored.tracks[key]
	assertRateInventory(t, restoredInventory, rateTrackInventoryBytes(key, track), 1)
}

func TestRateDetectorSharedBudgetRejectsAdmissionAndRestore(t *testing.T) {
	t.Run("new profile", func(t *testing.T) {
		inv := budget.NewInventory(8)
		if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", 1024); err != nil {
			t.Fatal(err)
		}
		d := NewRateDetector(RateConfig{Inventory: inv, MinHistory: 2, MinAbsoluteEvents: 1})
		d.Observe(&Window{Binary: "api", Hour: time.Now().UTC().Truncate(time.Hour), Events: 10})
		if got := d.Stats(); got.Binaries != 0 || !got.SharedBudgetBlocked {
			t.Fatalf("over-budget expectation was retained or not surfaced: %+v", got)
		}
	})

	t.Run("restored profile", func(t *testing.T) {
		path := t.TempDir() + "/rate.jsonl"
		d, err := OpenRateDetector(RateConfig{Path: path, MinHistory: 2, MinAbsoluteEvents: 1})
		if err != nil {
			t.Fatal(err)
		}
		d.Observe(&Window{Binary: "api", Hour: time.Now().UTC().Truncate(time.Hour), Events: 10})
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		inv := budget.NewInventory(8)
		if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", 1024); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRateDetector(RateConfig{Path: path, MinHistory: 2, MinAbsoluteEvents: 1, Inventory: inv}); err == nil {
			t.Fatal("over-budget restored expectation was accepted")
		}
	})
}

func assertRateInventory(t *testing.T, inv *budget.Inventory, bytes int64, profiles uint64) {
	t.Helper()
	for _, row := range inv.Snapshot() {
		switch row.Name {
		case budget.EngineEstimatedBytesResource:
			if row.Used != uint64(bytes) {
				t.Fatalf("rate byte charge=%d want=%d", row.Used, bytes)
			}
		case rateProfilesResource:
			if row.Used != profiles {
				t.Fatalf("rate profile charge=%d want=%d", row.Used, profiles)
			}
		}
	}
}
