package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestScorerProfileCapacityBlocksNewLearningAndReview(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{MaxProfiles: 1, WarmupHours: 1})
	if v := s.Score(&Window{Binary: "app-a", Hour: now, Events: 1}, now); v != nil {
		t.Fatalf("first profile should start warmup: %+v", v)
	}
	v := s.Score(&Window{Binary: "app-b", Hour: now, Events: 1}, now)
	if v == nil || !v.EvidenceIncomplete || !v.LearningFrozen || !v.ReferenceUnavailable {
		t.Fatalf("profile exhaustion was not visible and fail closed: %+v", v)
	}
	if got := len(s.baselines); got != 1 {
		t.Fatalf("profile count grew past cap: %d", got)
	}
	if review := s.Review(); review.Ready || !review.CapacityBlocked || !strings.Contains(strings.Join(review.Blockers, " "), "scorer capacity exceeded") {
		t.Fatalf("review failed to expose scorer capacity loss as a blocker: %+v", review)
	}
	if stats := s.Stats(now); !stats.CapacityBlocked || stats.Binaries != 1 {
		t.Fatalf("capacity state not exposed: %+v", stats)
	}
}

func TestScorerFeatureCapacityMarksPartialProfileIncomplete(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{MaxStateEntries: 1, WarmupHours: 24})
	s.Score(&Window{
		Binary: "app", Hour: now, Events: 1,
		Endpoints: map[string]uint64{"tcp://203.0.113.7:443": 1},
	}, now)
	s.Score(&Window{
		Binary: "app", Hour: now.Add(time.Hour), Events: 1,
		Endpoints: map[string]uint64{"tcp://203.0.113.8:443": 1},
	}, now.Add(time.Hour))
	b := s.baselines["app"]
	if b == nil || !b.incomplete || !s.evidenceBlocked {
		t.Fatalf("truncated profile was not marked incomplete: baseline=%+v blocked=%v", b, s.evidenceBlocked)
	}
	if s.stateEntries != 1 {
		t.Fatalf("state entries exceed cap: %d", s.stateEntries)
	}
	if review := s.Review(); review.Ready {
		t.Fatal("partial profile was reviewable")
	}
}

func TestScorerOversizedWindowKeyIsFrozenWithoutRetention(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{MaxStateKeyBytes: 8})
	v := s.Score(&Window{Binary: "app", Hour: now, Endpoints: map[string]uint64{"too-long-endpoint": 1}}, now)
	if v == nil || !v.EvidenceIncomplete || !v.LearningFrozen {
		t.Fatalf("oversized window did not fail closed: %+v", v)
	}
	if len(s.baselines) != 0 || s.stateEntries != 0 {
		t.Fatalf("oversized data was retained: profiles=%d entries=%d", len(s.baselines), s.stateEntries)
	}
}

func TestHysteresisCapacityOverflowIsVisibleAndBounded(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{WarmupHours: 1, HysteresisN: 2, MaxRepeatEntries: 1})
	s.Score(&Window{Binary: "app", Hour: now, Endpoints: map[string]uint64{"tcp://192.0.2.1:443": 1}}, now)
	s.Score(&Window{Binary: "app", Hour: now.Add(time.Hour), Endpoints: map[string]uint64{"tcp://198.51.100.1:443": 1}}, now.Add(time.Hour))
	v := s.Score(&Window{Binary: "app", Hour: now.Add(2 * time.Hour), Endpoints: map[string]uint64{"tcp://203.0.113.1:443": 1}}, now.Add(2*time.Hour))
	if v == nil || !v.EvidenceIncomplete || !v.LearningFrozen {
		t.Fatalf("hysteresis capacity overflow was hidden: %+v", v)
	}
	if stats := s.Stats(now.Add(2 * time.Hour)); stats.RepeatEntries > stats.MaxRepeatEntries || !stats.CapacityBlocked {
		t.Fatalf("hysteresis cache exceeded or health omitted: %+v", stats)
	}
}

func TestFleetRareCacheRejectsCapacityOverflowAndReportsHealth(t *testing.T) {
	s := NewScorer(ScorerConfig{MaxProfiles: 1, MaxFleetRareEntries: 2, MaxStateKeyBytes: 64})
	if err := s.SetFleetRare("app", []string{"tcp://192.0.2.1:443", "tcp://192.0.2.2:443"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFleetRare("app", []string{"tcp://192.0.2.3:443"}); err != nil {
		t.Fatal("replacement should release prior entries", err)
	}
	if err := s.SetFleetRare("other", []string{"tcp://203.0.113.1:443"}); err == nil {
		t.Fatal("fleet rare profile capacity exceeded without error")
	}
	stats := s.Stats(time.Now())
	if stats.FleetRareEntries != 1 || stats.MaxFleetRareEntries != 2 || !stats.FleetRareBlocked {
		t.Fatalf("fleet-rare bounds/health not reported: %+v", stats)
	}
	if review := s.Review(); !review.FleetRareBlocked || review.Ready || !strings.Contains(strings.Join(review.Blockers, " "), "fleet-rare enrichment capacity exceeded") {
		t.Fatalf("review did not fail closed on fleet-rare capacity loss: %+v", review)
	}
	if len(s.fleetRare) != 1 || len(s.fleetRare["app"]) != 1 {
		t.Fatal("failed fleet-rare update mutated existing state")
	}
	if err := s.SetFleetRare("app", nil); err != nil || s.fleetRareEntries != 0 {
		t.Fatalf("fleet-rare clear failed: err=%v entries=%d", err, s.fleetRareEntries)
	}
}

func TestProfileKeyBoundChecksJSONEscaping(t *testing.T) {
	w := &Window{Binary: "app", Subject: &Subject{Application: strings.Repeat("\x01", 170)}}
	if !profileInputWithinLimits(w, 1024) {
		t.Fatal("test input should pass per-field/raw estimate to exercise JSON expansion")
	}
	key := ProfileKey(w)
	if len(key) <= 1024 {
		t.Fatalf("expected escaped JSON profile key to exceed byte cap, got %d", len(key))
	}
	if got, ok := boundedProfileKey(w, 1024); ok || got != "" {
		t.Fatalf("escaped oversized profile key admitted: len=%d ok=%v", len(got), ok)
	}
}

func TestHistoryCapacityFailurePreservesExistingBaseline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	dir := t.TempDir()
	w := Window{Binary: "new-app", Hour: now.Add(-2 * time.Hour), Events: 1,
		Endpoints: map[string]uint64{"tcp://203.0.113.7:443": 1},
		Children:  map[string]uint64{"worker": 1},
	}
	f, err := os.Create(filepath.Join(dir, w.Hour.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(w); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s := NewScorer(ScorerConfig{BaselineDir: dir, MaxStateEntries: 1, WarmupHours: 1})
	prior := &binaryBaseline{binary: "prior", firstSeen: now.Add(-time.Hour), lastSeen: now,
		endpoints: map[string]struct{}{"tcp://192.0.2.1:443": {}}, children: map[string]struct{}{},
		fileWrites: map[string]struct{}{}, syscalls: map[string]struct{}{}}
	s.baselines["prior"] = prior
	s.stateEntries = 1
	if _, err := s.LoadBaseline(now); err == nil {
		t.Fatal("oversized history was accepted")
	}
	if len(s.baselines) != 1 || s.baselines["prior"] != prior || s.stateEntries != 1 {
		t.Fatal("failed history rebuild replaced trusted in-memory state")
	}
}

func TestScorerInventoryTracksBaselineFleetRepeatAndProfileDeletion(t *testing.T) {
	inv := budget.NewInventory(8)
	s := NewScorer(ScorerConfig{Inventory: inv, WarmupHours: 1, HysteresisN: 2})
	now := time.Now().UTC().Truncate(time.Hour)
	if v := s.Score(&Window{Binary: "app", Hour: now, Events: 1, Endpoints: map[string]uint64{"tcp://192.0.2.1:443": 1}}, now); v != nil {
		t.Fatalf("initial observation unexpectedly scored: %+v", v)
	}
	if v := s.Score(&Window{Binary: "app", Hour: now.Add(time.Hour), Events: 1, Endpoints: map[string]uint64{"tcp://198.51.100.2:443": 1}}, now.Add(time.Hour)); v != nil {
		t.Fatalf("warmup observation unexpectedly scored: %+v", v)
	}
	if err := s.SetFleetRare("app", []string{"tcp://203.0.113.1:443"}); err != nil {
		t.Fatal(err)
	}
	assertScorerInventoryMatchesState(t, s, inv)

	s.mu.Lock()
	s.deleteProfileLocked("app")
	s.mu.Unlock()
	assertScorerInventoryMatchesState(t, s, inv)
	if len(s.baselines) != 0 || len(s.fleetRare) != 1 {
		t.Fatalf("profile deletion disturbed independent fleet state: profiles=%d fleet=%d", len(s.baselines), len(s.fleetRare))
	}
}

func TestScorerInventoryHonorsExistingStricterAggregateCeiling(t *testing.T) {
	inv := budget.NewInventory(8)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", 256); err != nil {
		t.Fatal(err)
	}
	s := NewScorer(ScorerConfig{Inventory: inv})
	rows := inv.Snapshot()
	for _, row := range rows {
		if row.Name == budget.EngineEstimatedBytesResource && row.Limit != 256 {
			t.Fatalf("scorer widened existing aggregate cap: %+v", row)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	v := s.Score(&Window{Binary: "app", Hour: now, Events: 1}, now)
	if v == nil || !v.ReferenceUnavailable || !v.EvidenceIncomplete || !v.LearningFrozen {
		t.Fatalf("aggregate-cap admission loss did not fail closed: %+v", v)
	}
	if len(s.baselines) != 0 || s.inventoryErr == nil {
		t.Fatal("over-budget profile was retained or scorer did not latch inventory fault")
	}
}

func assertScorerInventoryMatchesState(t *testing.T, s *Scorer, inv *budget.Inventory) {
	t.Helper()
	wantBytes, wantEntries := scorerStateUsage(s.baselines, s.repeats, s.fleetRare)
	for _, row := range inv.Snapshot() {
		switch row.Name {
		case budget.EngineEstimatedBytesResource:
			if row.Used != uint64(wantBytes) || s.inventoryBytes != wantBytes {
				t.Fatalf("scorer byte charge mismatch: row=%+v local=%d want=%d", row, s.inventoryBytes, wantBytes)
			}
		case scorerEntriesResource:
			if row.Used != wantEntries || s.inventoryEntries != wantEntries {
				t.Fatalf("scorer entry charge mismatch: row=%+v local=%d want=%d", row, s.inventoryEntries, wantEntries)
			}
		}
	}
}
