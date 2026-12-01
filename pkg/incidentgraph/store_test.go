package incidentgraph

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStore_UpsertAndLoad(t *testing.T) {
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	inc := Incident{
		ID: "abcd1234", StartedAt: time.Now(), UpdatedAt: time.Now(),
		Severity: SeverityHigh, Confidence: 0.8, Intent: IntentC2,
		Summary: "test", SourceIDs: []uint64{42},
	}
	if err := s.Upsert(inc); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get("abcd1234")
	if err != nil || !ok {
		t.Fatalf("Get failed: %v ok=%v", err, ok)
	}
	if got.Intent != IntentC2 || got.Severity != SeverityHigh {
		t.Errorf("roundtrip mismatch: %+v", got)
	}
}

func TestStore_CloseMarksClosed(t *testing.T) {
	s, _ := OpenStore(":memory:")
	defer s.Close()
	inc := Incident{ID: "x", StartedAt: time.Now(), UpdatedAt: time.Now(), Severity: SeverityInfo}
	_ = s.Upsert(inc)
	ok, err := s.MarkClosed("x", "operator", time.Now())
	if err != nil || !ok {
		t.Fatalf("Close: ok=%v err=%v", ok, err)
	}
	open, _ := s.LoadOpen()
	if len(open) != 0 {
		t.Errorf("LoadOpen returned %d closed incidents", len(open))
	}
	all, _ := s.LoadAll(10)
	if len(all) != 1 {
		t.Errorf("LoadAll returned %d want 1", len(all))
	}
}

func TestPersistingEngine_WritesThrough(t *testing.T) {
	s, _ := OpenStore(":memory:")
	defer s.Close()
	pe, err := NewPersistingEngine(NewEngine(0), s)
	if err != nil {
		t.Fatal(err)
	}
	// Alert seeds; event enriches.
	pe.ObserveAlert(Alert{ID: "a", At: time.Now(), SourceID: 99, RuleID: "x", Severity: SeverityMedium})
	pe.Observe(Event{ID: "e1", At: time.Now(), SourceID: 99, Summary: "first"})
	all, _ := s.LoadAll(10)
	if len(all) != 1 {
		t.Errorf("expected 1 persisted incident, got %d", len(all))
	}
}

func TestPersistingEngine_RehydrateOnRestart(t *testing.T) {
	s, _ := OpenStore(":memory:")
	defer s.Close()
	// Pre-seed the store
	inc := Incident{
		ID: "preexisting", StartedAt: time.Now().Add(-time.Hour),
		UpdatedAt: time.Now().Add(-30 * time.Minute),
		Severity:  SeverityMedium, Intent: IntentPersistence,
		Summary: "older", SourceIDs: []uint64{77},
	}
	_ = s.Upsert(inc)

	// New engine should pick it up
	pe, err := NewPersistingEngine(NewEngine(2*time.Hour), s)
	if err != nil {
		t.Fatal(err)
	}
	if pe.Size() != 1 {
		t.Errorf("rehydrated engine Size=%d want 1", pe.Size())
	}
}

func persistedUpdatedAt(t *testing.T, s *Store) time.Time {
	t.Helper()
	all, err := s.LoadAll(10)
	if err != nil || len(all) != 1 {
		t.Fatalf("LoadAll: %d incidents, err=%v", len(all), err)
	}
	return all[0].UpdatedAt
}

// Event enrichment is coalesced: many events for one incident cost the caller
// no database write, and the store catches up within the flush interval.
func TestPersistingEngine_CoalescesEventEnrichment(t *testing.T) {
	old := persistFlushInterval
	persistFlushInterval = 20 * time.Millisecond
	defer func() { persistFlushInterval = old }()
	s, _ := OpenStore(":memory:")
	defer s.Close()
	pe, err := NewPersistingEngine(NewEngine(0), s)
	if err != nil {
		t.Fatal(err)
	}
	defer pe.Stop()
	base := time.Now()
	// The alert is written through synchronously.
	pe.ObserveAlert(Alert{ID: "a", At: base, SourceID: 99, RuleID: "x", Severity: SeverityMedium})
	first := persistedUpdatedAt(t, s)
	// 500 enriching events; the last one carries the newest timestamp.
	last := base
	for i := 1; i <= 500; i++ {
		last = base.Add(time.Duration(i) * time.Millisecond)
		pe.Observe(Event{ID: "e", At: last, SourceID: 99, Summary: "enrich"})
	}
	pe.mu.Lock()
	pending := len(pe.dirty)
	pe.mu.Unlock()
	if pending > 1 {
		t.Fatalf("500 events for one incident left %d pending routes, want at most 1", pending)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := persistedUpdatedAt(t, s); got.After(first) {
			if !got.Equal(last) {
				t.Fatalf("persisted UpdatedAt = %v, want the newest event %v", got, last)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("coalesced enrichment never reached the store")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Stop flushes pending enrichment; nothing is lost on a clean shutdown, and a
// restart rehydrates the enriched incident.
func TestPersistingEngine_StopFlushesPending(t *testing.T) {
	old := persistFlushInterval
	persistFlushInterval = time.Hour // the ticker never fires in this test
	defer func() { persistFlushInterval = old }()
	s, _ := OpenStore(":memory:")
	defer s.Close()
	pe, err := NewPersistingEngine(NewEngine(2*time.Hour), s)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	pe.ObserveAlert(Alert{ID: "a", At: base, SourceID: 7, RuleID: "x", Severity: SeverityMedium})
	newest := base.Add(3 * time.Second)
	pe.Observe(Event{ID: "e", At: newest, SourceID: 7, Summary: "late"})
	if got := persistedUpdatedAt(t, s); got.Equal(newest) {
		t.Fatal("event enrichment was written synchronously (not coalesced)")
	}
	pe.Stop()
	pe.Stop() // idempotent
	if got := persistedUpdatedAt(t, s); !got.Equal(newest) {
		t.Fatalf("Stop did not flush: persisted %v, want %v", got, newest)
	}
	// After Stop, Observe writes through (no flusher is running).
	later := newest.Add(time.Second)
	pe.Observe(Event{ID: "e2", At: later, SourceID: 7, Summary: "after stop"})
	if got := persistedUpdatedAt(t, s); !got.Equal(later) {
		t.Fatalf("Observe after Stop was not written through: %v want %v", got, later)
	}
	re, err := NewPersistingEngine(NewEngine(2*time.Hour), s)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Stop()
	if re.Size() != 1 {
		t.Fatalf("rehydrated %d incidents, want 1", re.Size())
	}
}

// Closing an incident persists its pending enrichment first: a closed row is
// never updated afterwards, so the order matters.
func TestPersistingEngine_CloseFlushesPendingFirst(t *testing.T) {
	old := persistFlushInterval
	persistFlushInterval = time.Hour
	defer func() { persistFlushInterval = old }()
	s, _ := OpenStore(":memory:")
	defer s.Close()
	pe, err := NewPersistingEngine(NewEngine(2*time.Hour), s)
	if err != nil {
		t.Fatal(err)
	}
	defer pe.Stop()
	base := time.Now()
	pe.ObserveAlert(Alert{ID: "a", At: base, SourceID: 5, RuleID: "x", Severity: SeverityMedium})
	newest := base.Add(9 * time.Second)
	pe.Observe(Event{ID: "e", At: newest, SourceID: 5, Summary: "just before close"})
	snap := pe.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("open incidents: %d", len(snap))
	}
	if !pe.Close(snap[0].ID, "operator") {
		t.Fatal("close failed")
	}
	all, _ := s.LoadAll(10)
	if len(all) != 1 || !all[0].UpdatedAt.Equal(newest) {
		t.Fatalf("closed incident lost its last enrichment: %+v", all)
	}
	if open, _ := s.LoadOpen(); len(open) != 0 {
		t.Fatalf("incident still open in the store: %d", len(open))
	}
}

// Alerts (written through) and events (coalesced) race on the same incident.
// Whatever the interleaving, the store must end up with the engine's final
// state: a flusher holding an older snapshot must never overwrite a newer
// write-through. (Commit security review finding.)
func TestPersistingEngine_ConcurrentWritesNeverPersistStaleState(t *testing.T) {
	old := persistFlushInterval
	persistFlushInterval = time.Millisecond
	defer func() { persistFlushInterval = old }()
	for round := 0; round < 20; round++ {
		s, err := OpenStore(filepath.Join(t.TempDir(), "incidents.db"))
		if err != nil {
			t.Fatal(err)
		}
		pe, err := NewPersistingEngine(NewEngine(2*time.Hour), s)
		if err != nil {
			t.Fatal(err)
		}
		base := time.Now()
		pe.ObserveAlert(Alert{ID: "seed", At: base, SourceID: 42, RuleID: "r0", Severity: SeverityLow})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 1; i <= 200; i++ {
				pe.Observe(Event{ID: "e", At: base.Add(time.Duration(i) * time.Microsecond), SourceID: 42, Summary: "enrich"})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 1; i <= 50; i++ {
				pe.ObserveAlert(Alert{ID: fmt.Sprintf("a%d", i), At: base.Add(time.Duration(i) * time.Microsecond), SourceID: 42, RuleID: fmt.Sprintf("rule%d", i), Severity: SeverityHigh})
			}
		}()
		wg.Wait()
		pe.Stop()
		want := pe.Snapshot()
		got, err := s.LoadOpen()
		if err != nil || len(want) != 1 || len(got) != 1 {
			t.Fatalf("round %d: engine has %d incidents, store has %d, err=%v", round, len(want), len(got), err)
		}
		wj, _ := json.Marshal(want[0])
		gj, _ := json.Marshal(got[0])
		if string(wj) != string(gj) {
			t.Fatalf("round %d: persisted incident is not the engine's final state\n engine: %s\n store:  %s", round, wj, gj)
		}
		_ = s.Close()
	}
}
