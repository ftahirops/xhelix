package baseline

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestIncidentInventoryRestoreAndConcurrentAdmissions(t *testing.T) {
	dir := t.TempDir()
	seed := NewScorer(ScorerConfig{BaselineDir: dir})
	for i := 0; i < 3; i++ {
		if _, err := seed.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", fmt.Sprintf("reason-%d", i), fmt.Sprintf("evidence-%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	inv := budget.NewInventory(8)
	s := NewScorer(ScorerConfig{BaselineDir: dir, Inventory: inv})
	state, err := s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	assertIncidentInventoryMatches(t, s, inv, state)

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "concurrent incident", fmt.Sprintf("concurrent-evidence-%d", i))
			errCh <- err
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	state, err = s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	assertIncidentInventoryMatches(t, s, inv, state)
	if got, want := len(state.Records), 3+workers; got != want {
		t.Fatalf("concurrent incident count=%d want=%d", got, want)
	}

	// A separate scorer loading the same durable file reserves its own memory.
	restoredInventory := budget.NewInventory(8)
	restored := NewScorer(ScorerConfig{BaselineDir: dir, Inventory: restoredInventory})
	restoredState, err := restored.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	assertIncidentInventoryMatches(t, restored, restoredInventory, restoredState)
}

func TestIncidentInventoryCapacityRejectsBeforeDurableAdmission(t *testing.T) {
	inv := budget.NewInventory(8)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", 64<<10); err != nil {
		t.Fatal(err)
	}
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), Inventory: inv})
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "first incident", "evidence-one"); err != nil {
		t.Fatal(err)
	}
	used := inventoryUsed(t, inv, budget.EngineEstimatedBytesResource)
	if err := inv.Acquire(map[string]uint64{budget.EngineEstimatedBytesResource: (64 << 10) - used}); err != nil {
		t.Fatal(err)
	}
	writerCalled := false
	s.checkpointWriter = func(string, []byte) error {
		writerCalled = true
		return nil
	}
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "second incident", "evidence-two"); err == nil {
		t.Fatal("over-budget incident was durably admitted")
	}
	if writerCalled {
		t.Fatal("durable writer ran before shared inventory admission")
	}
	state, err := s.IncidentState()
	if err == nil || len(state.Records) != 0 {
		t.Fatalf("capacity loss did not keep incident state fail-closed: state=%+v err=%v", state, err)
	}
	if s.incidentInventoryEntries != 1 || s.inventoryErr == nil {
		t.Fatalf("capacity loss was not latched: entries=%d inventoryErr=%v", s.incidentInventoryEntries, s.inventoryErr)
	}
}

func TestIncidentInventoryReconcilesSignedReleaseReplacement(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	inv := budget.NewInventory(8)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), Inventory: inv, ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub}})
	incident, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "incident", "evidence")
	if err != nil {
		t.Fatal(err)
	}
	beforeState, err := s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	beforeBytes := s.incidentInventoryBytes
	now := time.Now().UTC()
	release, err := SignIncidentRelease(IncidentRelease{Target: "machine:test", IncidentID: incident.ID, Revision: beforeState.Revision, Signer: "reviewer", Reason: "reviewed recovery", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseLearningIncident(release); err != nil {
		t.Fatal(err)
	}
	afterState, err := s.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	assertIncidentInventoryMatches(t, s, inv, afterState)
	if s.incidentInventoryBytes <= beforeBytes || afterState.Records[0].Release == nil {
		t.Fatalf("release replacement was not reflected in accounted state: bytes %d -> %d", beforeBytes, s.incidentInventoryBytes)
	}
}

func TestIncidentInventoryKeepsConservativeReservationOnDurableFailure(t *testing.T) {
	inv := budget.NewInventory(8)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), Inventory: inv})
	s.checkpointWriter = func(string, []byte) error { return errors.New("ambiguous durable write") }
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "incident", "evidence"); err == nil {
		t.Fatal("injected durable write failure was ignored")
	}
	if s.incidentErr == nil || s.incidentInventoryEntries != 1 || s.incidentInventoryBytes == 0 {
		t.Fatalf("ambiguous persistence did not retain conservative reservation: err=%v entries=%d bytes=%d", s.incidentErr, s.incidentInventoryEntries, s.incidentInventoryBytes)
	}
	if got := inventoryUsed(t, inv, budget.EngineEstimatedBytesResource); got != uint64(s.incidentInventoryBytes) {
		t.Fatalf("ambiguous write reservation mismatch: used=%d local=%d", got, s.incidentInventoryBytes)
	}
}

func TestIncidentInventoryAccountingLossAfterWriteFailsClosed(t *testing.T) {
	inv := budget.NewInventory(8)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), Inventory: inv})
	s.checkpointWriter = func(path string, raw []byte) error {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return err
		}
		// Simulate a broken shared accounting owner between pre-admission and
		// post-write reconciliation. The durable incident must remain visible,
		// while the scorer latches the accounting fault and stops learning.
		if err := inv.Release(budget.EngineEstimatedBytesResource, uint64(s.inventoryBytes)); err != nil {
			return err
		}
		return inv.Release(incidentEntriesResource, s.incidentInventoryEntries)
	}
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "operator", "incident", "evidence"); err == nil {
		t.Fatal("post-write accounting loss was ignored")
	}
	if s.inventoryErr == nil || s.incidentErr == nil || inv.Health().AccountingFault == 0 {
		t.Fatalf("accounting loss was not latched: inventory=%v incident=%v health=%+v", s.inventoryErr, s.incidentErr, inv.Health())
	}
}

func assertIncidentInventoryMatches(t *testing.T, s *Scorer, inv *budget.Inventory, state IncidentState) {
	t.Helper()
	wantBytes, wantEntries, err := incidentStateInventoryUsage(state)
	if err != nil {
		t.Fatal(err)
	}
	if s.incidentInventoryBytes != wantBytes || s.incidentInventoryEntries != wantEntries {
		t.Fatalf("local incident inventory bytes/entries=(%d,%d), want=(%d,%d)", s.incidentInventoryBytes, s.incidentInventoryEntries, wantBytes, wantEntries)
	}
	if used := inventoryUsed(t, inv, budget.EngineEstimatedBytesResource); used < uint64(wantBytes) || s.inventoryBytes != int64(used) {
		t.Fatalf("shared bytes usage=%d local=%d incident charge=%d", used, s.inventoryBytes, wantBytes)
	}
	if used := inventoryUsed(t, inv, incidentEntriesResource); used != wantEntries {
		t.Fatalf("shared incident entry usage=%d want=%d", used, wantEntries)
	}
}

func inventoryUsed(t *testing.T, inv *budget.Inventory, name string) uint64 {
	t.Helper()
	for _, row := range inv.Snapshot() {
		if row.Name == name {
			return row.Used
		}
	}
	t.Fatalf("inventory resource %q is missing", name)
	return 0
}
