package baseline

import (
	"errors"
	"fmt"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	scorerEntriesResource = "baseline.scorer.entries"
	scorerEntriesLimit    = uint64(maxScorerMaxProfiles*2 + maxScorerMaxStateEntries + maxScorerMaxRepeatEntries + maxScorerMaxFleetRareEntries + maxPostApprovalWorkflowHours)
	profileBaseBytes      = int64(336)
	stateEntryBaseBytes   = int64(80)
)

func (s *Scorer) initScorerInventory() error {
	if s.inventory == nil {
		return nil
	}
	if err := ensureScorerInventoryCeiling(s.inventory, budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return err
	}
	if err := ensureScorerInventoryCeiling(s.inventory, scorerEntriesResource, "entries", scorerEntriesLimit); err != nil {
		return err
	}
	return ensureScorerInventoryCeiling(s.inventory, incidentEntriesResource, "entries", incidentEntriesLimit)
}

func ensureScorerInventoryCeiling(i *budget.Inventory, name, unit string, limit uint64) error {
	if err := i.RegisterCeiling(name, unit, limit); err != nil {
		return fmt.Errorf("register scorer inventory ceiling %q: %w", name, err)
	}
	return nil
}

func scorerInventoryAmounts(bytes int64, entries uint64) map[string]uint64 {
	a := make(map[string]uint64, 2)
	if bytes > 0 {
		a[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if entries > 0 {
		a[scorerEntriesResource] = entries
	}
	return a
}

func (s *Scorer) adjustScorerInventoryLocked(byteDelta int64, entryDelta int64) error {
	if s.inventoryErr != nil {
		return fmt.Errorf("scorer inventory fail-closed: %w", s.inventoryErr)
	}
	if s.inventory == nil {
		return nil
	}
	nextBytes := s.inventoryBytes + byteDelta
	if nextBytes < 0 {
		s.inventoryErr = errors.New("scorer inventory byte accounting underflow")
		return s.inventoryErr
	}
	nextEntries := int64(s.inventoryEntries) + entryDelta
	if nextEntries < 0 {
		s.inventoryErr = errors.New("scorer inventory entry accounting underflow")
		return s.inventoryErr
	}
	oldAmounts := scorerInventoryAmounts(s.inventoryBytes, s.inventoryEntries)
	newAmounts := scorerInventoryAmounts(nextBytes, uint64(nextEntries))
	if len(oldAmounts)+len(newAmounts) > 0 {
		if err := s.inventory.Adjust(oldAmounts, newAmounts); err != nil {
			s.inventoryErr = fmt.Errorf("scorer shared inventory admission failed: %w", err)
			s.evidenceBlocked = true
			s.capacityBlocked = true
			s.capacityRevision++
			return s.inventoryErr
		}
	}
	s.inventoryBytes, s.inventoryEntries = nextBytes, uint64(nextEntries)
	return nil
}

func scorerProfileCost(key string, b *binaryBaseline) int64 {
	n := profileBaseBytes + int64(len(key))
	if b != nil && b.subject != nil {
		fields := []string{b.subject.Application, b.subject.Organization, b.subject.Tenant, b.subject.Version, b.subject.Role, b.subject.BindingRole, b.subject.Phase, b.subject.Workflow, b.subject.Module, b.subject.IdentitySource, b.subject.Fidelity, b.subject.AttributionConfidence}
		for _, field := range fields {
			n += int64(len(field))
		}
	}
	return n
}

func scorerStateUsage(baselines map[string]*binaryBaseline, repeats map[string]map[string]int, fleet map[string]map[string]struct{}) (int64, uint64) {
	var bytes int64
	var entries uint64
	for key, b := range baselines {
		bytes += scorerProfileCost(key, b)
		entries++
		for _, set := range []map[string]struct{}{b.artifactSHAs, b.endpoints, b.children, b.fileWrites, b.syscalls} {
			for value := range set {
				bytes += stateEntryBaseBytes + int64(len(value))
				entries++
			}
		}
		for range b.workflowHours {
			bytes += stateEntryBaseBytes
			entries++
		}
	}
	for binary, set := range repeats {
		for key := range set {
			bytes += stateEntryBaseBytes + int64(len(binary)+len(key))
			entries++
		}
	}
	for binary, set := range fleet {
		if len(set) == 0 {
			continue
		}
		bytes += profileBaseBytes + int64(len(binary))
		entries++
		for value := range set {
			bytes += stateEntryBaseBytes + int64(len(value))
			entries++
		}
	}
	return bytes, entries
}

// replaceScorerInventoryLocked admits a complete candidate snapshot before
// the caller swaps it into live state.
func (s *Scorer) replaceScorerInventoryLocked(baselines map[string]*binaryBaseline, repeats map[string]map[string]int, fleet map[string]map[string]struct{}) error {
	if s.inventory == nil {
		return nil
	}
	bytes, entries := scorerStateUsage(s.baselines, s.repeats, s.fleetRare)
	nextBytes, nextEntries := scorerStateUsage(baselines, repeats, fleet)
	return s.adjustScorerInventoryLocked(nextBytes-bytes, int64(nextEntries)-int64(entries))
}
