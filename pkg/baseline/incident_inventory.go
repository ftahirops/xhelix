package baseline

import (
	"encoding/json"
	"fmt"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	incidentEntriesResource = "baseline.incidents.entries"
	incidentEntriesLimit    = uint64(maxLearningIncidents * (1 + maxDetectedEvidence + 1))
)

// incidentStateInventoryUsage accounts the serialized representation plus
// conservative per-record, evidence-index, and optional-release overhead.
// Entry units include records and retained evidence IDs.
func incidentStateInventoryUsage(state IncidentState) (int64, uint64, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return 0, 0, fmt.Errorf("estimate incident state: %w", err)
	}
	bytes := int64(len(raw))
	entries := uint64(0)
	for _, record := range state.Records {
		bytes += 256 // struct, slice, and allocator overhead per retained record
		entries++
		for _, evidenceID := range record.EvidenceIDs {
			bytes += 32 + int64(len(evidenceID)) // slice slot and separately retained string
			entries++
		}
		if record.Release != nil {
			bytes += 128 // release object and pointed-to metadata
			entries++
		}
	}
	return bytes, entries, nil
}

func (s *Scorer) reserveIncidentInventoryLocked(bytes int64, entries uint64) error {
	if s.inventory == nil {
		return nil
	}
	if s.inventoryErr != nil {
		return fmt.Errorf("incident inventory fail-closed: %w", s.inventoryErr)
	}
	nextBytes := s.inventoryBytes + (bytes - s.incidentInventoryBytes)
	nextEntries := int64(entries)
	if nextBytes < 0 || nextEntries < 0 {
		s.inventoryErr = fmt.Errorf("incident inventory accounting underflow")
		return s.inventoryErr
	}
	oldAmounts := incidentInventoryAmounts(s.inventoryBytes, s.incidentInventoryEntries)
	newAmounts := incidentInventoryAmounts(nextBytes, uint64(nextEntries))
	if len(oldAmounts)+len(newAmounts) > 0 {
		if err := s.inventory.Adjust(oldAmounts, newAmounts); err != nil {
			s.inventoryErr = fmt.Errorf("incident shared inventory admission failed: %w", err)
			s.evidenceBlocked = true
			s.capacityBlocked = true
			s.capacityRevision++
			return s.inventoryErr
		}
	}
	s.inventoryBytes = nextBytes
	s.incidentInventoryEntries = uint64(nextEntries)
	s.incidentInventoryBytes = bytes
	return nil
}

func incidentInventoryAmounts(bytes int64, entries uint64) map[string]uint64 {
	amounts := make(map[string]uint64, 2)
	if bytes > 0 {
		amounts[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if entries > 0 {
		amounts[incidentEntriesResource] = entries
	}
	return amounts
}

func (s *Scorer) accountIncidentStateLocked(state IncidentState) error {
	bytes, entries, err := incidentStateInventoryUsage(state)
	if err != nil {
		return err
	}
	return s.reserveIncidentInventoryLocked(bytes, entries)
}
