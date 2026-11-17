package baseline

import "fmt"

// PermissionChange modifies only the reviewed anomaly envelope. It does not
// grant kernel, database or credential access; those controls keep their own
// independent invariants. Every change is covered by the candidate signature.
type PermissionChange struct {
	Binary    string `json:"binary"`
	Class     string `json:"class"`
	Value     string `json:"value"`
	Operation string `json:"operation"` // allow or remove
}

func validateChanges(changes []PermissionChange) error {
	if len(changes) > 256 {
		return fmt.Errorf("at most 256 changes per review")
	}
	seen := map[string]bool{}
	for _, change := range changes {
		if change.Binary == "" || change.Value == "" || len(change.Binary) > 4096 || len(change.Value) > 4096 {
			return fmt.Errorf("invalid change identity")
		}
		if change.Operation != "allow" && change.Operation != "remove" {
			return fmt.Errorf("change operation must be allow or remove")
		}
		switch change.Class {
		case "endpoint", "child", "file_write", "syscall":
		default:
			return fmt.Errorf("unknown change class %q", change.Class)
		}
		// Struct keys avoid ambiguous concatenation of user-controlled strings.
		key := fmt.Sprintf("%q/%q/%q", change.Binary, change.Class, change.Value)
		if seen[key] {
			return fmt.Errorf("duplicate or conflicting permission change")
		}
		seen[key] = true
	}
	return nil
}

func (s *Scorer) reviewChangesLocked(changes []PermissionChange) (Review, error) {
	return s.reviewAdmissionsLocked(changes, nil)
}

func (s *Scorer) reviewAdmissionsLocked(changes []PermissionChange, ids []string) (Review, error) {
	if err := validateChanges(changes); err != nil {
		return Review{}, err
	}
	r := s.reviewLocked()
	r.Changes = append([]PermissionChange(nil), changes...)
	if err := s.addProposalsToReviewLocked(&r, ids); err != nil {
		return Review{}, err
	}
	if len(r.Binaries) > 0 {
		kept := r.Blockers[:0]
		for _, b := range r.Blockers {
			if b != "no observations" {
				kept = append(kept, b)
			}
		}
		r.Blockers = kept
	}
	r.Ready = len(r.Blockers) == 0
	for _, change := range changes {
		b, ok := r.Binaries[change.Binary]
		if !ok {
			return Review{}, fmt.Errorf("unknown profile %q; record and review the workload first", change.Binary)
		}
		var values map[string]struct{}
		switch change.Class {
		case "endpoint":
			values = b.Endpoints
		case "child":
			values = b.Children
		case "file_write":
			values = b.FileWrites
		case "syscall":
			values = b.Syscalls
		}
		_, exists := values[change.Value]
		if change.Operation == "allow" {
			if exists {
				return Review{}, fmt.Errorf("permission already present")
			}
			values[change.Value] = struct{}{}
		} else {
			if !exists {
				return Review{}, fmt.Errorf("permission not present")
			}
			delete(values, change.Value)
		}
		r.Binaries[change.Binary] = b
	}
	s.qualifyNegativeReview(&r)
	hash, err := profileHash(ApprovedProfile{EvidenceHash: r.EvidenceHash, ProposalRevision: s.proposals.Revision, AdmittedProposals: r.AdmittedProposals, IncidentRevision: s.incidents.Revision, WorkflowCatalogHash: r.WorkflowCatalogHash, WorkflowCatalogRevision: r.WorkflowCatalogRevision, Version: 1, Revision: s.approvedRevision + 1, PreviousHash: s.approvedHash, Binaries: r.Binaries})
	if err != nil {
		return Review{}, err
	}
	r.Hash = hash
	return r, nil
}

func (s *Scorer) ReviewChanges(changes []PermissionChange) (Review, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reviewChangesLocked(changes)
}

func (s *Scorer) commitReviewLocked(r Review, actor, reason string) error {
	oldEvidence, oldSet := s.reviewEvidenceHash, s.reviewEvidenceSet
	s.reviewEvidenceSet = true
	s.reviewEvidenceHash = r.EvidenceHash
	defer func() { s.reviewEvidenceHash, s.reviewEvidenceSet = oldEvidence, oldSet }()
	old := s.baselines
	oldStateEntries := s.stateEntries
	oldWorkflowHourEntries := s.workflowHourEntries
	oldProposals := s.approvedProposals
	s.approvedProposals = append([]string(nil), r.AdmittedProposals...)
	next := make(map[string]*binaryBaseline, len(r.Binaries))
	for key, b := range r.Binaries {
		next[key] = &binaryBaseline{artifactSHAs: copySet(b.ObservedSHAs), binary: b.Binary, subject: cloneSubject(b.Subject), firstSeen: b.FirstSeen, lastSeen: b.LastSeen, endpoints: b.Endpoints, children: b.Children, fileWrites: b.FileWrites, syscalls: b.Syscalls, totalEvents: b.TotalEvents, totalWindows: b.TotalWindows, successfulWorkflowExecutions: b.SuccessfulWorkflowExecutions, successfulWorkflowWindows: b.SuccessfulWorkflowWindows}
	}
	stateEntries, err := scorerStateEntries(next, s.cfg)
	if err != nil {
		s.approvedProposals = oldProposals
		return fmt.Errorf("candidate scorer state exceeds capacity: %w", err)
	}
	oldRepeats := s.repeats
	if err := s.replaceScorerInventoryLocked(next, map[string]map[string]int{}, s.fleetRare); err != nil {
		s.approvedProposals = oldProposals
		return fmt.Errorf("candidate scorer state exceeds shared inventory: %w", err)
	}
	s.baselines = next
	s.workflowHourEntries = 0
	s.stateEntries = stateEntries
	if err := s.saveApprovedLocked(actor, reason); err != nil {
		if restoreErr := s.replaceScorerInventoryLocked(old, oldRepeats, s.fleetRare); restoreErr != nil {
			s.inventoryErr = fmt.Errorf("restore scorer inventory after rejected review: %w", restoreErr)
		}
		s.baselines = old
		s.workflowHourEntries = oldWorkflowHourEntries
		s.stateEntries = oldStateEntries
		s.approvedProposals = oldProposals
		return err
	}
	s.repeats = map[string]map[string]int{}
	s.repeatEntries = 0
	return nil
}

func (s *Scorer) ReviewAdmissions(changes []PermissionChange, proposalIDs []string) (Review, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reviewAdmissionsLocked(changes, proposalIDs)
}
