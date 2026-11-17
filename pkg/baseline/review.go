package baseline

import (
	"fmt"
	"sort"
	"strings"
)

const (
	minSuccessfulWorkflowExecutions = 3
	minSuccessfulWorkflowWindows    = 2
)

func validateWorkflowList(workflows []string) error {
	if len(workflows) == 0 || len(workflows) > 128 {
		return fmt.Errorf("between 1 and 128 reviewed workflow profile IDs are required")
	}
	seen := make(map[string]struct{}, len(workflows))
	for _, workflow := range workflows {
		if strings.TrimSpace(workflow) == "" || len(workflow) > 4096 || strings.ContainsAny(workflow, "\x00\r\n") {
			return fmt.Errorf("invalid reviewed workflow name")
		}
		if _, exists := seen[workflow]; exists {
			return fmt.Errorf("duplicate reviewed workflow name")
		}
		seen[workflow] = struct{}{}
	}
	return nil
}

func (s *Scorer) validateMeasuredWorkflowsLocked(review Review, workflows []string) error {
	if err := validateWorkflowList(workflows); err != nil {
		return err
	}
	if !s.cfg.RequireAuthenticatedIdentity {
		return nil
	}
	selected := make(map[string]struct{}, len(workflows))
	for _, workflow := range workflows {
		selected[workflow] = struct{}{}
		m := review.WorkflowMeasurements[workflow]
		if m.SuccessfulExecutions < minSuccessfulWorkflowExecutions || m.SuccessfulWindows < minSuccessfulWorkflowWindows {
			return fmt.Errorf("workflow profile %q lacks measured support: need at least %d successful executions across %d clean windows; observed %d executions across %d windows", workflow, minSuccessfulWorkflowExecutions, minSuccessfulWorkflowWindows, m.SuccessfulExecutions, m.SuccessfulWindows)
		}
	}
	// A signed reviewer cannot make a candidate appear adequately exercised by
	// listing only its best-covered workflows. Require a selector for every
	// authenticated workflow profile already present in this candidate. A
	// separately trusted catalog can additionally enumerate required workflows
	// that have not yet been observed.
	for profileID := range review.WorkflowMeasurements {
		if _, ok := selected[profileID]; !ok {
			return fmt.Errorf("review omitted observed workflow profile %q", profileID)
		}
	}
	if err := s.validateWorkflowCatalogCoverageLocked(review); err != nil {
		return err
	}
	return nil
}

// Review is a detached candidate snapshot. Readiness checks minimum measured
// support and, when configured, signed required-workflow catalog coverage.
type Review struct {
	EvidenceHash            string                         `json:"evidence_hash,omitempty"`
	ProposalRevision        uint64                         `json:"proposal_revision"`
	AdmittedProposals       []string                       `json:"admitted_proposals,omitempty"`
	IncidentRevision        uint64                         `json:"incident_revision"`
	Changes                 []PermissionChange             `json:"changes,omitempty"`
	Target                  string                         `json:"target"`
	RequiresSignature       bool                           `json:"requires_signature"`
	Hash                    string                         `json:"hash"`
	Revision                uint64                         `json:"revision"`
	ApprovedHash            string                         `json:"approved_hash,omitempty"`
	ApprovalReceipt         *ApprovalReceipt               `json:"approval_receipt,omitempty"`
	WorkflowCatalogHash     string                         `json:"workflow_catalog_hash,omitempty"`
	WorkflowCatalogRevision uint64                         `json:"workflow_catalog_revision,omitempty"`
	ApprovalBlocked         bool                           `json:"approval_blocked"`
	CapacityBlocked         bool                           `json:"capacity_blocked"`
	FleetRareBlocked        bool                           `json:"fleet_rare_blocked"`
	Ready                   bool                           `json:"ready"`
	Blockers                []string                       `json:"blockers"`
	Binaries                map[string]ApprovedBinary      `json:"binaries"`
	WorkflowMeasurements    map[string]WorkflowMeasurement `json:"workflow_measurements,omitempty"`
}

type WorkflowMeasurement struct {
	Binary               string   `json:"binary"`
	Subject              *Subject `json:"subject,omitempty"`
	SuccessfulExecutions uint64   `json:"successful_executions"`
	SuccessfulWindows    uint64   `json:"successful_windows"`
}

func copySet(in map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for key := range in {
		out[key] = struct{}{}
	}
	return out
}

func (s *Scorer) reviewLocked() Review {
	r := Review{ProposalRevision: s.proposals.Revision, AdmittedProposals: append([]string(nil), s.approvedProposals...), IncidentRevision: s.incidents.Revision, Target: s.cfg.ApprovalTarget, RequiresSignature: s.cfg.RequireSignedApprovals, Revision: s.approvedRevision, ApprovedHash: s.approvedHash, ApprovalReceipt: cloneApprovalReceipt(s.approvalReceipt), ApprovalBlocked: s.approvalBlocked, CapacityBlocked: s.capacityBlocked, FleetRareBlocked: s.fleetRareBlocked, Binaries: map[string]ApprovedBinary{}, WorkflowMeasurements: map[string]WorkflowMeasurement{}, Blockers: []string{}}
	if catalogRevision, catalogHash, err := s.workflowCatalogStateLocked(); err != nil {
		r.Blockers = append(r.Blockers, "required workflow catalog unavailable: "+err.Error())
	} else {
		r.WorkflowCatalogHash = catalogHash
		r.WorkflowCatalogRevision = catalogRevision
	}
	if stamp, err := s.currentEvidenceHash(); err != nil {
		r.Blockers = append(r.Blockers, "required evidence unavailable")
	} else {
		r.EvidenceHash = stamp
	}
	if s.proposalErr != nil {
		r.Blockers = append(r.Blockers, s.proposalErr.Error())
	}
	if s.incidentErr != nil {
		r.Blockers = append(r.Blockers, s.incidentErr.Error())
	}
	if s.cfg.ExternalHealth != nil {
		if err := s.cfg.ExternalHealth(); err != nil {
			r.Blockers = append(r.Blockers, "external resource health degraded: "+err.Error())
		}
	}
	for _, incident := range s.incidents.Records {
		if incident.ReleasedAt.IsZero() {
			r.Blockers = append(r.Blockers, "active learning incident: "+incident.ID)
		}
	}
	for key, b := range s.baselines {
		if s.cfg.RequireAuthenticatedIdentity && !AuthenticatedSubject(b.subject) {
			r.Blockers = append(r.Blockers, "authenticated workload intent required: "+key)
		}
		r.Binaries[key] = ApprovedBinary{ObservedSHAs: copySet(b.artifactSHAs), Binary: b.binary, Subject: cloneSubject(b.subject), FirstSeen: b.firstSeen, LastSeen: b.lastSeen, Endpoints: copySet(b.endpoints), Children: copySet(b.children), FileWrites: copySet(b.fileWrites), Syscalls: copySet(b.syscalls), TotalEvents: b.totalEvents, TotalWindows: b.totalWindows, SuccessfulWorkflowExecutions: b.successfulWorkflowExecutions, SuccessfulWorkflowWindows: b.successfulWorkflowWindows}
		if b.subject != nil && b.subject.Workflow != "" {
			if b.totalWindows < 0 || b.successfulWorkflowExecutions > b.totalEvents || b.successfulWorkflowWindows > uint64(b.totalWindows) {
				r.Blockers = append(r.Blockers, "workflow coverage exceeds profile evidence: "+key)
			}
			r.WorkflowMeasurements[key] = WorkflowMeasurement{Binary: b.binary, Subject: cloneSubject(b.subject), SuccessfulExecutions: b.successfulWorkflowExecutions, SuccessfulWindows: b.successfulWorkflowWindows}
			if s.cfg.RequireAuthenticatedIdentity && (b.successfulWorkflowExecutions < minSuccessfulWorkflowExecutions || b.successfulWorkflowWindows < minSuccessfulWorkflowWindows) {
				r.Blockers = append(r.Blockers, fmt.Sprintf("workflow profile %q lacks measured support: need at least %d successful executions across %d clean windows; observed %d executions across %d windows", key, minSuccessfulWorkflowExecutions, minSuccessfulWorkflowWindows, b.successfulWorkflowExecutions, b.successfulWorkflowWindows))
			}
		}
		if b.incomplete {
			r.Blockers = append(r.Blockers, "incomplete historical evidence: "+key)
		}
		if b.lastSeen.Sub(b.firstSeen).Hours() < float64(s.cfg.WarmupHours) {
			r.Blockers = append(r.Blockers, "insufficient warmup: "+key)
		}
	}
	if len(r.Binaries) == 0 {
		r.Blockers = append(r.Blockers, "no observations")
	}
	if err := s.validateWorkflowCatalogCoverageLocked(r); err != nil {
		r.Blockers = append(r.Blockers, "workflow catalog coverage: "+err.Error())
	}
	if s.cfg.RequireSignedApprovals {
		if s.cfg.ApprovalTarget == "" {
			r.Blockers = append(r.Blockers, "approval target unavailable")
		}
		if len(s.cfg.ApprovalKeys) == 0 {
			r.Blockers = append(r.Blockers, "no trusted approval keys")
		}
	}
	if s.evidenceBlocked {
		r.Blockers = append(r.Blockers, "incomplete observed evidence")
	}
	if s.capacityBlocked {
		r.Blockers = append(r.Blockers, "scorer capacity exceeded; candidate evidence is incomplete")
	}
	if s.fleetRareBlocked {
		r.Blockers = append(r.Blockers, "fleet-rare enrichment capacity exceeded; review confidence is incomplete")
	}
	if s.approvalBlocked {
		r.Blockers = append(r.Blockers, "approval state invalid")
	}
	hash, err := profileHash(ApprovedProfile{EvidenceHash: r.EvidenceHash, ProposalRevision: s.proposals.Revision, AdmittedProposals: r.AdmittedProposals, IncidentRevision: s.incidents.Revision, WorkflowCatalogHash: r.WorkflowCatalogHash, WorkflowCatalogRevision: r.WorkflowCatalogRevision, Version: 1, Revision: s.approvedRevision + 1, PreviousHash: s.approvedHash, Binaries: r.Binaries})
	if err != nil {
		r.Blockers = append(r.Blockers, "cannot hash candidate")
	} else {
		r.Hash = hash
	}
	s.qualifyNegativeReview(&r)
	sort.Strings(r.Blockers)
	r.Ready = len(r.Blockers) == 0
	return r
}

func (s *Scorer) Review() Review {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reviewLocked()
}

// SealReviewed compares and commits under the scoring lock, rejecting a stale
// review. The local control plane separately checks live sensor health. Named
// workflows are a human review attestation, not an inferred coverage proof.
func (s *Scorer) SealReviewed(actor, reason, expectedHash string, workflows []string) error {
	return s.sealReviewed(actor, reason, expectedHash, workflows, nil)
}

// SealReviewedWithRemoteAnchor seals a reviewed candidate with an exact
// remote chain-mirror receipt observed by the caller.
func (s *Scorer) SealReviewedWithRemoteAnchor(actor, reason, expectedHash string, workflows []string, anchor *RemoteApprovalAnchor) error {
	return s.sealReviewed(actor, reason, expectedHash, workflows, anchor)
}

func (s *Scorer) sealReviewed(actor, reason, expectedHash string, workflows []string, anchor *RemoteApprovalAnchor) error {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || expectedHash == "" {
		return fmt.Errorf("actor, reason and reviewed hash are required")
	}
	if err := validateWorkflowList(workflows); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RequireRemoteApprovalAnchor {
		if err := validateRemoteApprovalAnchor(anchor, true); err != nil {
			return fmt.Errorf("remote approval anchor required: %w", err)
		}
	}
	review, err := s.validateReviewedLocked(actor, expectedHash, workflows)
	if err != nil {
		return err
	}
	old := s.approvedWorkflows
	oldAnchor := s.sealingRemoteAnchor
	s.sealingRemoteAnchor = cloneRemoteApprovalAnchor(anchor)
	defer func() { s.sealingRemoteAnchor = oldAnchor }()
	oldEvidence, oldSet := s.reviewEvidenceHash, s.reviewEvidenceSet
	s.reviewEvidenceSet = true
	s.reviewEvidenceHash = review.EvidenceHash
	defer func() { s.reviewEvidenceHash, s.reviewEvidenceSet = oldEvidence, oldSet }()
	s.approvedWorkflows = append([]string(nil), workflows...)
	if err := s.saveApprovedLocked(actor, reason); err != nil {
		s.approvedWorkflows = old
		return err
	}
	return nil
}

// ValidateReviewed performs the reviewed-seal checks without persisting an
// approval. SealReviewed rechecks them after any remote receipt wait.
func (s *Scorer) ValidateReviewed(actor, reason, expectedHash string, workflows []string) error {
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || expectedHash == "" {
		return fmt.Errorf("actor, reason and reviewed hash are required")
	}
	if err := validateWorkflowList(workflows); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, err := s.validateReviewedLocked(actor, expectedHash, workflows)
	return err
}

func (s *Scorer) validateReviewedLocked(actor, expectedHash string, workflows []string) (Review, error) {
	if strings.TrimSpace(actor) == "" {
		return Review{}, fmt.Errorf("actor is required")
	}
	if s.cfg.RequireSignedApprovals {
		return Review{}, fmt.Errorf("signed approval required")
	}
	review := s.reviewLocked()
	if !review.Ready {
		return Review{}, fmt.Errorf("candidate not ready: %s", strings.Join(review.Blockers, "; "))
	}
	if err := s.validateMeasuredWorkflowsLocked(review, workflows); err != nil {
		return Review{}, err
	}
	if review.Hash != expectedHash {
		return Review{}, fmt.Errorf("candidate changed since review; review again")
	}
	return review, nil
}
