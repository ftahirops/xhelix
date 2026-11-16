package baseline

import (
	"fmt"
	"sort"
	"strings"
)

// Review is a detached candidate snapshot. Readiness only establishes minimum
// observation support, not clean training or complete business-workflow coverage.
type Review struct {
	EvidenceHash      string                    `json:"evidence_hash,omitempty"`
	ProposalRevision  uint64                    `json:"proposal_revision"`
	AdmittedProposals []string                  `json:"admitted_proposals,omitempty"`
	IncidentRevision  uint64                    `json:"incident_revision"`
	Changes           []PermissionChange        `json:"changes,omitempty"`
	Target            string                    `json:"target"`
	RequiresSignature bool                      `json:"requires_signature"`
	Hash              string                    `json:"hash"`
	Revision          uint64                    `json:"revision"`
	ApprovedHash      string                    `json:"approved_hash,omitempty"`
	ApprovalBlocked   bool                      `json:"approval_blocked"`
	CapacityBlocked   bool                      `json:"capacity_blocked"`
	FleetRareBlocked  bool                      `json:"fleet_rare_blocked"`
	Ready             bool                      `json:"ready"`
	Blockers          []string                  `json:"blockers"`
	Binaries          map[string]ApprovedBinary `json:"binaries"`
}

func copySet(in map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for key := range in {
		out[key] = struct{}{}
	}
	return out
}

func (s *Scorer) reviewLocked() Review {
	r := Review{ProposalRevision: s.proposals.Revision, AdmittedProposals: append([]string(nil), s.approvedProposals...), IncidentRevision: s.incidents.Revision, Target: s.cfg.ApprovalTarget, RequiresSignature: s.cfg.RequireSignedApprovals, Revision: s.approvedRevision, ApprovedHash: s.approvedHash, ApprovalBlocked: s.approvalBlocked, CapacityBlocked: s.capacityBlocked, FleetRareBlocked: s.fleetRareBlocked, Binaries: map[string]ApprovedBinary{}, Blockers: []string{}}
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
		r.Binaries[key] = ApprovedBinary{ObservedSHAs: copySet(b.artifactSHAs), Binary: b.binary, Subject: cloneSubject(b.subject), FirstSeen: b.firstSeen, LastSeen: b.lastSeen, Endpoints: copySet(b.endpoints), Children: copySet(b.children), FileWrites: copySet(b.fileWrites), Syscalls: copySet(b.syscalls), TotalEvents: b.totalEvents, TotalWindows: b.totalWindows}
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
	hash, err := profileHash(ApprovedProfile{EvidenceHash: r.EvidenceHash, ProposalRevision: s.proposals.Revision, AdmittedProposals: r.AdmittedProposals, IncidentRevision: s.incidents.Revision, Version: 1, Revision: s.approvedRevision + 1, PreviousHash: s.approvedHash, Binaries: r.Binaries})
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
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || expectedHash == "" {
		return fmt.Errorf("actor, reason and reviewed hash are required")
	}
	if len(workflows) == 0 {
		return fmt.Errorf("explicit reviewed workflow coverage is required")
	}
	for _, workflow := range workflows {
		if strings.TrimSpace(workflow) == "" {
			return fmt.Errorf("empty workflow coverage")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RequireSignedApprovals {
		return fmt.Errorf("signed approval required")
	}
	review := s.reviewLocked()
	if !review.Ready {
		return fmt.Errorf("candidate not ready: %s", strings.Join(review.Blockers, "; "))
	}
	if review.Hash != expectedHash {
		return fmt.Errorf("candidate changed since review; review again")
	}
	old := s.approvedWorkflows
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
