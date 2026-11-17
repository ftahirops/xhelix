package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ApprovedProfile is an explicitly reviewed envelope, stored independently of
// rolling observation files. Hashes detect accidental corruption, not a
// malicious writer with access to this file. Signed authorization belongs at
// the control API boundary.
type ApprovedProfile struct {
	EvidenceHash            string                    `json:"evidence_hash,omitempty"`
	ProposalRevision        uint64                    `json:"proposal_revision,omitempty"`
	AdmittedProposals       []string                  `json:"admitted_proposals,omitempty"`
	IncidentRevision        uint64                    `json:"incident_revision,omitempty"`
	Authorization           *Authorization            `json:"authorization,omitempty"`
	Receipt                 *ApprovalReceipt          `json:"approval_receipt,omitempty"`
	WorkflowCatalogHash     string                    `json:"workflow_catalog_hash,omitempty"`
	WorkflowCatalogRevision uint64                    `json:"workflow_catalog_revision,omitempty"`
	Version                 int                       `json:"version"`
	Revision                uint64                    `json:"revision"`
	PreviousHash            string                    `json:"previous_hash,omitempty"`
	Actor                   string                    `json:"actor"`
	Reason                  string                    `json:"reason"`
	ApprovedAt              time.Time                 `json:"approved_at"`
	Binaries                map[string]ApprovedBinary `json:"binaries"`
	Hash                    string                    `json:"hash"`
	Workflows               []string                  `json:"reviewed_workflows,omitempty"`
}

// ApprovalReceipt is the durable, locally verifiable record of a profile
// transition. It is stored in the same atomic checkpoint as the approved
// permissions. Its hash is not a signature or a remote tamper anchor.
type ApprovalReceipt struct {
	Version                int                   `json:"version"`
	CandidateHash          string                `json:"candidate_hash"`
	Revision               uint64                `json:"revision"`
	PreviousHash           string                `json:"previous_hash,omitempty"`
	Actor                  string                `json:"actor"`
	Reason                 string                `json:"reason"`
	ApprovedAt             time.Time             `json:"approved_at"`
	Workflows              []string              `json:"workflows,omitempty"`
	AuthorizationSignature string                `json:"authorization_signature_sha256,omitempty"`
	RemoteApprovalAnchor   *RemoteApprovalAnchor `json:"remote_approval_anchor,omitempty"`
	Hash                   string                `json:"hash"`
}

// RemoteApprovalAnchor records the exact chain-mirror receipt that was
// observed before an approval was sealed. It is covered by ApprovalReceipt.Hash.
type RemoteApprovalAnchor struct {
	Version     int       `json:"version"`
	HostID      string    `json:"host_id"`
	Sequence    uint64    `json:"sequence"`
	TailHashHex string    `json:"tail_hash_hex"`
	StoredAt    time.Time `json:"stored_at"`
	WarningGap  uint64    `json:"warning_gap,omitempty"`
}

func validateRemoteApprovalAnchor(a *RemoteApprovalAnchor, requireGapFree bool) error {
	if a == nil || a.Version != 1 || strings.TrimSpace(a.HostID) == "" || a.HostID != strings.TrimSpace(a.HostID) || len(a.HostID) > 256 || strings.ContainsAny(a.HostID, "\x00\r\n") || a.Sequence == 0 || !validApprovalAnchorHash(a.TailHashHex) || a.StoredAt.IsZero() || (requireGapFree && a.WarningGap != 0) {
		return fmt.Errorf("invalid remote approval anchor")
	}
	return nil
}

func validApprovalAnchorHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func cloneApprovalReceipt(r *ApprovalReceipt) *ApprovalReceipt {
	if r == nil {
		return nil
	}
	out := *r
	out.Workflows = append([]string(nil), r.Workflows...)
	if r.RemoteApprovalAnchor != nil {
		anchor := *r.RemoteApprovalAnchor
		out.RemoteApprovalAnchor = &anchor
	}
	return &out
}

func approvalReceiptHash(r ApprovalReceipt) (string, error) {
	r.Hash = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("xhelix.behavior.receipt.v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

func authorizationSignatureHash(a *Authorization) string {
	if a == nil || a.Signature == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(a.Signature))
	return hex.EncodeToString(sum[:])
}

type ApprovedBinary struct {
	ObservedSHAs                 map[string]struct{} `json:"observed_shas,omitempty"`
	Binary                       string              `json:"binary,omitempty"`
	Subject                      *Subject            `json:"subject,omitempty"`
	FirstSeen                    time.Time           `json:"first_seen"`
	LastSeen                     time.Time           `json:"last_seen"`
	Endpoints                    map[string]struct{} `json:"endpoints"`
	Children                     map[string]struct{} `json:"children"`
	FileWrites                   map[string]struct{} `json:"file_writes"`
	Syscalls                     map[string]struct{} `json:"syscalls"`
	TotalEvents                  uint64              `json:"total_events"`
	TotalWindows                 int                 `json:"total_windows"`
	SuccessfulWorkflowExecutions uint64              `json:"successful_workflow_executions,omitempty"`
	SuccessfulWorkflowWindows    uint64              `json:"successful_workflow_windows,omitempty"`
}

func profileHash(p ApprovedProfile) (string, error) {
	p.Hash = ""
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (s *Scorer) approvedPath() string {
	if s.cfg.BaselineDir == "" {
		return ""
	}
	return filepath.Join(s.cfg.BaselineDir, "approved-profile.json")
}

// SealApproved requires explicit caller review, actor and reason. It does not
// auto-promote a profile based on elapsed time or a quiet period.
func (s *Scorer) SealApproved(actor, reason string) error {
	if actor == "" || reason == "" {
		return fmt.Errorf("approval requires actor and reason")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RequireAuthenticatedIdentity {
		return fmt.Errorf("authenticated workloads require signed measured-workflow approval")
	}
	if s.cfg.RequireSignedApprovals {
		return fmt.Errorf("signed approval required")
	}
	if s.evidenceBlocked {
		return fmt.Errorf("incomplete evidence cannot be approved")
	}
	for _, b := range s.baselines {
		if b.incomplete {
			return fmt.Errorf("incomplete history cannot be approved")
		}
	}
	if len(s.baselines) == 0 {
		return fmt.Errorf("cannot approve an empty baseline")
	}
	return s.saveApprovedLocked(actor, reason)
}

func (s *Scorer) saveApprovedLocked(actor, reason string) error {
	if s.cfg.RequireRemoteApprovalAnchor {
		if err := validateRemoteApprovalAnchor(s.sealingRemoteAnchor, true); err != nil {
			return fmt.Errorf("remote approval anchor required: %w", err)
		}
	} else if s.sealingRemoteAnchor != nil {
		if err := validateRemoteApprovalAnchor(s.sealingRemoteAnchor, false); err != nil {
			return err
		}
	}
	if s.cfg.RequireWorkflowCatalog {
		review := s.reviewLocked()
		if !review.Ready {
			return fmt.Errorf("candidate not ready: %s", strings.Join(review.Blockers, "; "))
		}
	}
	if s.cfg.RequireAuthenticatedIdentity {
		for _, b := range s.baselines {
			if !AuthenticatedSubject(b.subject) {
				return fmt.Errorf("authenticated workload intent required")
			}
		}
	}
	if s.proposalErr != nil {
		return s.proposalErr
	}
	if s.incidentErr != nil {
		return s.incidentErr
	}
	for _, r := range s.incidents.Records {
		if r.ReleasedAt.IsZero() {
			return fmt.Errorf("active incident prevents approval")
		}
	}
	path := s.approvedPath()
	if path == "" {
		return fmt.Errorf("approved profile requires a persistent baseline directory")
	}
	catalogRevision, catalogHash, err := s.workflowCatalogStateLocked()
	if err != nil {
		return err
	}
	p := ApprovedProfile{ProposalRevision: s.proposals.Revision, AdmittedProposals: append([]string(nil), s.approvedProposals...), IncidentRevision: s.incidents.Revision, WorkflowCatalogHash: catalogHash, WorkflowCatalogRevision: catalogRevision, Version: 2, Revision: s.approvedRevision + 1, PreviousHash: s.approvedHash, Actor: actor, Reason: reason, ApprovedAt: time.Now().UTC(), Binaries: map[string]ApprovedBinary{}}
	stamp, err := s.currentEvidenceHash()
	if err != nil {
		return fmt.Errorf("required evidence unavailable")
	}
	if s.reviewEvidenceSet && stamp != s.reviewEvidenceHash {
		return fmt.Errorf("required evidence changed before approval persistence")
	}
	p.EvidenceHash = stamp
	p.Workflows = append([]string(nil), s.approvedWorkflows...)
	p.Authorization = s.authorization
	for key, b := range s.baselines {
		if b.incomplete {
			return fmt.Errorf("incomplete artifact evidence prevents approval")
		}
		p.Binaries[key] = ApprovedBinary{ObservedSHAs: copySet(b.artifactSHAs), Binary: b.binary, Subject: cloneSubject(b.subject), FirstSeen: b.firstSeen, LastSeen: b.lastSeen, Endpoints: b.endpoints, Children: b.children, FileWrites: b.fileWrites, Syscalls: b.syscalls, TotalEvents: b.totalEvents, TotalWindows: b.totalWindows, SuccessfulWorkflowExecutions: b.successfulWorkflowExecutions, SuccessfulWorkflowWindows: b.successfulWorkflowWindows}
	}
	for _, b := range p.Binaries {
		if err := s.binaryNegativeAllowed(b); err != nil {
			return fmt.Errorf("negative intelligence rejected approval")
		}
	}
	candidateHash, err := profileHash(ApprovedProfile{EvidenceHash: p.EvidenceHash, ProposalRevision: p.ProposalRevision, AdmittedProposals: p.AdmittedProposals, IncidentRevision: p.IncidentRevision, WorkflowCatalogHash: p.WorkflowCatalogHash, WorkflowCatalogRevision: p.WorkflowCatalogRevision, Version: 1, Revision: p.Revision, PreviousHash: p.PreviousHash, Binaries: p.Binaries})
	if err != nil {
		return err
	}
	p.Receipt = &ApprovalReceipt{Version: 1, CandidateHash: candidateHash, Revision: p.Revision, PreviousHash: p.PreviousHash, Actor: actor, Reason: reason, ApprovedAt: p.ApprovedAt, Workflows: append([]string(nil), p.Workflows...), AuthorizationSignature: authorizationSignatureHash(p.Authorization), RemoteApprovalAnchor: cloneRemoteApprovalAnchor(s.sealingRemoteAnchor)}
	p.Receipt.Hash, err = approvalReceiptHash(*p.Receipt)
	if err != nil {
		return err
	}
	hash, err := profileHash(p)
	if err != nil {
		return err
	}
	p.Hash = hash
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := s.replaceCheckpoint(path, raw); err != nil {
		if errors.Is(err, ErrCheckpointAmbiguous) {
			s.approvalBlocked = true
		}
		return err
	}
	s.approvedRevision, s.approvedHash = p.Revision, p.Hash
	s.approvedAt = p.ApprovedAt
	s.approvalReceipt = p.Receipt
	s.approvedWorkflowCatalogRevision, s.approvedWorkflowCatalogHash = p.WorkflowCatalogRevision, p.WorkflowCatalogHash
	return nil
}

// loadApprovedLocked returns false only when no explicit approval exists.
// Invalid state fails closed and must not fall back to learning from history.
func (s *Scorer) loadApprovedLocked() (bool, error) {
	path := s.approvedPath()
	const maxProfileBytes = 32 << 20
	if path == "" {
		if s.approvedRevision != 0 {
			return false, fmt.Errorf("approved profile disappeared")
		}
		return false, nil
	}
	f, err := openEvidenceFile(s.cfg.BaselineDir, filepath.Base(path), maxProfileBytes)
	if os.IsNotExist(err) {
		if s.approvedRevision != 0 {
			return false, fmt.Errorf("approved profile disappeared")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() > maxProfileBytes {
		return false, fmt.Errorf("approved profile exceeds size limit")
	}
	var p ApprovedProfile
	dec := json.NewDecoder(io.LimitReader(f, maxProfileBytes+1))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&p); err != nil {
		return false, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return false, fmt.Errorf("invalid trailing approved-profile data")
	}
	hash, err := profileHash(p)
	if err != nil {
		return false, err
	}
	if (p.Version != 1 && p.Version != 2) || p.Revision == 0 || p.Actor == "" || p.Reason == "" || p.ApprovedAt.IsZero() || len(p.Binaries) == 0 || hash != p.Hash {
		return false, fmt.Errorf("invalid approved-profile metadata or hash")
	}
	if (p.WorkflowCatalogRevision == 0) != (p.WorkflowCatalogHash == "") {
		return false, fmt.Errorf("invalid workflow catalog revision binding")
	}
	if p.Version == 2 {
		if p.Receipt == nil || p.Receipt.Version != 1 || p.Receipt.Revision != p.Revision || p.Receipt.PreviousHash != p.PreviousHash || p.Receipt.Actor != p.Actor || p.Receipt.Reason != p.Reason || !p.Receipt.ApprovedAt.Equal(p.ApprovedAt) || p.Receipt.AuthorizationSignature != authorizationSignatureHash(p.Authorization) {
			return false, fmt.Errorf("invalid approval receipt binding")
		}
		receiptHash, receiptErr := approvalReceiptHash(*p.Receipt)
		candidateHash, candidateErr := profileHash(ApprovedProfile{EvidenceHash: p.EvidenceHash, ProposalRevision: p.ProposalRevision, AdmittedProposals: p.AdmittedProposals, IncidentRevision: p.IncidentRevision, WorkflowCatalogHash: p.WorkflowCatalogHash, WorkflowCatalogRevision: p.WorkflowCatalogRevision, Version: 1, Revision: p.Revision, PreviousHash: p.PreviousHash, Binaries: p.Binaries})
		if receiptErr != nil || candidateErr != nil || receiptHash != p.Receipt.Hash || candidateHash != p.Receipt.CandidateHash {
			return false, fmt.Errorf("invalid approval receipt integrity")
		}
		left, _ := json.Marshal(p.Workflows)
		right, _ := json.Marshal(p.Receipt.Workflows)
		if string(left) != string(right) {
			return false, fmt.Errorf("approval receipt workflow mismatch")
		}
		if p.Receipt.RemoteApprovalAnchor != nil {
			if err := validateRemoteApprovalAnchor(p.Receipt.RemoteApprovalAnchor, s.cfg.RequireRemoteApprovalAnchor); err != nil {
				return false, err
			}
		}
	}
	if s.cfg.RequireSignedApprovals && p.Authorization == nil {
		return false, fmt.Errorf("unsigned approved profile")
	}
	if p.Authorization != nil {
		if err := VerifyAuthorization(*p.Authorization, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, p.ApprovedAt); err != nil {
			return false, err
		}
		expected, err := profileHash(ApprovedProfile{EvidenceHash: p.EvidenceHash, ProposalRevision: p.ProposalRevision, AdmittedProposals: p.AdmittedProposals, IncidentRevision: p.IncidentRevision, WorkflowCatalogHash: p.WorkflowCatalogHash, WorkflowCatalogRevision: p.WorkflowCatalogRevision, Version: 1, Revision: p.Revision, PreviousHash: p.PreviousHash, Binaries: p.Binaries})
		if err != nil || expected != p.Authorization.Hash || p.Actor != "signer:"+p.Authorization.Signer || p.Reason != p.Authorization.Reason {
			return false, fmt.Errorf("approved content differs from authorization")
		}
		left, _ := json.Marshal(p.Workflows)
		right, _ := json.Marshal(p.Authorization.Workflows)
		if string(left) != string(right) {
			return false, fmt.Errorf("coverage differs from authorization")
		}
	}
	if p.ProposalRevision > s.proposals.Revision {
		s.proposalErr = fmt.Errorf("proposal state predates approved checkpoint")
		return false, s.proposalErr
	}
	if len(p.AdmittedProposals) > maxProposals {
		return false, fmt.Errorf("too many admitted proposals")
	}
	seenProposals := map[string]bool{}
	for _, id := range p.AdmittedProposals {
		if seenProposals[id] {
			return false, fmt.Errorf("duplicate admitted proposal")
		}
		seenProposals[id] = true
		found := false
		for _, r := range s.proposals.Records {
			if r.Proposal.ID == id && r.Rejection == nil {
				found = true
				break
			}
		}
		if !found {
			s.proposalErr = fmt.Errorf("admitted proposal missing or rejected")
			return false, s.proposalErr
		}
	}
	if p.Authorization != nil {
		for _, id := range p.Authorization.ProposalIDs {
			if !seenProposals[id] {
				return false, fmt.Errorf("authorization proposal missing from admission receipt")
			}
		}
	}
	if p.IncidentRevision > s.incidents.Revision {
		s.incidentErr = fmt.Errorf("incident state predates approved profile checkpoint")
		return false, s.incidentErr
	}
	fresh := map[string]*binaryBaseline{}
	for key, b := range p.Binaries {
		if key == "" || b.Endpoints == nil || b.Children == nil || b.FileWrites == nil || b.Syscalls == nil {
			return false, fmt.Errorf("invalid approved binary %q", key)
		}
		if len(b.ObservedSHAs) > maxArtifactHashes {
			return false, fmt.Errorf("approved artifact hash capacity exceeded")
		}
		for h := range b.ObservedSHAs {
			if !evidenceDigest(h) {
				return false, fmt.Errorf("invalid approved artifact hash")
			}
		}
		binary := b.Binary
		if binary == "" {
			binary = key
		} // legacy binary-only snapshots
		if ProfileKey(&Window{Binary: binary, Subject: b.Subject}) != key {
			return false, fmt.Errorf("profile subject/key mismatch")
		}
		if b.TotalWindows < 0 || b.SuccessfulWorkflowExecutions > b.TotalEvents || b.SuccessfulWorkflowWindows > uint64(b.TotalWindows) {
			return false, fmt.Errorf("approved workflow measurements exceed their profile evidence")
		}
		fresh[key] = &binaryBaseline{artifactSHAs: copySet(b.ObservedSHAs), binary: binary, subject: cloneSubject(b.Subject), firstSeen: b.FirstSeen, lastSeen: b.LastSeen, endpoints: b.Endpoints, children: b.Children, fileWrites: b.FileWrites, syscalls: b.Syscalls, totalEvents: b.TotalEvents, totalWindows: b.TotalWindows, successfulWorkflowExecutions: b.SuccessfulWorkflowExecutions, successfulWorkflowWindows: b.SuccessfulWorkflowWindows}
	}
	stateEntries, err := scorerStateEntries(fresh, s.cfg)
	if err != nil {
		return false, fmt.Errorf("approved scorer state exceeds capacity: %w", err)
	}
	if p.Revision < s.approvedRevision || (p.Revision == s.approvedRevision && p.Hash != s.approvedHash && s.approvedHash != "") {
		return false, fmt.Errorf("approval rollback or conflicting revision")
	}
	if err := s.replaceScorerInventoryLocked(fresh, map[string]map[string]int{}, s.fleetRare); err != nil {
		return false, fmt.Errorf("approved scorer state exceeds shared inventory: %w", err)
	}
	s.approvedWorkflows = append([]string(nil), p.Workflows...)
	s.authorization = p.Authorization
	s.baselines, s.approvedRevision, s.approvedHash = fresh, p.Revision, p.Hash
	s.approvedAt = p.ApprovedAt
	s.approvalReceipt = p.Receipt
	s.approvedWorkflowCatalogRevision, s.approvedWorkflowCatalogHash = p.WorkflowCatalogRevision, p.WorkflowCatalogHash
	s.workflowHourEntries = 0
	s.stateEntries = stateEntries
	s.repeats = map[string]map[string]int{}
	s.repeatEntries = 0
	s.approvedProposals = append([]string(nil), p.AdmittedProposals...)
	return true, nil
}
