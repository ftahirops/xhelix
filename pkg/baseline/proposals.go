package baseline

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxProposals = 256
const maxProposalBytes = 16 << 20
const maxProposalFeatures = 256 // per dimension, not silent top-N truncation

// Proposal is a frozen observation-derived anomaly envelope, not a permission
// grant. ID addresses the complete canonical proposal, including evidence and
// blockers. No proposal can change in place after review or rejection.
type Proposal struct {
	RequiredEvidencePolicy string         `json:"required_evidence_policy,omitempty"`
	Version                int            `json:"version"`
	ID                     string         `json:"id"`
	Target                 string         `json:"target"`
	ProfileID              string         `json:"profile_id"`
	Profile                ApprovedBinary `json:"profile"`
	From                   time.Time      `json:"from"`
	Until                  time.Time      `json:"until"`
	CreatedAt              time.Time      `json:"created_at"`
	Actor                  string         `json:"actor"`
	Reason                 string         `json:"reason"`
	EvidenceID             string         `json:"evidence_id"`
	EvidenceHash           string         `json:"evidence_hash"`
	IncidentRevision       uint64         `json:"incident_revision"`
	Blockers               []string       `json:"blockers"`
}

type ProposalRecord struct {
	Proposal   Proposal           `json:"proposal"`
	Rejection  *ProposalRejection `json:"rejection,omitempty"`
	RejectedAt time.Time          `json:"rejected_at,omitempty"`
}

type ProposalStore struct {
	Version  int              `json:"version"`
	Revision uint64           `json:"revision"`
	Records  []ProposalRecord `json:"records"`
	Hash     string           `json:"hash"`
}

// Status is derived from the committed approved envelope, avoiding a second
// mutable "accepted" write that could disagree after a crash.
type ProposalStatus struct {
	ProposalRecord
	Status string `json:"status"` // pending, rejected, or admitted
}

type ProposalRejection struct {
	Version       int       `json:"version"`
	Target        string    `json:"target"`
	ProposalID    string    `json:"proposal_id"`
	StoreRevision uint64    `json:"store_revision"`
	Signer        string    `json:"signer"`
	Reason        string    `json:"reason"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Signature     string    `json:"signature"`
}

func proposalID(p Proposal) string {
	p.ID = ""
	raw, _ := json.Marshal(p)
	h := sha256.Sum256(append([]byte("xhelix.behavior.proposal.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

func proposalStoreHash(p ProposalStore) string {
	p.Hash = ""
	raw, _ := json.Marshal(p)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func rejectionPayload(a ProposalRejection) []byte {
	a.Signature = ""
	raw, _ := json.Marshal(a)
	return append([]byte("xhelix.behavior.proposal-reject.v1\x00"), raw...)
}

func (a ProposalRejection) validate(at time.Time) error {
	if a.Version != 1 || a.Target == "" || len(a.ProposalID) != 64 || a.StoreRevision == 0 || strings.TrimSpace(a.Signer) == "" || strings.TrimSpace(a.Reason) == "" || len(a.Reason) > 4096 {
		return fmt.Errorf("invalid proposal rejection metadata")
	}
	if a.IssuedAt.IsZero() || at.Before(a.IssuedAt) || !at.Before(a.ExpiresAt) || a.ExpiresAt.Sub(a.IssuedAt) > 15*time.Minute {
		return fmt.Errorf("proposal rejection outside short validity interval")
	}
	return nil
}

func SignProposalRejection(a ProposalRejection, key ed25519.PrivateKey) (ProposalRejection, error) {
	if len(key) != ed25519.PrivateKeySize {
		return ProposalRejection{}, fmt.Errorf("invalid Ed25519 private key")
	}
	a.Version = 1
	if err := a.validate(a.IssuedAt); err != nil {
		return ProposalRejection{}, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, rejectionPayload(a)))
	return a, nil
}

func verifyProposalRejection(a ProposalRejection, keys map[string]ed25519.PublicKey, target string, at time.Time) error {
	if err := a.validate(at); err != nil {
		return err
	}
	if target == "" || target != a.Target {
		return fmt.Errorf("proposal rejection target mismatch")
	}
	key := keys[a.Signer]
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, rejectionPayload(a), sig) {
		return fmt.Errorf("untrusted proposal rejection signature")
	}
	return nil
}

func cloneApprovedBinary(b ApprovedBinary) ApprovedBinary {
	b.ObservedSHAs = copySet(b.ObservedSHAs)
	b.Subject = cloneSubject(b.Subject)
	b.Endpoints = copySet(b.Endpoints)
	b.Children = copySet(b.Children)
	b.FileWrites = copySet(b.FileWrites)
	b.Syscalls = copySet(b.Syscalls)
	return b
}

func cloneProposalRecord(r ProposalRecord) ProposalRecord {
	r.Proposal.Profile = cloneApprovedBinary(r.Proposal.Profile)
	if r.Proposal.Blockers != nil {
		r.Proposal.Blockers = append([]string{}, r.Proposal.Blockers...)
	}
	if r.Rejection != nil {
		a := *r.Rejection
		r.Rejection = &a
	}
	return r
}

func (s *Scorer) proposalPath() string {
	return filepath.Join(s.cfg.BaselineDir, "behavior-proposals.json")
}

func (s *Scorer) loadProposalsLocked() error {
	if s.proposalErr != nil {
		return s.proposalErr
	}
	if s.cfg.BaselineDir == "" {
		return nil
	}
	f, err := openEvidenceFile(s.cfg.BaselineDir, filepath.Base(s.proposalPath()), maxProposalBytes)
	if os.IsNotExist(err) && s.proposals.Revision == 0 {
		return nil
	}
	if err != nil {
		s.proposalErr = fmt.Errorf("proposal store unavailable: %w", err)
		return s.proposalErr
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxProposalBytes+1))
	if err != nil || len(raw) > maxProposalBytes {
		s.proposalErr = fmt.Errorf("proposal store unreadable or oversized")
		return s.proposalErr
	}
	var state ProposalStore
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	err = d.Decode(&state)
	var extra any
	if err != nil || d.Decode(&extra) != io.EOF || state.Version != 1 || state.Revision == 0 || len(state.Records) == 0 || len(state.Records) > maxProposals || state.Hash != proposalStoreHash(state) || state.Revision < s.proposals.Revision || (state.Revision == s.proposals.Revision && state.Hash != s.proposals.Hash) {
		s.proposalErr = fmt.Errorf("invalid or regressed proposal store")
		return s.proposalErr
	}
	seen := map[string]bool{}
	for _, r := range state.Records {
		p := r.Proposal
		if p.Version != 1 || seen[p.ID] || p.ID != proposalID(p) || p.ProfileID != ProfileKey(&Window{Binary: p.Profile.Binary, Subject: p.Profile.Subject}) || p.Profile.Binary == "" || p.Actor == "" || p.Reason == "" || p.EvidenceID == "" || len(p.EvidenceHash) != 64 || p.CreatedAt.IsZero() || !p.From.Before(p.Until) || (r.Rejection == nil) != r.RejectedAt.IsZero() {
			s.proposalErr = fmt.Errorf("invalid immutable proposal")
			return s.proposalErr
		}
		seen[p.ID] = true
		if r.Rejection != nil && (r.Rejection.ProposalID != p.ID || r.Rejection.StoreRevision >= state.Revision || verifyProposalRejection(*r.Rejection, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, r.RejectedAt) != nil) {
			s.proposalErr = fmt.Errorf("invalid persisted proposal rejection")
			return s.proposalErr
		}
	}
	s.proposals = state
	return nil
}

func (s *Scorer) saveProposalsLocked(state ProposalStore) error {
	if s.cfg.BaselineDir == "" {
		return fmt.Errorf("proposal store requires persistent directory")
	}
	state.Version, state.Revision = 1, s.proposals.Revision+1
	if state.Revision == 0 {
		return fmt.Errorf("proposal revision exhausted")
	}
	state.Hash = proposalStoreHash(state)
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > maxProposalBytes {
		return fmt.Errorf("proposal store size limit")
	}
	if err := s.replaceCheckpoint(s.proposalPath(), raw); err != nil {
		s.proposalErr = fmt.Errorf("proposal persistence failed: %w", err)
		return s.proposalErr
	}
	s.proposals = state
	return nil
}

func (s *Scorer) Proposals() (uint64, []ProposalStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.proposalErr != nil {
		return 0, nil, s.proposalErr
	}
	admitted := map[string]bool{}
	for _, id := range s.approvedProposals {
		admitted[id] = true
	}
	statuses := make([]ProposalStatus, 0, len(s.proposals.Records))
	for _, r := range s.proposals.Records {
		status := "pending"
		if r.Rejection != nil {
			status = "rejected"
		}
		if admitted[r.Proposal.ID] {
			status = "admitted"
		}
		statuses = append(statuses, ProposalStatus{ProposalRecord: cloneProposalRecord(r), Status: status})
	}
	return s.proposals.Revision, statuses, nil
}

func (s *Scorer) RejectProposal(a ProposalRejection) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockBehaviorStore(s.cfg.BaselineDir, ".behavior-proposals.lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.loadProposalsLocked(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := verifyProposalRejection(a, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, now); err != nil {
		return err
	}
	if _, err := s.loadApprovedLocked(); err != nil {
		return err
	}
	if a.StoreRevision != s.proposals.Revision {
		return fmt.Errorf("proposal revision changed; review again")
	}
	for _, id := range s.approvedProposals {
		if id == a.ProposalID {
			return fmt.Errorf("admitted proposal requires reviewed permission removal, not rejection")
		}
	}
	next := s.proposals
	next.Records = append([]ProposalRecord(nil), next.Records...)
	for i, r := range next.Records {
		if r.Proposal.ID != a.ProposalID {
			continue
		}
		if r.Rejection != nil {
			return fmt.Errorf("proposal already rejected")
		}
		if now.Before(r.Proposal.CreatedAt) {
			return fmt.Errorf("clock predates proposal")
		}
		next.Records[i].Rejection, next.Records[i].RejectedAt = &a, now
		return s.saveProposalsLocked(next)
	}
	return fmt.Errorf("unknown proposal")
}

func validateProposalIDs(ids []string) error {
	if len(ids) > 32 {
		return fmt.Errorf("at most 32 proposals per admission")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if len(id) != 64 || seen[id] {
			return fmt.Errorf("invalid or duplicate proposal ID")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return fmt.Errorf("invalid proposal ID encoding")
		}
		seen[id] = true
	}
	return nil
}

func (s *Scorer) addProposalsToReviewLocked(r *Review, ids []string) error {
	if err := validateProposalIDs(ids); err != nil {
		return err
	}
	if s.proposalErr != nil {
		return s.proposalErr
	}
	if len(r.AdmittedProposals)+len(ids) > maxProposals {
		return fmt.Errorf("admission reference capacity exceeded")
	}
	for _, id := range ids {
		var found *ProposalRecord
		for i := range s.proposals.Records {
			if s.proposals.Records[i].Proposal.ID == id {
				found = &s.proposals.Records[i]
				break
			}
		}
		if found == nil {
			return fmt.Errorf("unknown proposal %s", id)
		}
		p := found.Proposal
		if s.cfg.RequireAuthenticatedIdentity && !AuthenticatedSubject(p.Profile.Subject) {
			return fmt.Errorf("authenticated workload intent required")
		}
		if s.cfg.IgnoreBinaries[p.Profile.Binary] {
			return fmt.Errorf("profile is excluded from behavior scoring")
		}
		if found.Rejection != nil {
			return fmt.Errorf("proposal rejected; automatic resubmission cannot approve it")
		}
		for _, oldID := range s.approvedProposals {
			if oldID == id {
				return fmt.Errorf("proposal already admitted")
			}
		}
		if err := s.binaryNegativeAllowed(p.Profile); err != nil {
			return fmt.Errorf("negative intelligence rejected proposal")
		}
		if p.RequiredEvidencePolicy != s.cfg.RequiredEvidencePolicy || p.Target != s.cfg.ApprovalTarget || len(p.Blockers) > 0 || p.IncidentRevision != s.incidents.Revision {
			return fmt.Errorf("proposal blocked, wrong target, or incident context changed; build a new proposal")
		}
		if p.Profile.Subject == nil || p.Profile.Subject.Application == "" || p.Profile.Subject.Version == "" || p.Profile.Subject.IdentitySource == "" || p.Profile.TotalEvents == 0 || p.Profile.TotalWindows < s.cfg.WarmupHours+1 || p.Profile.LastSeen.Sub(p.Profile.FirstSeen) < time.Duration(s.cfg.WarmupHours)*time.Hour {
			return fmt.Errorf("proposal has insufficient identity or observation support")
		}
		if err := s.learningIncidentLocked(p.Profile.Subject, p.From, p.Until); err != nil {
			return err
		}
		b, exists := r.Binaries[p.ProfileID]
		if !exists {
			b = cloneApprovedBinary(p.Profile)
		} else {
			if b.ObservedSHAs == nil {
				b.ObservedSHAs = map[string]struct{}{}
			}
			for h := range p.Profile.ObservedSHAs {
				b.ObservedSHAs[h] = struct{}{}
			}
			if len(b.ObservedSHAs) > maxArtifactHashes {
				return fmt.Errorf("artifact hash capacity exceeded")
			}
			for _, pair := range []struct{ dst, src map[string]struct{} }{{b.Endpoints, p.Profile.Endpoints}, {b.Children, p.Profile.Children}, {b.FileWrites, p.Profile.FileWrites}, {b.Syscalls, p.Profile.Syscalls}} {
				for k := range pair.src {
					pair.dst[k] = struct{}{}
				}
			}
		}
		r.Binaries[p.ProfileID] = b
		r.AdmittedProposals = append(r.AdmittedProposals, id)
	}
	sort.Strings(r.AdmittedProposals)
	return nil
}
