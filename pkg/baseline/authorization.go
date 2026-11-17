package baseline

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Authorization is a short-lived operator approval for an exact candidate and
// target. The private key remains outside the daemon. Workflow selectors attest
// to operator review; authenticated sealing additionally requires every
// observed candidate workflow profile to be listed and measured. This does not
// prove that the observed profile set is a complete business-workflow catalog.
type Authorization struct {
	ProposalIDs []string           `json:"proposal_ids,omitempty"`
	Changes     []PermissionChange `json:"changes,omitempty"`
	Version     int                `json:"version"`
	Target      string             `json:"target"`
	Hash        string             `json:"hash"`
	Signer      string             `json:"signer"`
	Reason      string             `json:"reason"`
	Workflows   []string           `json:"workflows"`
	IssuedAt    time.Time          `json:"issued_at"`
	ExpiresAt   time.Time          `json:"expires_at"`
	Signature   string             `json:"signature"`
}

func authorizationPayload(a Authorization) ([]byte, error) {
	a.Signature = ""
	raw, err := json.Marshal(a)
	return append([]byte("xhelix.behavior.approval.v1\x00"), raw...), err
}

func SignAuthorization(a Authorization, key ed25519.PrivateKey) (Authorization, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Authorization{}, fmt.Errorf("invalid Ed25519 private key")
	}
	a.Version = 1
	if err := a.validate(a.IssuedAt); err != nil {
		return Authorization{}, err
	}
	raw, err := authorizationPayload(a)
	if err != nil {
		return Authorization{}, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return a, nil
}

func (a Authorization) validate(at time.Time) error {
	if a.Version != 1 || a.Target == "" || a.Hash == "" || strings.TrimSpace(a.Signer) == "" || strings.TrimSpace(a.Reason) == "" {
		return fmt.Errorf("incomplete approval authorization")
	}
	if err := validateWorkflowList(a.Workflows); err != nil {
		return err
	}
	if err := validateProposalIDs(a.ProposalIDs); err != nil {
		return err
	}
	if err := validateChanges(a.Changes); err != nil {
		return err
	}
	lifetime := a.ExpiresAt.Sub(a.IssuedAt)
	if a.IssuedAt.IsZero() || lifetime <= 0 || lifetime > 15*time.Minute || at.Before(a.IssuedAt) || !at.Before(a.ExpiresAt) {
		return fmt.Errorf("approval outside permitted validity window")
	}
	return nil
}

func VerifyAuthorization(a Authorization, keys map[string]ed25519.PublicKey, target string, at time.Time) error {
	if err := a.validate(at); err != nil {
		return err
	}
	if target == "" || a.Target != target {
		return fmt.Errorf("approval target mismatch")
	}
	key := keys[a.Signer]
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("untrusted approval signer")
	}
	signature, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil {
		return fmt.Errorf("invalid approval signature encoding")
	}
	raw, err := authorizationPayload(a)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, raw, signature) {
		return fmt.Errorf("approval signature verification failed")
	}
	return nil
}

func (s *Scorer) SealAuthorized(a Authorization) error {
	return s.sealAuthorized(a, nil)
}

// SealAuthorizedWithRemoteAnchor seals a signed approval together with the
// exact remote chain-mirror receipt that was observed by the caller.
func (s *Scorer) SealAuthorizedWithRemoteAnchor(a Authorization, anchor *RemoteApprovalAnchor) error {
	return s.sealAuthorized(a, anchor)
}

func (s *Scorer) sealAuthorized(a Authorization, anchor *RemoteApprovalAnchor) error {
	a.ProposalIDs = append([]string(nil), a.ProposalIDs...)
	a.Changes = append([]PermissionChange(nil), a.Changes...)
	a.Workflows = append([]string(nil), a.Workflows...)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RequireRemoteApprovalAnchor {
		if err := validateRemoteApprovalAnchor(anchor, true); err != nil {
			return fmt.Errorf("remote approval anchor required: %w", err)
		}
	}
	if len(a.ProposalIDs) > 0 || s.proposals.Revision > 0 {
		unlock, err := lockBehaviorStore(s.cfg.BaselineDir, ".behavior-proposals.lock")
		if err != nil {
			return err
		}
		defer unlock()
		if err := s.loadProposalsLocked(); err != nil {
			return err
		}
	}
	review, err := s.validateAuthorizationLocked(a)
	if err != nil {
		return err
	}
	oldWorkflows, oldAuthorization := s.approvedWorkflows, s.authorization
	oldAnchor := s.sealingRemoteAnchor
	s.sealingRemoteAnchor = cloneRemoteApprovalAnchor(anchor)
	defer func() { s.sealingRemoteAnchor = oldAnchor }()
	s.approvedWorkflows = append([]string(nil), a.Workflows...)
	s.authorization = &a
	if err := s.commitReviewLocked(review, "signer:"+a.Signer, a.Reason); err != nil {
		s.approvedWorkflows, s.authorization = oldWorkflows, oldAuthorization
		return err
	}
	return nil
}

// ValidateAuthorization performs the signed-review readiness checks without
// sealing or writing state. SealAuthorized rechecks them after any remote wait.
func (s *Scorer) ValidateAuthorization(a Authorization) error {
	a.ProposalIDs = append([]string(nil), a.ProposalIDs...)
	a.Changes = append([]PermissionChange(nil), a.Changes...)
	a.Workflows = append([]string(nil), a.Workflows...)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(a.ProposalIDs) > 0 || s.proposals.Revision > 0 {
		unlock, err := lockBehaviorStore(s.cfg.BaselineDir, ".behavior-proposals.lock")
		if err != nil {
			return err
		}
		defer unlock()
		if err := s.loadProposalsLocked(); err != nil {
			return err
		}
	}
	_, err := s.validateAuthorizationLocked(a)
	return err
}

func (s *Scorer) validateAuthorizationLocked(a Authorization) (Review, error) {
	if err := VerifyAuthorization(a, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, time.Now().UTC()); err != nil {
		return Review{}, err
	}
	review, err := s.reviewAdmissionsLocked(a.Changes, a.ProposalIDs)
	if err != nil {
		return Review{}, err
	}
	if !review.Ready {
		return Review{}, fmt.Errorf("candidate not ready: %s", strings.Join(review.Blockers, "; "))
	}
	if review.Hash != a.Hash {
		return Review{}, fmt.Errorf("candidate changed since signed review")
	}
	if err := s.validateMeasuredWorkflowsLocked(review, a.Workflows); err != nil {
		return Review{}, err
	}
	return review, nil
}

func cloneRemoteApprovalAnchor(a *RemoteApprovalAnchor) *RemoteApprovalAnchor {
	if a == nil {
		return nil
	}
	out := *a
	return &out
}
