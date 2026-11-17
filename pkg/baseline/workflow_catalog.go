package baseline

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// WorkflowCatalogEntry declares one required, fully scoped workflow profile.
// ProfileID must be the canonical ProfileKey for Binary and Subject.
type WorkflowCatalogEntry struct {
	ProfileID string   `json:"profile_id"`
	Binary    string   `json:"binary"`
	Subject   *Subject `json:"subject"`
}

// SignedWorkflowCatalog is a separately signed inventory of required
// application workflows. Its signer should be controlled independently from
// profile approvers so a reviewer cannot silently redefine coverage.
type SignedWorkflowCatalog struct {
	Version   int                    `json:"version"`
	Target    string                 `json:"target"`
	Revision  uint64                 `json:"revision"`
	Previous  string                 `json:"previous_hash,omitempty"`
	Signer    string                 `json:"signer"`
	Entries   []WorkflowCatalogEntry `json:"entries"`
	Signature string                 `json:"signature"`
}

const maxWorkflowCatalogEntries = 4096

func workflowCatalogPayload(c SignedWorkflowCatalog) ([]byte, error) {
	c.Signature = ""
	raw, err := json.Marshal(c)
	return append([]byte("xhelix.behavior.workflow-catalog.v1\x00"), raw...), err
}

func WorkflowCatalogHash(c SignedWorkflowCatalog) (string, error) {
	raw, err := workflowCatalogPayload(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func SignWorkflowCatalog(c SignedWorkflowCatalog, key ed25519.PrivateKey) (SignedWorkflowCatalog, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedWorkflowCatalog{}, fmt.Errorf("invalid Ed25519 workflow-catalog key")
	}
	c.Version = 1
	if err := validateWorkflowCatalog(c); err != nil {
		return SignedWorkflowCatalog{}, err
	}
	payload, err := workflowCatalogPayload(c)
	if err != nil {
		return SignedWorkflowCatalog{}, err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
	return c, nil
}

func VerifyWorkflowCatalog(c SignedWorkflowCatalog, keys map[string]ed25519.PublicKey, target string) error {
	if err := validateWorkflowCatalog(c); err != nil {
		return err
	}
	if target == "" || c.Target != target {
		return fmt.Errorf("workflow catalog target mismatch")
	}
	key := keys[c.Signer]
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("untrusted workflow-catalog signer")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("invalid workflow-catalog signature encoding")
	}
	payload, err := workflowCatalogPayload(c)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, payload, sig) {
		return fmt.Errorf("workflow-catalog signature verification failed")
	}
	return nil
}

func validateWorkflowCatalog(c SignedWorkflowCatalog) error {
	if c.Version != 1 || c.Target == "" || c.Revision == 0 || strings.TrimSpace(c.Signer) == "" {
		return fmt.Errorf("incomplete workflow catalog metadata")
	}
	if (c.Revision == 1 && c.Previous != "") || (c.Revision > 1 && !evidenceDigest(c.Previous)) {
		return fmt.Errorf("invalid workflow catalog predecessor")
	}
	if len(c.Entries) == 0 || len(c.Entries) > maxWorkflowCatalogEntries {
		return fmt.Errorf("workflow catalog must contain between 1 and %d entries", maxWorkflowCatalogEntries)
	}
	seen := make(map[string]struct{}, len(c.Entries))
	for _, entry := range c.Entries {
		if entry.Binary == "" || entry.Subject == nil || !AuthenticatedSubject(entry.Subject) || entry.Subject.Workflow == "" {
			return fmt.Errorf("workflow catalog entry requires an authenticated workflow subject")
		}
		if len(entry.ProfileID) > 1<<20 || ProfileKey(&Window{Binary: entry.Binary, Subject: entry.Subject}) != entry.ProfileID {
			return fmt.Errorf("workflow catalog profile ID does not match its canonical subject")
		}
		if _, ok := seen[entry.ProfileID]; ok {
			return fmt.Errorf("duplicate workflow catalog profile ID")
		}
		seen[entry.ProfileID] = struct{}{}
	}
	return nil
}

func (s *Scorer) workflowCatalogStateLocked() (uint64, string, error) {
	if s.cfg.WorkflowCatalog == nil {
		if s.cfg.RequireWorkflowCatalog {
			if s.cfg.WorkflowCatalogError != "" {
				return 0, "", fmt.Errorf("%s", s.cfg.WorkflowCatalogError)
			}
			return 0, "", fmt.Errorf("signed required-workflow catalog unavailable")
		}
		return 0, "", nil
	}
	if err := VerifyWorkflowCatalog(*s.cfg.WorkflowCatalog, s.cfg.WorkflowCatalogKeys, s.cfg.ApprovalTarget); err != nil {
		return 0, "", err
	}
	catalogKey := s.cfg.WorkflowCatalogKeys[s.cfg.WorkflowCatalog.Signer]
	for signer, approvalKey := range s.cfg.ApprovalKeys {
		if signer == s.cfg.WorkflowCatalog.Signer || string(approvalKey) == string(catalogKey) {
			return 0, "", fmt.Errorf("workflow catalog trust key must be independent from profile approval keys")
		}
	}
	hash, err := WorkflowCatalogHash(*s.cfg.WorkflowCatalog)
	if err != nil {
		return 0, "", err
	}
	c := s.cfg.WorkflowCatalog
	if s.approvedWorkflowCatalogRevision != 0 {
		if c.Revision < s.approvedWorkflowCatalogRevision {
			return 0, "", fmt.Errorf("workflow catalog revision rollback")
		}
		if c.Revision == s.approvedWorkflowCatalogRevision && hash != s.approvedWorkflowCatalogHash {
			return 0, "", fmt.Errorf("workflow catalog revision conflict")
		}
		if c.Revision > s.approvedWorkflowCatalogRevision && (c.Revision != s.approvedWorkflowCatalogRevision+1 || c.Previous != s.approvedWorkflowCatalogHash) {
			return 0, "", fmt.Errorf("workflow catalog does not extend approved predecessor")
		}
	}
	return c.Revision, hash, nil
}

func (s *Scorer) validateWorkflowCatalogCoverageLocked(review Review) error {
	if s.cfg.WorkflowCatalog == nil {
		if s.cfg.RequireWorkflowCatalog {
			if s.cfg.WorkflowCatalogError != "" {
				return fmt.Errorf("%s", s.cfg.WorkflowCatalogError)
			}
			return fmt.Errorf("signed required-workflow catalog unavailable")
		}
		return nil
	}
	if _, _, err := s.workflowCatalogStateLocked(); err != nil {
		return err
	}
	catalog := make(map[string]WorkflowCatalogEntry, len(s.cfg.WorkflowCatalog.Entries))
	for _, entry := range s.cfg.WorkflowCatalog.Entries {
		catalog[entry.ProfileID] = entry
	}
	for id, measured := range review.WorkflowMeasurements {
		entry, ok := catalog[id]
		if !ok {
			return fmt.Errorf("workflow catalog omits observed profile %q", id)
		}
		if entry.Binary != measured.Binary || entry.Subject == nil || measured.Subject == nil || *entry.Subject != *measured.Subject {
			return fmt.Errorf("workflow catalog scope differs from observed profile %q", id)
		}
	}
	for id := range catalog {
		if _, ok := review.WorkflowMeasurements[id]; !ok {
			return fmt.Errorf("required catalog workflow profile %q was not observed", id)
		}
	}
	return nil
}
