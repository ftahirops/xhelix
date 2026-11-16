package baseline

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// LearningEvidence is supplied by trusted collector policy, never event tags.
type LearningEvidence struct{ PolicyHash, SourceHash string }

// LearningEvidenceCoverage records qualification at each contribution. It is
// local provenance, not independent attestation of a clean host or quiet gaps.
// A source transition rejects the retained window rather than unioning trust.
type LearningEvidenceCoverage struct {
	Version       int       `json:"version"`
	PolicyHash    string    `json:"policy_hash"`
	SourceHash    string    `json:"source_hash"`
	Contributions uint64    `json:"contributions"`
	First         time.Time `json:"first"`
	Last          time.Time `json:"last"`
	Rejected      bool      `json:"rejected"`
}

func evidenceDigest(v string) bool {
	if len(v) != 64 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func (a *Aggregator) eventEvidence(e model.Event) (LearningEvidence, error) {
	if a.cfg.Evidence == nil {
		if a.cfg.RequiredEvidencePolicy != "" {
			return LearningEvidence{}, fmt.Errorf("required learning evidence unavailable")
		}
		return LearningEvidence{}, nil
	}
	proof, err := a.cfg.Evidence(e)
	if err != nil {
		return LearningEvidence{}, err
	}
	if proof.PolicyHash == "" && proof.SourceHash == "" && a.cfg.RequiredEvidencePolicy == "" {
		return proof, nil
	}
	if !evidenceDigest(proof.PolicyHash) || !evidenceDigest(proof.SourceHash) || proof.PolicyHash != a.cfg.RequiredEvidencePolicy {
		return LearningEvidence{}, fmt.Errorf("invalid learning evidence")
	}
	return proof, nil
}
func (a *Aggregator) recordEvidence(w *Window, e model.Event, proof LearningEvidence, err error) {
	if a.cfg.RequiredEvidencePolicy == "" && proof.PolicyHash == "" && err == nil {
		return
	}
	if w.LearningEvidence == nil {
		const reserve = 384
		if a.memoryBytes+reserve > uint64(a.cfg.MaxBytes) {
			a.lostFeature(w)
			w.LearningExcluded = true
			return
		}
		w.LearningEvidence = &LearningEvidenceCoverage{Version: 1, PolicyHash: proof.PolicyHash, SourceHash: proof.SourceHash, First: e.Time, Last: e.Time}
		w.reservedBytes += reserve
		a.memoryBytes += reserve
	}
	c := w.LearningEvidence
	if err != nil || c.PolicyHash != proof.PolicyHash || c.SourceHash != proof.SourceHash || e.Time.IsZero() || e.Time.Before(w.Hour) || !e.Time.Before(w.Hour.Add(time.Hour)) || c.Contributions == ^uint64(0) {
		c.Rejected = true
		w.LearningExcluded = true
		return
	}
	c.Contributions++
	if e.Time.Before(c.First) {
		c.First = e.Time
	}
	if e.Time.After(c.Last) {
		c.Last = e.Time
	}
}
func evidenceCoverageValid(w *Window) bool {
	if w == nil {
		return false
	}
	c := w.LearningEvidence
	if c == nil {
		return true
	}
	return c.Version == 1 && !c.Rejected && evidenceDigest(c.PolicyHash) && evidenceDigest(c.SourceHash) && c.Contributions > 0 && c.Contributions >= w.Events && !c.First.IsZero() && !c.Last.Before(c.First) && !c.First.Before(w.Hour) && c.Last.Before(w.Hour.Add(time.Hour))
}
func (s *Scorer) windowPolicyEligible(w *Window) bool {
	if w == nil || !evidenceCoverageValid(w) {
		return false
	}
	expected := s.cfg.RequiredEvidencePolicy
	if expected == "" {
		return true
	}
	return evidenceDigest(expected) && w.LearningEvidence != nil && w.LearningEvidence.PolicyHash == expected
}
