package baseline

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Callback is trusted startup policy, not a report-supplied approval capability.
// Empty preserves the old encoding when there is no external requirement.
func (s *Scorer) currentEvidenceHash() (string, error) {
	if s.cfg.BaselineDir != "" {
		if err := ValidateEvidenceDirectory(s.cfg.BaselineDir); err != nil {
			return "", fmt.Errorf("baseline evidence custody unavailable")
		}
	}
	if s.cfg.RequiredEvidencePolicy != "" && !evidenceDigest(s.cfg.RequiredEvidencePolicy) {
		return "", fmt.Errorf("invalid required evidence policy")
	}
	if s.cfg.EvidenceStamp == nil {
		if s.cfg.RequiredEvidencePolicy != "" {
			return "", fmt.Errorf("required evidence callback unavailable")
		}
		return "", nil
	}
	stamp, err := s.cfg.EvidenceStamp()
	if err != nil {
		return "", err
	}
	if stamp == "" {
		if s.cfg.RequiredEvidencePolicy != "" {
			return "", fmt.Errorf("required evidence stamp unavailable")
		}
		return "", nil
	}
	if len(stamp) != 64 || strings.ToLower(stamp) != stamp {
		return "", fmt.Errorf("invalid evidence hash")
	}
	if _, err := hex.DecodeString(stamp); err != nil {
		return "", fmt.Errorf("invalid evidence hash")
	}
	return stamp, nil
}
