package behaviorbench

import (
	"errors"
	"fmt"
)

// DetectorFactory must create a fresh, isolated detector for one run. This
// prevents the first candidate's learned state from contaminating the next.
type DetectorFactory func() (detector Detector, closeFn func() error, err error)

type Candidate struct {
	Name    string          `json:"name"`
	Factory DetectorFactory `json:"-"`
}

type CandidateReport struct {
	Name   string `json:"name"`
	Report Report `json:"report"`
}

type ComparisonReport struct {
	SplitMode  SplitMode         `json:"split_mode"`
	Cutoff     string            `json:"cutoff"`
	Candidates []CandidateReport `json:"candidates"`
}

// Compare evaluates fresh detector instances against the identical trace,
// cutoff, and exposure intervals. It deliberately reports each candidate's
// metrics independently; no candidate can see another's verdicts or labels.
func Compare(samples []Sample, split Split, exposure []Exposure, candidates []Candidate) (ComparisonReport, error) {
	out := ComparisonReport{SplitMode: split.Mode, Cutoff: split.Cutoff.UTC().Format("2006-01-02T15:04:05Z07:00")}
	if len(candidates) < 2 || len(candidates) > 32 {
		return out, errors.New("comparative evaluation requires 2..32 candidates")
	}
	seen := make(map[string]struct{}, len(candidates))
	for i, candidate := range candidates {
		if candidate.Name == "" || candidate.Factory == nil {
			return out, fmt.Errorf("candidate %d requires a name and fresh-detector factory", i)
		}
		if _, exists := seen[candidate.Name]; exists {
			return out, fmt.Errorf("duplicate candidate name %q", candidate.Name)
		}
		seen[candidate.Name] = struct{}{}
		detector, closeFn, err := candidate.Factory()
		if err != nil {
			return out, fmt.Errorf("construct candidate %s: %w", candidate.Name, err)
		}
		if detector == nil {
			return out, fmt.Errorf("candidate %s factory returned nil detector", candidate.Name)
		}
		report, evalErr := Evaluate(samples, split, exposure, detector)
		var closeErr error
		if closeFn != nil {
			closeErr = closeFn()
		}
		if evalErr != nil || closeErr != nil {
			return out, fmt.Errorf("candidate %s: %w", candidate.Name, errors.Join(evalErr, closeErr))
		}
		out.Candidates = append(out.Candidates, CandidateReport{Name: candidate.Name, Report: report})
	}
	return out, nil
}
