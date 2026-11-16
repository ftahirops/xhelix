package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

const maxRequiredSources = 32

type SourceRequirement struct {
	Name   string        `yaml:"name" json:"name"`
	MaxAge time.Duration `yaml:"max_age" json:"max_age_ns"`
}
type SourceState struct {
	Name           string    `json:"name"`
	Revision       uint64    `json:"revision"`
	Present        bool      `json:"present"`
	Qualified      bool      `json:"qualified"`
	Failed         bool      `json:"failed"`
	ContentHash    string    `json:"content_hash,omitempty"`
	QualifiedAt    time.Time `json:"qualified_at"`
	ObservedAt     time.Time `json:"observed_at"`
	ObservedBootNS uint64    `json:"observed_boot_ns"`
	ValidUntil     time.Time `json:"valid_until,omitempty"`
	PolicyVersion  uint64    `json:"policy_version,omitempty"`
}
type AdmissionEvidence struct {
	Required   bool          `json:"required"`
	Ready      bool          `json:"ready"`
	PolicyHash string        `json:"policy_hash,omitempty"`
	Hash       string        `json:"hash,omitempty"`
	Sources    []SourceState `json:"sources"`
	Blockers   []string      `json:"blockers"`
}

func sourceBootNS() (uint64, error) { return runtimecontext.BootNS() }
func sourceName(v string) bool {
	return v != "" && len(v) <= 256 && v == strings.TrimSpace(v) && !strings.ContainsAny(v, "\x00\r\n") && (strings.HasPrefix(v, "feed:") && len(v) > 5 || v == "static:operator" || v == "static:packaged")
}
func ValidateSourceRequirements(reqs []SourceRequirement) error {
	if len(reqs) > maxRequiredSources {
		return fmt.Errorf("too many required intelligence sources")
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		if !sourceName(r.Name) || seen[r.Name] || r.MaxAge < time.Minute || r.MaxAge > 30*24*time.Hour {
			return fmt.Errorf("required intelligence needs unique named sources and max_age between 1m and 720h")
		}
		seen[r.Name] = true
	}
	return nil
}
func sourceHash(value any) string {
	raw, _ := json.Marshal(value)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
func (m *Manager) sourceTime() (time.Time, uint64, error) {
	if m == nil || m.wallNow == nil || m.bootNow == nil {
		return time.Time{}, 0, fmt.Errorf("intelligence clock unavailable")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wall := m.wallNow().UTC()
	boot, err := m.bootNow()
	if err != nil || boot == 0 || wall.IsZero() || wall.Before(m.lastSourceWall) || boot < m.lastSourceBoot {
		m.clockFailed = true
		return wall, boot, fmt.Errorf("intelligence source clock unavailable or regressed")
	}
	m.lastSourceWall, m.lastSourceBoot = wall, boot
	if m.clockFailed {
		return wall, boot, fmt.Errorf("intelligence source clock failure latched")
	}
	return wall, boot, nil
}
func (m *Manager) setSourceLocked(state SourceState) {
	if m.sourceStates == nil {
		m.sourceStates = map[string]SourceState{}
	}
	if _, exists := m.sourceStates[state.Name]; !exists && len(m.sourceStates) >= maxRequiredSources {
		m.clockFailed = true
		return
	}
	if m.sourceRevision == ^uint64(0) {
		m.clockFailed = true
		return
	}
	m.sourceRevision++
	state.Revision = m.sourceRevision
	m.sourceStates[state.Name] = state
}
func (m *Manager) recordFeedState(feed Feed, wall time.Time, boot uint64, hash string, clockErr, result error) {
	name := "feed:" + feed.Name
	if !sourceName(name) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordFeedStateLocked(feed, wall, boot, hash, clockErr, result)
}
func (m *Manager) recordFeedStateLocked(feed Feed, wall time.Time, boot uint64, hash string, clockErr, result error) {
	name := "feed:" + feed.Name
	if !sourceName(name) {
		return
	}
	state := m.sourceStates[name]
	state.Name = name
	if result != nil || clockErr != nil || m.closing.Load() {
		state.Failed = true
		m.setSourceLocked(state)
		return
	}
	state.Present, state.Qualified, state.Failed = true, true, false
	state.ObservedAt, state.ObservedBootNS = wall, boot
	state.QualifiedAt = m.qualificationTimeLocked(wall)
	// Feed identity is bound to its configured endpoint. URLs stay out of status.
	state.ContentHash = hash
	m.setSourceLocked(state)
}

// AdmissionEvidence never treats a missing/failed/stale required source as a
// clean no-match. Empty requirements explicitly mean no intelligence requirement.
// This is source qualification, not proof that its indicators are complete.
func (m *Manager) AdmissionEvidence(reqs []SourceRequirement) AdmissionEvidence {
	out := AdmissionEvidence{Required: len(reqs) > 0, Ready: false, Sources: []SourceState{}, Blockers: []string{}}
	if err := ValidateSourceRequirements(reqs); err != nil {
		out.Blockers = append(out.Blockers, "invalid required intelligence policy")
		return out
	}
	if len(reqs) == 0 {
		out.Ready = true
		return out
	}
	policy := append([]SourceRequirement(nil), reqs...)
	sort.Slice(policy, func(i, j int) bool { return policy[i].Name < policy[j].Name })
	out.PolicyHash = sourceHash(policy)
	if m == nil {
		out.Blockers = append(out.Blockers, "required intelligence manager unavailable")
		return out
	}
	wall, boot, clockErr := m.sourceTime()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if clockErr != nil || m.clockFailed {
		out.Blockers = append(out.Blockers, "intelligence clock unavailable")
	}
	if m.closing.Load() {
		out.Blockers = append(out.Blockers, "intelligence manager closing")
	}
	for _, r := range policy {
		s, ok := m.sourceStates[r.Name]
		if !ok {
			s.Name = r.Name
		}
		out.Sources = append(out.Sources, s)
		switch {
		case !ok || !s.Present:
			out.Blockers = append(out.Blockers, "required intelligence missing: "+r.Name)
		case !s.Qualified:
			out.Blockers = append(out.Blockers, "required intelligence validity metadata missing: "+r.Name)
		case s.Failed:
			out.Blockers = append(out.Blockers, "required intelligence refresh failed: "+r.Name)
		default:
			if s.QualifiedAt.IsZero() || wall.Before(s.QualifiedAt) || s.ObservedAt.IsZero() || wall.Before(s.ObservedAt) || wall.Sub(s.ObservedAt) >= r.MaxAge || s.ObservedBootNS == 0 || boot < s.ObservedBootNS || boot-s.ObservedBootNS >= uint64(r.MaxAge) || !s.ValidUntil.IsZero() && !wall.Before(s.ValidUntil) {
				out.Blockers = append(out.Blockers, "required intelligence stale: "+r.Name)
			}
		}
	}
	out.Ready = len(out.Blockers) == 0
	if out.Ready {
		out.Hash = sourceHash(struct {
			Policy  string
			Sources []SourceState
		}{out.PolicyHash, out.Sources})
	}
	return out
}

// A successful import cannot retroactively qualify observations received before
// its commit. Retrieval/review time still controls freshness independently.
func (m *Manager) qualificationTimeLocked(start time.Time) time.Time {
	now := m.wallNow().UTC()
	if now.IsZero() || now.Before(start) || now.Before(m.lastSourceWall) {
		m.clockFailed = true
		return time.Time{}
	}
	return now
}
