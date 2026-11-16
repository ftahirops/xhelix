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
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
)

const maxLearningIncidents = 1024
const maxIncidentBytes = 8 << 20

// IncidentScope intentionally omits version and PID: restarting or replacing
// an application does not clear its restriction. Empty tenant is an exact
// unknown-tenant scope, never a tenant wildcard. Host scope is explicit.
type IncidentScope struct {
	Organization string `json:"organization,omitempty"`
	Kind         string `json:"kind"` // host or application
	Tenant       string `json:"tenant,omitempty"`
	Application  string `json:"application,omitempty"`
}

func (s IncidentScope) validate() error {
	if len(s.Organization) > 1024 || len(s.Tenant) > 1024 || len(s.Application) > 1024 {
		return fmt.Errorf("incident scope too large")
	}
	if s.Kind == "host" && s.Organization == "" && s.Tenant == "" && s.Application == "" {
		return nil
	}
	if s.Kind == "application" && strings.TrimSpace(s.Application) != "" {
		return nil
	}
	return fmt.Errorf("explicit host or application incident scope required")
}

// Validate checks that a restriction uses an explicit supported host or
// application scope. It is exported for read-only protocol projections.
func (s IncidentScope) Validate() error { return s.validate() }

func (s IncidentScope) matches(subject *Subject) bool {
	// Unattributed evidence cannot demonstrate that it is outside a restriction.
	return s.Kind == "host" || subject == nil || subject.Application == "" || (subject.Application == s.Application && (s.Organization == "" || subject.Organization == "" || subject.Organization == s.Organization) && (subject.Tenant == s.Tenant || subject.Tenant == ""))
}

// LearningIncident restricts learning and promotion; it is not a receipt for
// network/process/credential enforcement. Release does not erase exclusion
// intervals from the training history.
type LearningIncident struct {
	DetectedRule     string           `json:"detected_rule,omitempty"`
	EvidenceIDs      []string         `json:"evidence_ids,omitempty"`
	EvidenceOverflow bool             `json:"evidence_overflow,omitempty"`
	ID               string           `json:"id"`
	Scope            IncidentScope    `json:"scope"`
	OpenedAt         time.Time        `json:"opened_at"`
	Actor            string           `json:"actor"`
	Reason           string           `json:"reason"`
	EvidenceID       string           `json:"evidence_id"`
	ReleasedAt       time.Time        `json:"released_at,omitempty"`
	Release          *IncidentRelease `json:"release,omitempty"`
}

type IncidentState struct {
	Version  int                `json:"version"`
	Revision uint64             `json:"revision"`
	Records  []LearningIncident `json:"records"`
	Hash     string             `json:"hash"`
}

// IncidentRelease binds a separate, short-lived signature to the exact
// restriction-store revision. An approval signature cannot be reused here.
type IncidentRelease struct {
	Version    int       `json:"version"`
	Target     string    `json:"target"`
	IncidentID string    `json:"incident_id"`
	Revision   uint64    `json:"revision"`
	Signer     string    `json:"signer"`
	Reason     string    `json:"reason"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Signature  string    `json:"signature"`
}

func incidentReleasePayload(a IncidentRelease) []byte {
	a.Signature = ""
	raw, _ := json.Marshal(a)
	return append([]byte("xhelix.behavior.incident-release.v1\x00"), raw...)
}

func (a IncidentRelease) validate(at time.Time) error {
	if a.Version != 1 || a.Target == "" || a.IncidentID == "" || a.Revision == 0 || strings.TrimSpace(a.Signer) == "" || strings.TrimSpace(a.Reason) == "" || len(a.Reason) > 4096 {
		return fmt.Errorf("invalid incident release metadata")
	}
	if a.IssuedAt.IsZero() || at.Before(a.IssuedAt) || !at.Before(a.ExpiresAt) || a.ExpiresAt.Sub(a.IssuedAt) > 15*time.Minute {
		return fmt.Errorf("incident release outside short validity interval")
	}
	return nil
}

func SignIncidentRelease(a IncidentRelease, key ed25519.PrivateKey) (IncidentRelease, error) {
	if len(key) != ed25519.PrivateKeySize {
		return IncidentRelease{}, fmt.Errorf("invalid Ed25519 private key")
	}
	a.Version = 1
	if err := a.validate(a.IssuedAt); err != nil {
		return IncidentRelease{}, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, incidentReleasePayload(a)))
	return a, nil
}

func verifyIncidentRelease(a IncidentRelease, keys map[string]ed25519.PublicKey, target string, at time.Time) error {
	if err := a.validate(at); err != nil {
		return err
	}
	if target == "" || a.Target != target {
		return fmt.Errorf("incident release target mismatch")
	}
	key := keys[a.Signer]
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, incidentReleasePayload(a), sig) {
		return fmt.Errorf("untrusted incident release signature")
	}
	return nil
}

func incidentHash(state IncidentState) string {
	state.Hash = ""
	raw, _ := json.Marshal(state)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func (s *Scorer) incidentPath() string {
	return filepath.Join(s.cfg.BaselineDir, "learning-incidents.json")
}

// Called under s.mu. Invalid state never becomes an empty, permissive store.
func (s *Scorer) loadIncidentsLocked() error {
	if s.incidentErr != nil {
		return s.incidentErr
	}
	if s.cfg.BaselineDir == "" {
		s.incidentsLoaded = true
		return nil
	}
	f, err := openEvidenceFile(s.cfg.BaselineDir, filepath.Base(s.incidentPath()), maxIncidentBytes)
	if os.IsNotExist(err) && s.incidents.Revision == 0 {
		s.incidentsLoaded = true
		return nil
	}
	if err != nil {
		s.incidentErr = fmt.Errorf("incident store unavailable: %w", err)
		return s.incidentErr
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIncidentBytes+1))
	if err != nil || len(raw) > maxIncidentBytes {
		s.incidentErr = fmt.Errorf("incident store unreadable or oversized")
		return s.incidentErr
	}
	var state IncidentState
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	err = d.Decode(&state)
	var extra any
	if err != nil || d.Decode(&extra) != io.EOF || state.Version != 1 || state.Revision == 0 || len(state.Records) == 0 || len(state.Records) > maxLearningIncidents || state.Hash != incidentHash(state) || state.Revision < s.incidents.Revision || (state.Revision == s.incidents.Revision && state.Hash != s.incidents.Hash) {
		s.incidentErr = fmt.Errorf("invalid or regressed incident store")
		return s.incidentErr
	}
	seen := map[string]bool{}
	detectorEvidence := map[string]bool{}
	for _, r := range state.Records {
		if validateDetectedIncident(r) != nil || r.ID == "" || seen[r.ID] || r.Scope.validate() != nil || r.OpenedAt.IsZero() || r.Actor == "" || r.Reason == "" || r.EvidenceID == "" || r.ReleasedAt.Before(r.OpenedAt) && !r.ReleasedAt.IsZero() || (r.Release == nil) != r.ReleasedAt.IsZero() {
			s.incidentErr = fmt.Errorf("invalid incident record")
			return s.incidentErr
		}
		seen[r.ID] = true
		for _, id := range r.EvidenceIDs {
			if detectorEvidence[id] {
				s.incidentErr = fmt.Errorf("detector evidence assigned to multiple incidents")
				return s.incidentErr
			}
			detectorEvidence[id] = true
		}
		if r.Release != nil && (r.Release.IncidentID != r.ID || r.Release.Revision >= state.Revision || verifyIncidentRelease(*r.Release, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, r.ReleasedAt) != nil) {
			s.incidentErr = fmt.Errorf("invalid persisted incident release")
			return s.incidentErr
		}
	}
	if err := s.accountIncidentStateLocked(state); err != nil {
		s.incidentErr = fmt.Errorf("incident restore exceeds shared inventory: %w", err)
		return s.incidentErr
	}
	s.incidents, s.incidentsLoaded = state, true
	return nil
}

func (s *Scorer) ensureIncidentsLocked() error {
	if !s.incidentsLoaded {
		return s.loadIncidentsLocked()
	}
	return s.incidentErr
}

func (s *Scorer) saveIncidentsLocked(state IncidentState) error {
	if s.cfg.BaselineDir == "" {
		return fmt.Errorf("incident restrictions require persistent storage")
	}
	state.Version, state.Revision = 1, s.incidents.Revision+1
	if state.Revision == 0 {
		return fmt.Errorf("incident revision exhausted")
	}
	state.Hash = incidentHash(state)
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > maxIncidentBytes {
		return fmt.Errorf("incident store size limit")
	}
	nextBytes, nextEntries, err := incidentStateInventoryUsage(state)
	if err != nil {
		return err
	}
	oldBytes, oldEntries := s.incidentInventoryBytes, s.incidentInventoryEntries
	reserveBytes, reserveEntries := oldBytes, oldEntries
	if nextBytes > reserveBytes {
		reserveBytes = nextBytes
	}
	if nextEntries > reserveEntries {
		reserveEntries = nextEntries
	}
	if err := s.reserveIncidentInventoryLocked(reserveBytes, reserveEntries); err != nil {
		return err
	}
	if err := s.replaceCheckpoint(s.incidentPath(), raw); err != nil {
		// Keep the larger reservation after an ambiguous durable error. The
		// caller latches incidentErr, so this conservative charge stays until
		// startup validates which durable state actually survived.
		return err
	}
	s.incidents = state
	if err := s.reserveIncidentInventoryLocked(nextBytes, nextEntries); err != nil {
		// Durable state advanced but shared accounting could not shrink/settle;
		// retain fail-closed health and keep the prior conservative charge.
		s.incidentErr = fmt.Errorf("incident post-write inventory reconciliation failed: %w", err)
		return s.incidentErr
	}
	return nil
}

func (s *Scorer) IncidentState() (IncidentState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureIncidentsLocked(); err != nil {
		return IncidentState{}, err
	}
	return cloneIncidentState(s.incidents), nil
}

// IncidentBridgeState reloads and validates the durable restriction file for
// an external read-only control-plane snapshot. Unlike IncidentState, it
// refuses an unconfigured persistence directory and detects on-disk changes,
// disappearance, corruption, and revision rollback on every call.
func (s *Scorer) IncidentBridgeState() (IncidentState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.cfg.BaselineDir) == "" {
		return IncidentState{}, fmt.Errorf("incident bridge requires durable baseline storage")
	}
	if err := ValidateEvidenceDirectory(s.cfg.BaselineDir); err != nil {
		s.incidentErr = fmt.Errorf("incident store unavailable: %w", err)
		return IncidentState{}, s.incidentErr
	}
	s.incidentsLoaded = false
	if err := s.loadIncidentsLocked(); err != nil {
		return IncidentState{}, err
	}
	return cloneIncidentState(s.incidents), nil
}

func cloneIncidentState(state IncidentState) IncidentState {
	state.Records = append([]LearningIncident(nil), state.Records...)
	for i := range state.Records {
		if state.Records[i].Release != nil {
			a := *state.Records[i].Release
			state.Records[i].Release = &a
		}
		state.Records[i].EvidenceIDs = append([]string(nil), state.Records[i].EvidenceIDs...)
	}
	return state
}

func (s *Scorer) OpenLearningIncident(scope IncidentScope, actor, reason, evidenceID string) (LearningIncident, error) {
	if err := scope.validate(); err != nil {
		return LearningIncident{}, err
	}
	for _, value := range []string{actor, reason, evidenceID} {
		if strings.TrimSpace(value) == "" || len(value) > 4096 {
			return LearningIncident{}, fmt.Errorf("bounded actor, rationale and evidence ID required")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockIncidentStore(s.cfg.BaselineDir)
	if err != nil {
		s.incidentErr = fmt.Errorf("incident writer unavailable: %w", err)
		return LearningIncident{}, s.incidentErr
	}
	defer unlock()
	if err := s.loadIncidentsLocked(); err != nil {
		return LearningIncident{}, err
	}
	if len(s.incidents.Records) >= maxLearningIncidents {
		s.incidentErr = fmt.Errorf("incident capacity reached; learning frozen pending an audited archive migration")
		return LearningIncident{}, s.incidentErr
	}
	r := LearningIncident{ID: ulid.Make().String(), Scope: scope, OpenedAt: time.Now().UTC(), Actor: actor, Reason: reason, EvidenceID: evidenceID}
	next := s.incidents
	next.Records = append(append([]LearningIncident(nil), next.Records...), r)
	if err := s.saveIncidentsLocked(next); err != nil {
		// A failed/ambiguous write must never leave this process learning.
		s.incidentErr = fmt.Errorf("incident persistence failed: %w", err)
		return LearningIncident{}, s.incidentErr
	}
	// Discard unapproved training for affected workloads. Approved permissions
	// remain available for detection, and no incident expands permissions.
	if s.approvedRevision == 0 {
		for key, b := range s.baselines {
			if scope.matches(b.subject) {
				s.deleteProfileLocked(key)
			}
		}
	}
	return r, nil
}

func (s *Scorer) ReleaseLearningIncident(a IncidentRelease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockIncidentStore(s.cfg.BaselineDir)
	if err != nil {
		s.incidentErr = fmt.Errorf("incident writer unavailable: %w", err)
		return s.incidentErr
	}
	defer unlock()
	if err := s.loadIncidentsLocked(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := verifyIncidentRelease(a, s.cfg.ApprovalKeys, s.cfg.ApprovalTarget, now); err != nil {
		return err
	}
	if a.Revision != s.incidents.Revision {
		return fmt.Errorf("incident revision changed; review again")
	}
	next := s.incidents
	next.Records = append([]LearningIncident(nil), next.Records...)
	for i, r := range next.Records {
		if r.ID != a.IncidentID {
			continue
		}
		if !r.ReleasedAt.IsZero() {
			return fmt.Errorf("incident already released")
		}
		if r.EvidenceOverflow {
			return fmt.Errorf("incident evidence saturated; audited archive/migration required before release")
		}
		if now.Before(r.OpenedAt) {
			return fmt.Errorf("clock predates incident")
		}
		next.Records[i].ReleasedAt, next.Records[i].Release = now, &a
		if err := s.saveIncidentsLocked(next); err != nil {
			s.incidentErr = fmt.Errorf("incident release persistence failed: %w", err)
			return s.incidentErr
		}
		return nil
	}
	return fmt.Errorf("unknown incident")
}

// Caller holds s.mu; interval is [start,end). Unknown time is conservatively
// excluded whenever a matching restriction exists, including released history.
func (s *Scorer) learningIncidentLocked(subject *Subject, start, end time.Time) error {
	if s.proposalErr != nil {
		return s.proposalErr
	}
	if s.incidentErr != nil {
		return s.incidentErr
	}
	for _, r := range s.incidents.Records {
		if !r.Scope.matches(subject) {
			continue
		}
		if r.ReleasedAt.IsZero() || start.IsZero() || end.IsZero() || (end.After(r.OpenedAt) && start.Before(r.ReleasedAt)) {
			return fmt.Errorf("learning excluded by incident %s", r.ID)
		}
	}
	return nil
}

// LearningAllowed is suitable for event/recorder admission. It does not grant
// permission to perform the observed operation.
func (s *Scorer) LearningAllowed(subject *Subject, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.learningIntervalAllowedLocked(subject, at, at.Add(time.Nanosecond))
}

// LearningIntervalAllowed checks retained incident exclusions across a complete
// execution, including restrictions opened and released between its reports.
func (s *Scorer) LearningIntervalAllowed(subject *Subject, from, until time.Time) error {
	if from.IsZero() || !from.Before(until) {
		return fmt.Errorf("valid learning evidence interval required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.learningIntervalAllowedLocked(subject, from, until)
}
func (s *Scorer) learningIntervalAllowedLocked(subject *Subject, from, until time.Time) error {
	if err := s.ensureIncidentsLocked(); err != nil {
		return err
	}
	if s.proposalErr != nil {
		return s.proposalErr
	}
	if s.approvalBlocked {
		return fmt.Errorf("invalid approval state blocks learning")
	}
	return s.learningIncidentLocked(subject, from, until)
}

func (s *Scorer) learningWindowAllowed(subject *Subject, hour time.Time) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.learningIncidentLocked(subject, hour, hour.Add(time.Hour))
}

func (s *Scorer) WindowLearningAllowed(w *Window) error {
	if w == nil || !s.subjectLearningAllowed(w.Subject) || !windowEvidenceEligible(w) || s.windowNegativeAllowed(w) != nil || !s.windowPolicyEligible(w) {
		return fmt.Errorf("window ineligible for learning")
	}
	return s.learningWindowAllowed(w.Subject, w.Hour)
}
