package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xhelix/xhelix/pkg/model"
)

const maxDetectedEvidence = 64

// CriticalItemRule is the Phase L3 detector: a learned item tiered
// CRITICAL. Its incidents are scoped to the systemd unit (application =
// unit, no organization/tenant: unit identity is kernel-derived and
// lower-assurance) and carry one "critical-item:<sha256>" evidence ID per
// (unit, reason class) and release epoch, so a flood of CRITICAL items
// collapses into a bounded set and never saturates the incident.
const CriticalItemRule = "learning.critical_item"

// covers reports whether the incident restricts subject. The unit-scoped
// CRITICAL-item incident never matches unattributed (legacy, empty
// application) subjects: it is about one systemd unit, not "anything that
// cannot prove it is elsewhere". Other rules keep IncidentScope.matches.
func (r LearningIncident) covers(subject *Subject) bool {
	if r.DetectedRule == CriticalItemRule && (subject == nil || subject.Application == "") {
		return false
	}
	return r.Scope.matches(subject)
}

// criticalEpochEvidence binds a (unit, reason class) evidence ID to the
// most recent reviewed release of the unit's CRITICAL-item incident, so a
// still-CRITICAL item re-escalates into a NEW incident after a release
// (evidence IDs are unique across incidents) while repeats inside one
// epoch collapse.
func criticalEpochEvidence(records []LearningIncident, scope IncidentScope, base string) string {
	epoch := ""
	for _, r := range records {
		if r.DetectedRule == CriticalItemRule && r.Scope == scope && !r.ReleasedAt.IsZero() {
			epoch = r.ID
		}
	}
	if epoch == "" {
		return base
	}
	h := sha256.Sum256([]byte("xhelix.l3.critical-item.epoch.v1\x00" + base + "\x00" + epoch))
	return "critical-item:" + hex.EncodeToString(h[:])
}

func detectedRule(rule string) bool {
	return rule == "runtime.module_sensitive_access" || rule == "baseline.database_volume" || rule == "baseline.database_shape.novelty" || rule == CriticalItemRule
}
func validDetectedEvidence(rule, id string) bool {
	prefix := "runtime-report:"
	if rule == "baseline.database_volume" {
		prefix = "database-volume:"
	} else if rule == "baseline.database_shape.novelty" {
		prefix = "database-shape:"
	} else if rule == CriticalItemRule {
		prefix = "critical-item:"
	}
	if !strings.HasPrefix(id, prefix) {
		return false
	}
	hash := strings.TrimPrefix(id, prefix)
	if len(hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}
func validateDetectedIncident(r LearningIncident) error {
	if r.DetectedRule == "" {
		if len(r.EvidenceIDs) != 0 || r.EvidenceOverflow {
			return fmt.Errorf("detected evidence without detector")
		}
		return nil
	}
	qualifiedScope := r.Scope.Organization != "" && r.Scope.Tenant != ""
	if r.DetectedRule == CriticalItemRule {
		qualifiedScope = r.Scope.Organization == "" && r.Scope.Tenant == "" && learningIdentityKey(r.Scope.Application)
	}
	if !detectedRule(r.DetectedRule) || r.Scope.Kind != "application" || !qualifiedScope || r.Actor != "detector:"+r.DetectedRule || len(r.EvidenceIDs) == 0 || len(r.EvidenceIDs) > maxDetectedEvidence || r.EvidenceIDs[0] != r.EvidenceID {
		return fmt.Errorf("invalid detected incident")
	}
	seen := map[string]bool{}
	for _, id := range r.EvidenceIDs {
		if seen[id] || !validDetectedEvidence(r.DetectedRule, id) {
			return fmt.Errorf("invalid detector evidence")
		}
		seen[id] = true
	}
	if r.EvidenceOverflow && (len(r.EvidenceIDs) != maxDetectedEvidence || !r.ReleasedAt.IsZero()) {
		return fmt.Errorf("invalid evidence saturation")
	}
	return nil
}
func cloneLearningIncident(r LearningIncident) LearningIncident {
	r.EvidenceIDs = append([]string(nil), r.EvidenceIDs...)
	if r.Release != nil {
		release := *r.Release
		r.Release = &release
	}
	return r
}

// RestrictDetectedBehavior coalesces active restrictions per exact org/tenant/app
// and detector. A new evidence ID invalidates stale signed recovery grants.
// Replay of retained evidence, including released history, does not reopen it.
// This only tightens learning; it never performs host/process/network actions.
func (s *Scorer) RestrictDetectedBehavior(subject *Subject, rule, evidenceID string, observedFrom time.Time) (LearningIncident, error) {
	// The unit-scoped CRITICAL-item rule has its own entry point
	// (RestrictCriticalItem); it is never an org/tenant subject restriction.
	if !qualifiedDatabaseSubject(subject) || !detectedRule(rule) || rule == CriticalItemRule || !validDetectedEvidence(rule, evidenceID) || observedFrom.IsZero() {
		return LearningIncident{}, fmt.Errorf("authenticated bounded detector scope/evidence required")
	}
	scope := IncidentScope{Kind: "application", Organization: subject.Organization, Tenant: subject.Tenant, Application: subject.Application}
	return s.restrictDetected(scope, rule, evidenceID, observedFrom)
}

// RestrictCriticalItem opens (or extends) the unit-scoped learning incident
// for a learned item the Phase L3 tier engine marked CRITICAL. The incident
// covers every executable digest of the unit, so readiness blocks and new
// unit windows are excluded until a signed, reviewed release. evidenceID is
// the (unit, reason class) ID (CriticalItemEvidenceID); it is bound to the
// current release epoch here. Repeats within an epoch never reopen or
// duplicate the incident, and the incident never enters the unreleasable
// evidence-overflow state: beyond maxDetectedEvidence classes it simply
// stays open. After a reviewed release a still-CRITICAL item opens a NEW
// incident. It only tightens learning; it never performs host/process/
// network actions.
// learningIdentityKey: the two shapes a unit-learning subject can have, a
// systemd service unit or a registered workload key. A CRITICAL item on
// either must be able to open (and reload) its learning incident.
func learningIdentityKey(s string) bool {
	return strings.HasSuffix(s, ".service") || IsWorkloadKey(s)
}

func (s *Scorer) RestrictCriticalItem(unit, evidenceID string, observedFrom time.Time) (LearningIncident, error) {
	if !learningIdentityKey(unit) || len(unit) > maxUnitNameBytes || !cleanKey(unit) || !validDetectedEvidence(CriticalItemRule, evidenceID) || observedFrom.IsZero() {
		return LearningIncident{}, fmt.Errorf("unit and bounded critical-item evidence required")
	}
	return s.restrictDetected(IncidentScope{Kind: "application", Application: unit}, CriticalItemRule, evidenceID, observedFrom)
}

func (s *Scorer) restrictDetected(scope IncidentScope, rule, evidenceID string, observedFrom time.Time) (LearningIncident, error) {
	if err := scope.validate(); err != nil {
		return LearningIncident{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.incidentErr != nil {
		return LearningIncident{}, s.incidentErr
	}
	base := evidenceID
	if rule == CriticalItemRule {
		evidenceID = criticalEpochEvidence(s.incidents.Records, scope, base)
	}
	// Known evidence cannot reopen a restriction. Saturated cases cannot be
	// released through the ordinary API, so repeated floods need no disk I/O.
	for _, r := range s.incidents.Records {
		if r.DetectedRule != rule || r.Scope != scope {
			continue
		}
		if r.EvidenceOverflow && r.ReleasedAt.IsZero() {
			return cloneLearningIncident(r), nil
		}
		for _, id := range r.EvidenceIDs {
			if id == evidenceID {
				return cloneLearningIncident(r), nil
			}
		}
	}
	unlock, err := lockIncidentStore(s.cfg.BaselineDir)
	if err != nil {
		s.incidentErr = fmt.Errorf("detector incident writer unavailable: %w", err)
		return LearningIncident{}, s.incidentErr
	}
	defer unlock()
	if err := s.loadIncidentsLocked(); err != nil {
		return LearningIncident{}, err
	}
	if rule == CriticalItemRule {
		evidenceID = criticalEpochEvidence(s.incidents.Records, scope, base)
	}
	active := -1
	for i, r := range s.incidents.Records {
		if r.DetectedRule != rule || r.Scope != scope {
			continue
		}
		for _, id := range r.EvidenceIDs {
			if id == evidenceID {
				return cloneLearningIncident(r), nil
			}
		}
		if r.ReleasedAt.IsZero() {
			active = i
		}
	}
	next := s.incidents
	next.Records = append([]LearningIncident(nil), s.incidents.Records...)
	now := time.Now().UTC()
	if observedFrom.After(now) {
		observedFrom = now
	}
	var incident LearningIncident
	if active >= 0 {
		incident = cloneLearningIncident(next.Records[active])
		if incident.EvidenceOverflow {
			return incident, nil
		} // saturated scopes cannot be released
		if rule == CriticalItemRule && len(incident.EvidenceIDs) >= maxDetectedEvidence {
			// Never saturate: the open incident already restricts the
			// whole unit; it stays releasable through the reviewed path.
			return incident, nil
		}
		if observedFrom.Before(incident.OpenedAt) {
			incident.OpenedAt = observedFrom
		}
		if len(incident.EvidenceIDs) >= maxDetectedEvidence {
			incident.EvidenceOverflow = true
		} else {
			incident.EvidenceIDs = append(incident.EvidenceIDs, evidenceID)
		}
		next.Records[active] = incident
	} else {
		if len(next.Records) >= maxLearningIncidents {
			s.incidentErr = fmt.Errorf("detected incident capacity reached; learning frozen pending audited migration")
			return LearningIncident{}, s.incidentErr
		}
		incident = LearningIncident{ID: ulid.Make().String(), Scope: scope, OpenedAt: observedFrom, Actor: "detector:" + rule, Reason: "detector evidence requires reviewed learning recovery; no physical containment is implied", EvidenceID: evidenceID, DetectedRule: rule, EvidenceIDs: []string{evidenceID}}
		next.Records = append(next.Records, incident)
	}
	if err := s.saveIncidentsLocked(next); err != nil {
		s.incidentErr = fmt.Errorf("detector incident persistence failed: %w", err)
		return LearningIncident{}, s.incidentErr
	}
	if s.approvedRevision == 0 {
		for key, b := range s.baselines {
			if incident.covers(b.subject) {
				s.deleteProfileLocked(key)
			}
		}
	}
	return cloneLearningIncident(incident), nil
}
func (s *Scorer) RestrictRuntimeViolation(e model.Event) (string, error) {
	if e.Execution == nil || !e.Execution.Authenticated || e.Workload == nil || !e.Workload.Authenticated || e.Tags["runtime_contract_violation"] != "true" {
		return "", fmt.Errorf("authenticated runtime deviation required")
	}
	r, err := s.RestrictDetectedBehavior(SubjectFromEvent(e), "runtime.module_sensitive_access", "runtime-report:"+e.Execution.ReportHash, e.Time)
	return r.ID, err
}
func (s *Scorer) RestrictDatabaseVolume(v DatabaseVolumeVerdict) (string, error) {
	if !validDatabaseVerdict(v) {
		return "", fmt.Errorf("valid database volume verdict required")
	}
	rule, evidence := "baseline.database_volume", "database-volume:"
	if v.Detection == databaseShapeNovelty {
		rule, evidence = "baseline.database_shape.novelty", "database-shape:"
	}
	r, err := s.RestrictDetectedBehavior(v.Subject, rule, evidence+v.DeliveryID(), v.Hour)
	return r.ID, err
}
