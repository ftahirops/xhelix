package baseline

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Readiness rule (owner decision 4 + L1 plan): a unit profile is ready for a
// later review phase when at least 7×24h have elapsed since its first observed
// window, it was active on at least 5 distinct UTC days counting ONLY complete
// windows (WindowComplete), and no learning incident scoped to it is open.
// Tiering/review/policy (L3/L4) consume this; L1 only reports it.
const (
	UnitReadyMinDays        = 7
	UnitReadyMinActiveDays  = 5
	UnitDefaultLookbackDays = 14
	UnitMaxLookbackDays     = 90

	// Dossier-level caps (aggregated across windows). Overflow is counted in
	// ProfileDossier.Truncated, never silently dropped.
	dossierMaxDests          = 2048
	dossierMaxInbound        = 1024
	dossierMaxExecs          = 512
	dossierMaxSensitiveFiles = 512
	dossierMaxCounts         = 512
	dossierMaxIncomplete     = 48
	dossierMaxProfiles       = 64
	unitsMaxUnits            = 4096
)

// UnitReadinessPolicy is configurable for tests; zero values use defaults.
type UnitReadinessPolicy struct {
	MinDays       float64
	MinActiveDays int
}

func (p UnitReadinessPolicy) norm() UnitReadinessPolicy {
	if p.MinDays <= 0 {
		p.MinDays = UnitReadyMinDays
	}
	if p.MinActiveDays <= 0 {
		p.MinActiveDays = UnitReadyMinActiveDays
	}
	return p
}

// ProfileReadiness summarises learning progress for one (unit, sha).
type ProfileReadiness struct {
	Unit              string            `json:"unit"`
	SHA256            string            `json:"sha256"`
	ProfileID         string            `json:"profile_id"`
	Assurance         string            `json:"assurance"`
	LearningStarted   time.Time         `json:"learning_started"`
	LastSeen          time.Time         `json:"last_seen"`
	DaysElapsed       float64           `json:"days_elapsed"`
	ActiveDays        int               `json:"active_days"`        // distinct UTC days with >=1 complete window
	ObservedDays      int               `json:"observed_days"`      // distinct UTC days with any window
	Windows           int               `json:"windows"`            // all windows in lookback
	CompleteWindows   int               `json:"complete_windows"`   // counted as evidence
	IncompleteWindows int               `json:"incomplete_windows"` // loss/overflow/partial coverage
	ExcludedWindows   int               `json:"excluded_windows"`   // risk verdict / incident / intel gate
	IncompleteReasons map[string]int    `json:"incomplete_reasons,omitempty"`
	ExclusionReasons  map[string]int    `json:"exclusion_reasons,omitempty"`
	DroppedFeatures   map[string]uint64 `json:"dropped_features,omitempty"`
	OpenIncidents     []string          `json:"open_incidents,omitempty"`
	Ready             bool              `json:"ready"`
	Blockers          []string          `json:"blockers,omitempty"`
	// CriticalItems is the typed count behind the CriticalBlocker readiness
	// blocker (consumers must not recognise it by its text).
	CriticalItems int `json:"critical_items,omitempty"`
	// LookbackTruncated is set when the first window lies at the lookback
	// edge, so learning may have started earlier than reported.
	LookbackTruncated bool `json:"lookback_truncated,omitempty"`
	// TierCounts (Phase L3): items per tier. In a dossier it is computed
	// live; in behavior.units it is the last periodic tier run (TieredAt).
	TierCounts map[string]int `json:"tier_counts,omitempty"`
	TieredAt   time.Time      `json:"tiered_at,omitempty"`

	hours map[int64]*hourRecord
}

// hourRecord merges every persisted record of one (profile, hour). A daemon
// restart, a flush before the hour ended, or an event re-opening an already
// flushed window produces more than one record for the same hour; they count
// as ONE window, complete only when there is exactly one record and it is
// complete (a split window cannot claim loss-free coverage of the hour).
type hourRecord struct {
	hour      time.Time
	records   int
	complete  bool
	excluded  string
	isExclude bool
	reasons   []string
}

// IncidentLookup returns open learning incident IDs for a subject, or an
// error when incident state cannot be read (which blocks readiness).
type IncidentLookup func(*Subject) ([]string, error)

// Reputation is an optional offline annotation hook (pkg/domainrep Lookup).
// It is data only: L1 applies NO tiering.
type Reputation func(query string) *ReputationNote

// ReputationNote is the subset of a reputation verdict shown in dossiers.
type ReputationNote struct {
	Query    string   `json:"query"`
	Strength string   `json:"strength"`
	Lists    []string `json:"lists,omitempty"`
	Reasons  []string `json:"reasons,omitempty"`
	DGAScore float64  `json:"dga_score,omitempty"`
	NRD      bool     `json:"nrd,omitempty"`
	Ranked   bool     `json:"ranked,omitempty"`
}

// DossierOptions selects what to read.
type DossierOptions struct {
	Dir        string
	Unit       string // required for BuildUnitDossier
	SHA256     string // optional filter
	Days       int    // lookback; 0 = 14, max 90
	Now        time.Time
	Policy     UnitReadinessPolicy
	Incidents  IncidentLookup
	Reputation Reputation
	// Tier (Phase L3) annotates every learned item with its tier and
	// reasons. nil leaves the dossier untiered (L1 output unchanged).
	Tier *TierEnv
}

// DestSummary is one outbound destination aggregated across windows.
type DestSummary struct {
	IP              string            `json:"ip"`
	Port            uint16            `json:"port"`
	Proto           string            `json:"proto,omitempty"`
	// Transport is the record's transport identity: tcp | udp | unknown, or
	// "legacy" for evidence collected before transport was part of the
	// learning key (its bytes may merge TCP and UDP; Proto is then only what
	// that old record said, and "" when merged windows disagree). Legacy and
	// unknown records are never an exact tcp/udp tuple: they need
	// recollection (or an owner-supplied protocol) before they can compile.
	Transport       string            `json:"transport,omitempty"`
	Names           []string          `json:"names,omitempty"`
	SNIs            []string          `json:"snis,omitempty"`
	NameMatch      string            `json:"name_match"`   // match | mismatch | unknown
	DirectToIP      string            `json:"direct_to_ip"` // Phase L2.5 tier.DirectToIP: resolved_by_process | not_resolved_observed | unavailable
	Connects        uint64            `json:"connects"`
	ConnectSyscalls uint64            `json:"connect_syscalls"`
	BytesOut        uint64            `json:"bytes_out"`
	BytesIn         uint64            `json:"bytes_in"`
	FirstSeen       time.Time         `json:"first_seen"`
	LastSeen        time.Time         `json:"last_seen"`
	Windows         int               `json:"windows"`
	CompleteWindows int               `json:"complete_windows"`
	ActiveDays      int               `json:"active_days"` // complete windows only
	Reputation      []*ReputationNote `json:"reputation,omitempty"`
	// Phase L3 per-item flags and tier (omitted when untiered).
	Signals     map[string]uint64 `json:"signals,omitempty"`
	Tier        tier.Tier         `json:"tier,omitempty"`
	TierReasons []tier.Reason     `json:"tier_reasons,omitempty"`
	days        map[string]bool
	src         itemSources
	combo       string
}

// InboundSummary is accepted-connection volume per local port + peer bucket.
type InboundSummary struct {
	Proto       string        `json:"proto"`
	LocalPort   uint16        `json:"local_port"`
	PeerClass   string        `json:"peer_class"`
	Bucket      string        `json:"bucket"`
	Accepts     uint64        `json:"accepts"`
	BytesIn     uint64        `json:"bytes_in"`
	BytesOut    uint64        `json:"bytes_out"`
	FirstSeen   time.Time     `json:"first_seen"`
	LastSeen    time.Time     `json:"last_seen"`
	Windows     int           `json:"windows"`
	Tier        tier.Tier     `json:"tier,omitempty"`
	TierReasons []tier.Reason `json:"tier_reasons,omitempty"`
}

// ExecSummary is one executed (sha, path) with its argv shapes.
type ExecSummary struct {
	SHA256      string            `json:"sha256"`
	Path        string            `json:"path"`
	Count       uint64            `json:"count"`
	ParentSHAs  []string          `json:"parent_shas,omitempty"`
	ParentComms []string          `json:"parent_comms,omitempty"`
	Shapes      map[string]uint64 `json:"shapes,omitempty"`
	ShapesOther uint64            `json:"shapes_other,omitempty"`
	Windows     int               `json:"windows"`
	Signals     map[string]uint64 `json:"signals,omitempty"`
	Tier        tier.Tier         `json:"tier,omitempty"`
	TierReasons []tier.Reason     `json:"tier_reasons,omitempty"`
	src         itemSources
}

// CountSummary is a keyed counter with window coverage.
type CountSummary struct {
	Key         string        `json:"key"`
	Count       uint64        `json:"count"`
	Windows     int           `json:"windows"`
	Tier        tier.Tier     `json:"tier,omitempty"`
	TierReasons []tier.Reason `json:"tier_reasons,omitempty"`
	combo       string
}

// SensitiveFileSummary is one exact sensitive path.
type SensitiveFileSummary struct {
	Path        string        `json:"path"`
	Class       string        `json:"class"`
	Reads       uint64        `json:"reads"`
	Writes      uint64        `json:"writes"`
	Windows     int           `json:"windows"`
	Tier        tier.Tier     `json:"tier,omitempty"`
	TierReasons []tier.Reason `json:"tier_reasons,omitempty"`
	combo       string
}

// IncompleteWindow lists one window excluded from evidence.
type IncompleteWindow struct {
	Hour     time.Time `json:"hour"`
	Reasons  []string  `json:"reasons,omitempty"`
	Excluded string    `json:"excluded,omitempty"`
}

// ProfileDossier is the complete learned record for one (unit, sha).
type ProfileDossier struct {
	Readiness   ProfileReadiness  `json:"readiness"`
	ExePaths    []string          `json:"exe_paths,omitempty"`
	ShaSources  map[string]uint64 `json:"sha_sources,omitempty"`
	Events      uint64            `json:"events"`
	Outbound    []*DestSummary    `json:"outbound,omitempty"`
	ListenPorts []CountSummary    `json:"listen_ports,omitempty"`
	Inbound     []*InboundSummary `json:"inbound,omitempty"`
	Execs       []*ExecSummary    `json:"execs,omitempty"` // images executed as this profile
	// ChildExecs are execs (in any profile of the unit) whose parent was
	// this profile's digest: "what this binary spawns".
	ChildExecs     []*ExecSummary         `json:"child_execs,omitempty"`
	FileAccess     []CountSummary         `json:"file_access,omitempty"`
	SensitiveFiles []SensitiveFileSummary `json:"sensitive_files,omitempty"`
	SecretAccess   []CountSummary         `json:"secret_access,omitempty"`
	DBOps          []CountSummary         `json:"db_ops,omitempty"`
	UIDs           map[uint32]uint64      `json:"uids,omitempty"`
	Families       []CountSummary         `json:"families,omitempty"` // sensor / sensor:kind
	FleetEndpoints []CountSummary         `json:"fleet_endpoints,omitempty"`
	// HourOfDay: events per UTC hour-of-day; HourWindows: windows per hour.
	HourOfDay             [24]uint64         `json:"hour_of_day"`
	HourWindows           [24]int            `json:"hour_windows"`
	UnattributedFlowBytes uint64             `json:"unattributed_flow_bytes,omitempty"`
	Incomplete            []IncompleteWindow `json:"incomplete,omitempty"`
	Truncated             map[string]uint64  `json:"truncated,omitempty"`
	// Items is the flat tiered item list (behavior.items); not repeated in
	// the dossier JSON, where each item carries its tier inline.
	Items []*TieredItem `json:"-"`

	tierEnv   *TierEnv
	baseSig   tier.Signals // profile-level signals of the last tierItems pass (owner items)
	baseSet   bool
	destClass map[string]destVerdict
	hourSeen  map[int64]bool
	dests     map[string]*DestSummary
	inbound   map[string]*InboundSummary
	execs     map[string]*ExecSummary
	counts    map[string]map[string]*CountSummary
	sensitive map[string]*SensitiveFileSummary
	exePaths  map[string]bool
}

// UnitDossier is the response of behavior.dossier.
type UnitDossier struct {
	Unit            string            `json:"unit"`
	IdentitySource  string            `json:"identity_source"`
	Fidelity        string            `json:"fidelity"`
	Assurance       string            `json:"assurance"`
	GeneratedAt     time.Time         `json:"generated_at"`
	LookbackDays    int               `json:"lookback_days"`
	Policy          string            `json:"readiness_policy"`
	Profiles        []*ProfileDossier `json:"profiles"`
	ProfilesOmitted int               `json:"profiles_omitted,omitempty"`
	HistoryErrors   []string          `json:"history_errors,omitempty"`
}

// UnitSummary is one row of behavior.units.
type UnitSummary struct {
	Unit            string              `json:"unit"`
	LearningStarted time.Time           `json:"learning_started"`
	LastSeen        time.Time           `json:"last_seen"`
	ReadyProfiles   int                 `json:"ready_profiles"`
	Profiles        []*ProfileReadiness `json:"profiles"`
	// ProfilesOmitted: distinct digests beyond the per-unit report cap.
	ProfilesOmitted int `json:"profiles_omitted,omitempty"`
}

// UnitsReport is the response of behavior.units.
type UnitsReport struct {
	Assurance     string         `json:"assurance"`
	GeneratedAt   time.Time      `json:"generated_at"`
	LookbackDays  int            `json:"lookback_days"`
	Policy        string         `json:"readiness_policy"`
	Units         []*UnitSummary `json:"units"`
	UnitsOmitted  int            `json:"units_omitted,omitempty"`
	HistoryErrors []string       `json:"history_errors,omitempty"`
}

func lookbackDays(d int) int {
	if d <= 0 {
		return UnitDefaultLookbackDays
	}
	if d > UnitMaxLookbackDays {
		return UnitMaxLookbackDays
	}
	return d
}

// WalkUnitHistory streams unit windows in [now-days, now] from dir. A file
// that cannot be read is reported (never silently skipped); windows decoded
// before an error in that file are still visited. A torn trailing record in
// today's plain file (concurrent append) is reported as a warning only.
func WalkUnitHistory(dir string, now time.Time, days int, visit func(*Window)) (errs []string, fatal error) {
	if err := ValidateEvidenceDirectory(dir); err != nil {
		return nil, fmt.Errorf("unit learning store unavailable: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	from := now.UTC().AddDate(0, 0, -lookbackDays(days))
	cutoff := from.Format("2006-01-02")
	today := now.UTC().Format("2006-01-02")
	var files []string
	for _, e := range entries {
		name := e.Name()
		if len(name) < 10 || !(strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.gz")) || name[:10] < cutoff {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	for _, name := range files {
		err := walkHistory(filepath.Join(dir, name), func(w Window) {
			if !IsUnitSubject(w.Subject) || w.Hour.Before(from.Truncate(time.Hour)) || w.Hour.After(now) {
				return
			}
			visit(&w)
		})
		if err == nil {
			continue
		}
		if name[:10] == today && strings.HasSuffix(name, ".jsonl") && (errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected EOF")) {
			errs = append(errs, "warning: "+name+": torn trailing record (concurrent append)")
			continue
		}
		errs = append(errs, name+": "+err.Error())
	}
	return errs, nil
}

func newReadiness(unit, sha string) *ProfileReadiness {
	return &ProfileReadiness{Unit: unit, SHA256: sha, ProfileID: UnitProfileKey(unit, sha), Assurance: UnitAssuranceLabel, hours: map[int64]*hourRecord{}}
}

// hourComplete reports whether the merged (profile, hour) is clean evidence.
func (r *ProfileReadiness) hourComplete(hour time.Time) bool {
	h := r.hours[hour.Unix()]
	return h != nil && h.complete && h.records == 1
}

func (r *ProfileReadiness) add(w *Window) {
	if r.LearningStarted.IsZero() || w.Hour.Before(r.LearningStarted) {
		r.LearningStarted = w.Hour
	}
	if end := hourEnd(w.Hour); end.After(r.LastSeen) {
		r.LastSeen = end
	}
	for k, v := range w.DroppedFeatures {
		if r.DroppedFeatures == nil {
			r.DroppedFeatures = map[string]uint64{}
		}
		r.DroppedFeatures[k] += v
	}
	h := r.hours[w.Hour.Unix()]
	if h == nil {
		h = &hourRecord{hour: w.Hour.UTC(), complete: true}
		r.hours[w.Hour.Unix()] = h
	}
	h.records++
	switch {
	case WindowComplete(w):
	case w.LearningExcluded:
		h.complete = false
		if !h.isExclude {
			h.isExclude, h.excluded = true, clip(w.LearningExclusionReason, 128)
		}
	default:
		h.complete = false
		reasons := w.IncompleteReasons
		if len(reasons) == 0 {
			reasons = []string{"validity_unrecorded"}
		}
		for _, reason := range reasons {
			h.reasons, _ = appendBounded(h.reasons, reason, unitMaxReasons)
		}
	}
}

// tally derives window/day counts from the merged hours.
func (r *ProfileReadiness) tally() {
	r.Windows, r.CompleteWindows, r.IncompleteWindows, r.ExcludedWindows = 0, 0, 0, 0
	r.IncompleteReasons, r.ExclusionReasons = nil, nil
	days, completeDays := map[string]bool{}, map[string]bool{}
	for _, h := range r.hours {
		day := h.hour.Format("2006-01-02")
		days[day] = true
		r.Windows++
		switch {
		case h.complete && h.records == 1:
			r.CompleteWindows++
			completeDays[day] = true
		case h.isExclude:
			r.ExcludedWindows++
			if r.ExclusionReasons == nil {
				r.ExclusionReasons = map[string]int{}
			}
			if _, ok := r.ExclusionReasons[h.excluded]; ok || len(r.ExclusionReasons) < 32 {
				r.ExclusionReasons[h.excluded]++
			}
		default:
			r.IncompleteWindows++
			if r.IncompleteReasons == nil {
				r.IncompleteReasons = map[string]int{}
			}
			reasons := h.reasons
			if h.records > 1 {
				reasons = append(append([]string(nil), reasons...), "duplicate_window_records")
			}
			for _, reason := range reasons {
				if _, ok := r.IncompleteReasons[reason]; ok || len(r.IncompleteReasons) < 32 {
					r.IncompleteReasons[reason]++
				}
			}
		}
	}
	r.ActiveDays = len(completeDays)
	r.ObservedDays = len(days)
}

func (r *ProfileReadiness) finish(now time.Time, lookbackStart time.Time, policy UnitReadinessPolicy, incidents IncidentLookup) {
	policy = policy.norm()
	r.tally()
	if !r.LearningStarted.IsZero() {
		r.DaysElapsed = float64(int(now.Sub(r.LearningStarted).Hours()/24*100)) / 100
		r.LookbackTruncated = !r.LearningStarted.After(lookbackStart.Truncate(time.Hour).Add(time.Hour))
	}
	if r.DaysElapsed < policy.MinDays {
		r.Blockers = append(r.Blockers, fmt.Sprintf("learning duration %.2f days < %.0f required", r.DaysElapsed, policy.MinDays))
	}
	if r.ActiveDays < policy.MinActiveDays {
		r.Blockers = append(r.Blockers, fmt.Sprintf("complete active days %d < %d required (observed days %d; incomplete windows %d; excluded windows %d)", r.ActiveDays, policy.MinActiveDays, r.ObservedDays, r.IncompleteWindows, r.ExcludedWindows))
	}
	if incidents == nil {
		r.Blockers = append(r.Blockers, "learning incident state unavailable")
	} else if ids, err := incidents(UnitSubject(r.Unit, r.SHA256)); err != nil {
		r.Blockers = append(r.Blockers, "learning incident state unavailable: "+err.Error())
	} else if len(ids) > 0 {
		r.OpenIncidents = ids
		for _, id := range ids {
			r.Blockers = append(r.Blockers, "open learning incident "+id)
		}
	}
	r.Ready = len(r.Blockers) == 0
}

// ReadinessFromWindows computes readiness for one profile from its windows.
// Exposed for tests and later phases (L3/L4).
func ReadinessFromWindows(unit, sha string, windows []*Window, now time.Time, lookback int, policy UnitReadinessPolicy, incidents IncidentLookup) ProfileReadiness {
	r := newReadiness(unit, sha)
	for _, w := range windows {
		r.add(w)
	}
	r.finish(now, now.UTC().AddDate(0, 0, -lookbackDays(lookback)), policy, incidents)
	return *r
}

func policyString(p UnitReadinessPolicy) string {
	p = p.norm()
	return fmt.Sprintf(">=%.0f days since learning started AND >=%d distinct UTC days with a complete window (zero telemetry loss across the window) AND no open learning incident", p.MinDays, p.MinActiveDays)
}

// BuildUnitsReport lists every unit with learned profiles and their readiness.
func BuildUnitsReport(opt DossierOptions) (*UnitsReport, error) {
	now := opt.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := lookbackDays(opt.Days)
	profiles := map[string]*ProfileReadiness{}
	omitted := map[string]bool{}
	units := map[string]bool{}
	perUnit := map[string]int{}
	profilesOmitted := map[string]map[string]bool{}
	errs, err := WalkUnitHistory(opt.Dir, now, days, func(w *Window) {
		unit, sha := w.Subject.Application, w.Subject.Version
		if opt.Unit != "" && unit != opt.Unit {
			return
		}
		key := unit + "\x00" + sha
		r := profiles[key]
		if r == nil {
			if !units[unit] && len(units) >= unitsMaxUnits {
				omitted[unit] = true
				return
			}
			if perUnit[unit] >= dossierMaxProfiles {
				if profilesOmitted[unit] == nil {
					profilesOmitted[unit] = map[string]bool{}
				}
				profilesOmitted[unit][sha] = true
				return
			}
			units[unit] = true
			perUnit[unit]++
			r = newReadiness(unit, sha)
			profiles[key] = r
		}
		r.add(w)
	})
	if err != nil {
		return nil, err
	}
	byUnit := map[string]*UnitSummary{}
	for _, r := range profiles {
		r.finish(now, now.AddDate(0, 0, -days), opt.Policy, opt.Incidents)
		u := byUnit[r.Unit]
		if u == nil {
			u = &UnitSummary{Unit: r.Unit, ProfilesOmitted: len(profilesOmitted[r.Unit])}
			byUnit[r.Unit] = u
		}
		u.Profiles = append(u.Profiles, r)
		if u.LearningStarted.IsZero() || r.LearningStarted.Before(u.LearningStarted) {
			u.LearningStarted = r.LearningStarted
		}
		if r.LastSeen.After(u.LastSeen) {
			u.LastSeen = r.LastSeen
		}
		if r.Ready {
			u.ReadyProfiles++
		}
	}
	rep := &UnitsReport{Assurance: UnitAssuranceLabel, GeneratedAt: now, LookbackDays: days, Policy: policyString(opt.Policy), HistoryErrors: errs, UnitsOmitted: len(omitted)}
	for _, u := range byUnit {
		sort.Slice(u.Profiles, func(i, j int) bool { return u.Profiles[i].LastSeen.After(u.Profiles[j].LastSeen) })
		rep.Units = append(rep.Units, u)
	}
	sort.Slice(rep.Units, func(i, j int) bool { return rep.Units[i].Unit < rep.Units[j].Unit })
	return rep, nil
}

// BuildUnitDossier aggregates every window of one unit into a detailed
// per-profile behaviour record.
func BuildUnitDossier(opt DossierOptions) (*UnitDossier, error) {
	if opt.Unit == "" {
		return nil, fmt.Errorf("unit required")
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := lookbackDays(opt.Days)
	d := &UnitDossier{Unit: opt.Unit, IdentitySource: UnitIdentitySource, Fidelity: UnitFidelity, Assurance: UnitAssuranceLabel, GeneratedAt: now, LookbackDays: days, Policy: policyString(opt.Policy)}
	profiles := map[string]*ProfileDossier{}
	omitted := map[string]bool{}
	match := func(w *Window) bool {
		return w.Subject.Application == opt.Unit && (opt.SHA256 == "" || w.Subject.Version == opt.SHA256)
	}
	// Pass 1: merge every (profile, hour) record into readiness.
	errs, err := WalkUnitHistory(opt.Dir, now, days, func(w *Window) {
		if !match(w) {
			return
		}
		sha := w.Subject.Version
		p := profiles[sha]
		if p == nil {
			if len(profiles) >= dossierMaxProfiles {
				omitted[sha] = true
				return
			}
			p = newProfileDossier(opt.Unit, sha)
			p.tierEnv = opt.Tier
			profiles[sha] = p
		}
		p.Readiness.add(w)
	})
	if err != nil {
		return nil, err
	}
	// Pass 2: features, attributed with the merged per-hour completeness.
	// Records appended between the passes have no pass-1 hour and are
	// therefore never counted as complete.
	errs2, err := WalkUnitHistory(opt.Dir, now, days, func(w *Window) {
		if !match(w) {
			return
		}
		if p := profiles[w.Subject.Version]; p != nil {
			p.addFeatures(w)
		}
	})
	if err != nil {
		return nil, err
	}
	d.HistoryErrors = mergeErrs(errs, errs2)
	d.ProfilesOmitted = len(omitted)
	for _, p := range profiles {
		p.Readiness.finish(now, now.AddDate(0, 0, -days), opt.Policy, opt.Incidents)
		p.finish(opt.Reputation)
		d.Profiles = append(d.Profiles, p)
	}
	for _, parent := range d.Profiles {
		for _, p := range d.Profiles {
			for _, x := range p.Execs {
				for _, ps := range x.ParentSHAs {
					if ps == parent.Readiness.SHA256 {
						parent.ChildExecs = append(parent.ChildExecs, x)
						break
					}
				}
			}
		}
	}
	if opt.Tier != nil {
		for _, p := range d.Profiles {
			p.tierItems(opt.Unit)
		}
	}
	sort.Slice(d.Profiles, func(i, j int) bool {
		a, b := d.Profiles[i].Readiness, d.Profiles[j].Readiness
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return d.Profiles[i].Events > d.Profiles[j].Events
	})
	return d, nil
}

func mergeErrs(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range append(append([]string(nil), a...), b...) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

func newProfileDossier(unit, sha string) *ProfileDossier {
	return &ProfileDossier{Readiness: *newReadiness(unit, sha), hourSeen: map[int64]bool{}, dests: map[string]*DestSummary{}, inbound: map[string]*InboundSummary{}, execs: map[string]*ExecSummary{}, counts: map[string]map[string]*CountSummary{}, sensitive: map[string]*SensitiveFileSummary{}, exePaths: map[string]bool{}}
}

func (p *ProfileDossier) trunc(feature string) {
	if p.Truncated == nil {
		p.Truncated = map[string]uint64{}
	}
	p.Truncated[feature]++
}

func (p *ProfileDossier) count(class, key string, n uint64) {
	m := p.counts[class]
	if m == nil {
		m = map[string]*CountSummary{}
		p.counts[class] = m
	}
	c := m[key]
	if c == nil {
		if len(m) >= dossierMaxCounts {
			p.trunc(class)
			return
		}
		c = &CountSummary{Key: key}
		m[key] = c
	}
	c.Count += n
	c.Windows++
}

func mergeList(list []string, more []string, max int) []string {
	for _, v := range more {
		list, _ = appendBounded(list, v, max)
	}
	return list
}

// addFeatures folds one window's features into the dossier. It runs in a
// second pass, after every record has been merged into p.Readiness, so
// "complete" here is the MERGED (profile, hour) state.
func (p *ProfileDossier) addFeatures(w *Window) {
	complete := p.Readiness.hourComplete(w.Hour)
	day := w.Hour.UTC().Format("2006-01-02")
	h := w.Hour.UTC().Hour()
	p.HourOfDay[h] += w.Events
	if !p.hourSeen[w.Hour.Unix()] {
		p.hourSeen[w.Hour.Unix()] = true
		p.HourWindows[h]++
	}
	p.Events += w.Events
	p.UnattributedFlowBytes += w.UnattributedFlowBytes
	for path := range w.ExePaths {
		if len(p.exePaths) < unitMaxExePaths*4 {
			p.exePaths[path] = true
		}
	}
	for k, v := range w.ShaSources {
		if p.ShaSources == nil {
			p.ShaSources = map[string]uint64{}
		}
		p.ShaSources[k] += v
	}
	for key, s := range w.NetOut {
		d := p.dests[key]
		if d == nil {
			if len(p.dests) >= dossierMaxDests {
				p.trunc("outbound")
				continue
			}
			d = &DestSummary{IP: s.IP, Port: s.Port, Transport: s.Transport, Proto: s.Proto, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, days: map[string]bool{}}
			if s.Transport == "" {
				d.Transport = TransportLegacy
			}
			p.dests[key] = d
		} else if d.Transport == TransportLegacy && d.Proto != s.Proto {
			// Legacy windows disagree on the protocol: the record merges
			// transports and no protocol is chosen (no "prefer TCP").
			d.Proto = ""
		}
		d.Names = mergeList(d.Names, s.Names, 8)
		d.SNIs = mergeList(d.SNIs, s.SNIs, 8)
		d.Signals = mergeCounts(d.Signals, s.Signals)
		d.src.add(w)
		d.Connects += s.Connects
		d.ConnectSyscalls += s.ConnectSyscalls
		d.BytesOut += s.BytesOut
		d.BytesIn += s.BytesIn
		if s.FirstSeen.Before(d.FirstSeen) {
			d.FirstSeen = s.FirstSeen
		}
		d.LastSeen = maxTime(d.LastSeen, s.LastSeen)
		d.Windows++
		if complete {
			d.CompleteWindows++
			d.days[day] = true
		}
	}
	for key, s := range w.NetIn {
		in := p.inbound[key]
		if in == nil {
			if len(p.inbound) >= dossierMaxInbound {
				p.trunc("inbound")
				continue
			}
			in = &InboundSummary{Proto: s.Proto, LocalPort: s.LocalPort, PeerClass: s.PeerClass, Bucket: s.Bucket, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen}
			p.inbound[key] = in
		}
		in.Accepts += s.Accepts
		in.BytesIn += s.BytesIn
		in.BytesOut += s.BytesOut
		if s.FirstSeen.Before(in.FirstSeen) {
			in.FirstSeen = s.FirstSeen
		}
		in.LastSeen = maxTime(in.LastSeen, s.LastSeen)
		in.Windows++
	}
	for key, s := range w.Execs {
		x := p.execs[key]
		if x == nil {
			if len(p.execs) >= dossierMaxExecs {
				p.trunc("execs")
				continue
			}
			x = &ExecSummary{SHA256: s.SHA256, Path: s.Path, Shapes: map[string]uint64{}}
			p.execs[key] = x
		}
		x.Count += s.Count
		x.ParentSHAs = mergeList(x.ParentSHAs, s.ParentSHAs, 8)
		x.ParentComms = mergeList(x.ParentComms, s.ParentComms, 8)
		for shape, n := range s.Shapes {
			if _, ok := x.Shapes[shape]; ok || len(x.Shapes) < 16 {
				x.Shapes[shape] += n
			} else {
				x.ShapesOther += n
			}
		}
		x.ShapesOther += s.ShapesOther
		x.Windows++
		x.Signals = mergeCounts(x.Signals, s.Signals)
		x.src.add(w)
	}
	for path, s := range w.SensitiveFiles {
		f := p.sensitive[path]
		if f == nil {
			if len(p.sensitive) >= dossierMaxSensitiveFiles {
				p.trunc("sensitive_files")
				continue
			}
			f = &SensitiveFileSummary{Path: path, Class: s.Class}
			p.sensitive[path] = f
		}
		f.Reads += s.Reads
		f.Writes += s.Writes
		f.Windows++
	}
	for k, v := range w.ListenPorts {
		p.count("listen_ports", k, v)
	}
	for k, v := range w.FileAccess {
		p.count("file_access", k, v)
	}
	for k, v := range w.SecretAccess {
		p.count("secret_access", k, v)
	}
	for k, v := range w.DBOps {
		p.count("db_ops", k, v)
	}
	for k, v := range w.Syscalls {
		p.count("families", k, v)
	}
	for k, v := range w.Endpoints {
		p.count("fleet_endpoints", k, v)
	}
	if p.tierEnv != nil {
		p.noteWindowCombos(w)
	}
	for uid, n := range w.UIDs {
		if p.UIDs == nil {
			p.UIDs = map[uint32]uint64{}
		}
		if _, ok := p.UIDs[uid]; ok || len(p.UIDs) < 64 {
			p.UIDs[uid] += n
		}
	}
}

// NameMatch compares what the process resolved with what it sent in SNI:
// "match" when an SNI equals a resolved name, "mismatch" when both are known
// and none equal, "unknown" otherwise. (The IP itself is matched to a name by
// construction: a Name is recorded only when this process's own DNS answer
// for that name contained the IP.)
func NameMatch(names, snis []string) string {
	if len(names) == 0 || len(snis) == 0 {
		return "unknown"
	}
	for _, s := range snis {
		for _, n := range names {
			if s == n {
				return "match"
			}
		}
	}
	return "mismatch"
}

func sortedCounts(m map[string]*CountSummary) []CountSummary {
	out := make([]CountSummary, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (p *ProfileDossier) finish(rep Reputation) {
	for _, h := range p.Readiness.hours {
		if h.complete && h.records == 1 {
			continue
		}
		if len(p.Incomplete) >= dossierMaxIncomplete {
			p.trunc("incomplete_windows")
			continue
		}
		reasons := h.reasons
		if h.records > 1 {
			reasons = append(append([]string(nil), reasons...), "duplicate_window_records")
		}
		p.Incomplete = append(p.Incomplete, IncompleteWindow{Hour: h.hour, Reasons: reasons, Excluded: h.excluded})
	}
	for path := range p.exePaths {
		p.ExePaths = append(p.ExePaths, path)
	}
	sort.Strings(p.ExePaths)
	for _, d := range p.dests {
		d.ActiveDays = len(d.days)
		d.NameMatch = NameMatch(d.Names, d.SNIs)
		d.DirectToIP = tier.DirectToIP(d.IP, d.Port, d.Names, d.src.dnsAttributed())
		if rep != nil {
			if n := rep(d.IP); n != nil {
				d.Reputation = append(d.Reputation, n)
			}
			for _, name := range append(append([]string(nil), d.Names...), d.SNIs...) {
				if n := rep(name); n != nil {
					d.Reputation = append(d.Reputation, n)
				}
			}
		}
		p.Outbound = append(p.Outbound, d)
	}
	sort.Slice(p.Outbound, func(i, j int) bool {
		a, b := p.Outbound[i], p.Outbound[j]
		if a.Connects+a.ConnectSyscalls != b.Connects+b.ConnectSyscalls {
			return a.Connects+a.ConnectSyscalls > b.Connects+b.ConnectSyscalls
		}
		if a.IP != b.IP || a.Port != b.Port {
			return a.IP+fmt.Sprint(a.Port) < b.IP+fmt.Sprint(b.Port)
		}
		return a.Transport < b.Transport
	})
	for _, in := range p.inbound {
		p.Inbound = append(p.Inbound, in)
	}
	sort.Slice(p.Inbound, func(i, j int) bool {
		a, b := p.Inbound[i], p.Inbound[j]
		if a.LocalPort != b.LocalPort {
			return a.LocalPort < b.LocalPort
		}
		return a.Accepts > b.Accepts
	})
	for _, x := range p.execs {
		if len(x.Shapes) == 0 {
			x.Shapes = nil
		}
		p.Execs = append(p.Execs, x)
	}
	sort.Slice(p.Execs, func(i, j int) bool { return p.Execs[i].Count > p.Execs[j].Count })
	for _, f := range p.sensitive {
		p.SensitiveFiles = append(p.SensitiveFiles, *f)
	}
	sort.Slice(p.SensitiveFiles, func(i, j int) bool { return p.SensitiveFiles[i].Path < p.SensitiveFiles[j].Path })
	p.ListenPorts = sortedCounts(p.counts["listen_ports"])
	p.FileAccess = sortedCounts(p.counts["file_access"])
	p.SecretAccess = sortedCounts(p.counts["secret_access"])
	p.DBOps = sortedCounts(p.counts["db_ops"])
	p.Families = sortedCounts(p.counts["families"])
	p.FleetEndpoints = sortedCounts(p.counts["fleet_endpoints"])
	sort.Slice(p.Incomplete, func(i, j int) bool { return p.Incomplete[i].Hour.After(p.Incomplete[j].Hour) })
}

// OpenLearningIncidentIDs returns unreleased learning incidents whose scope
// covers subject. Host-scoped incidents cover every unit.
func (s *Scorer) OpenLearningIncidentIDs(subject *Subject) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureIncidentsLocked(); err != nil {
		return nil, err
	}
	if s.incidentErr != nil {
		return nil, s.incidentErr
	}
	var ids []string
	for _, r := range s.incidents.Records {
		if r.ReleasedAt.IsZero() && r.covers(subject) {
			ids = append(ids, r.ID)
		}
	}
	return ids, nil
}

// UnitLearningAllowedRange reports whether any learning incident scoped to
// subject (including retained released intervals) overlaps [from, to]. Unit
// windows are re-checked over their whole hour at finalize.
func (s *Scorer) UnitLearningAllowedRange(subject *Subject, from, to time.Time) error {
	if from.IsZero() || !from.Before(to) {
		return fmt.Errorf("valid learning evidence interval required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureIncidentsLocked(); err != nil {
		return err
	}
	return s.learningIncidentLocked(subject, from, to)
}

// UnitLearningAllowed is the unit-learning incident gate: a learning incident
// whose scope covers the unit (application = unit name, or host) excludes the
// event, including retained released intervals. Unlike LearningAllowed it is
// not coupled to the signed-intent approval state.
func (s *Scorer) UnitLearningAllowed(subject *Subject, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureIncidentsLocked(); err != nil {
		return err
	}
	return s.learningIncidentLocked(subject, at, at.Add(time.Nanosecond))
}
