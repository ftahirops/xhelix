package baseline

import (
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

// Scorer compares incoming Windows against a learned union-baseline
// of "what this binary normally does". It emits Verdicts when a
// window contains endpoints, children, or file_writes that are not in
// the baseline.
//
// Set-diff is the cheapest useful anomaly detector and the right
// starting point. Per-binary feature unions over a 7-day window catch:
//
//   - new outbound destinations a binary has never connected to
//   - new child processes a binary has never spawned
//   - new file paths a binary has never written
//
// We deliberately do NOT use ML in Phase 2. Statistics first, ML
// later — only after this proves itself in production.
//
// False-positive controls (stack the four together; alone they each
// are too noisy):
//
//   - Warmup: no scoring during the first WarmupHours of observation
//     for a given binary, so a brand-new binary doesn't fire on every
//     feature.
//   - Hysteresis: a feature must appear in N consecutive windows
//     before its anomaly is reported. Single-blip noise is suppressed.
//   - Required-evidence: configure the scorer to require K of the M
//     feature classes to be anomalous before emitting a Verdict.
//   - Operator feedback: caller can call MarkBenign(binary, feature)
//     after triage; that feature is added to the baseline so future
//     scoring won't fire on it.
type Scorer struct {
	reviewEvidenceHash              string
	reviewEvidenceSet               bool
	checkpointWriter                func(string, []byte) error // per-instance fault injection; nil uses durable filesystem writer
	proposals                       ProposalStore
	proposalErr                     error
	approvedProposals               []string
	incidents                       IncidentState
	incidentsLoaded                 bool
	incidentErr                     error
	cfg                             ScorerConfig
	approvedRevision                uint64
	approvedHash                    string
	approvedAt                      time.Time
	approvalReceipt                 *ApprovalReceipt
	sealingRemoteAnchor             *RemoteApprovalAnchor
	approvedWorkflowCatalogRevision uint64
	approvedWorkflowCatalogHash     string
	workflowHourEntries             int
	approvalBlocked                 bool
	evidenceBlocked                 bool
	approvedWorkflows               []string
	authorization                   *Authorization
	capacityBlocked                 bool
	fleetRareBlocked                bool

	mu                       sync.RWMutex
	baselines                map[string]*binaryBaseline
	repeats                  map[string]map[string]int      // binary → feature → consecutive seen
	fleetRare                map[string]map[string]struct{} // binary → set of fleet-rare endpoints
	fleetRareEntries         int
	stateEntries             int // features retained across all profiles
	repeatEntries            int
	capacityRevision         uint64
	inventory                *budget.Inventory
	inventoryBytes           int64
	inventoryEntries         uint64
	inventoryErr             error
	incidentInventoryBytes   int64
	incidentInventoryEntries uint64
}

// ScorerConfig tunes the scorer.
type ScorerConfig struct {
	// Inventory optionally accounts retained scorer state against shared
	// process-wide budgets. Nil preserves standalone behavior.
	Inventory                    *budget.Inventory
	NegativeAdmission            func(AdmissionIndicators) error
	NegativeRevision             func() (uint64, error)
	ExternalHealth               func() error
	RequiredEvidencePolicy       string
	EvidenceStamp                func() (string, error)
	RequireAuthenticatedIdentity bool
	RequireSignedApprovals       bool
	RequireRemoteApprovalAnchor  bool
	ApprovalTarget               string
	ApprovalKeys                 map[string]ed25519.PublicKey
	WorkflowCatalog              *SignedWorkflowCatalog
	WorkflowCatalogKeys          map[string]ed25519.PublicKey
	RequireWorkflowCatalog       bool
	WorkflowCatalogError         string

	// BaselineDir is the JSONL directory the scorer reads from to
	// build its baseline. Typically the same dir Store writes to.
	BaselineDir string
	// LookbackDays is how many days of historical windows to fold
	// into the baseline at rebuild time. Default 7.
	LookbackDays int
	// WarmupHours is how many hours a binary must have been observed
	// before it becomes scoring-eligible. Default 24.
	WarmupHours int
	// HysteresisN: a feature must appear in N consecutive *new* windows
	// before its anomaly is reported. Default 2.
	HysteresisN int
	// MinFeatureClasses: a Verdict requires this many feature classes
	// (endpoint / child / file_write) to be anomalous. Default 1.
	MinFeatureClasses int
	// MaxProfiles, MaxStateEntries and MaxStateKeyBytes bound the scorer's
	// retained baseline state. Capacity loss blocks approval instead of
	// silently truncating a candidate.
	MaxProfiles         int
	MaxStateEntries     int
	MaxStateKeyBytes    int
	MaxRepeatEntries    int
	MaxFleetRareEntries int
	// IgnoreBinaries are never scored. Default empty.
	IgnoreBinaries map[string]bool
}

const (
	defaultScorerMaxProfiles         = 512
	maxScorerMaxProfiles             = 4096
	defaultScorerMaxStateEntries     = 32768
	maxScorerMaxStateEntries         = 65536
	defaultScorerMaxKeyBytes         = 1024
	maxScorerMaxKeyBytes             = 4096
	defaultScorerMaxRepeatEntries    = 8192
	maxScorerMaxRepeatEntries        = 16384
	defaultScorerMaxFleetRareEntries = 8192
	maxScorerMaxFleetRareEntries     = 16384
	maxWorkflowHourEntries           = 32768
)

// binaryBaseline holds the learned "union of seen features" per binary.
type binaryBaseline struct {
	artifactSHAs                 map[string]struct{}
	binary                       string
	firstSeen                    time.Time // earliest window hour observed
	lastSeen                     time.Time
	endpoints                    map[string]struct{}
	children                     map[string]struct{}
	fileWrites                   map[string]struct{}
	syscalls                     map[string]struct{}
	totalEvents                  uint64
	totalWindows                 int
	successfulWorkflowExecutions uint64
	successfulWorkflowWindows    uint64
	workflowHours                map[int64]uint64
	incomplete                   bool
	subject                      *Subject
}

// Verdict is one anomaly report.
type Verdict struct {
	ReferenceUnavailable bool      `json:"reference_unavailable,omitempty"`
	AttributionUnknown   bool      `json:"attribution_unknown,omitempty"`
	LearningFrozen       bool      `json:"learning_frozen,omitempty"`
	EvidenceIncomplete   bool      `json:"evidence_incomplete,omitempty"`
	Unprofiled           bool      `json:"unprofiled,omitempty"`
	ProfileID            string    `json:"profile_id,omitempty"`
	Subject              *Subject  `json:"subject,omitempty"`
	Binary               string    `json:"binary"`
	Hour                 time.Time `json:"hour"`
	NewEndpoints         []string  `json:"new_endpoints,omitempty"`
	NewChildren          []string  `json:"new_children,omitempty"`
	NewFileWrites        []string  `json:"new_file_writes,omitempty"`
	NewSyscalls          []string  `json:"new_syscalls,omitempty"`
	BaselineWindows      int       `json:"baseline_windows"`
	BaselineEvents       uint64    `json:"baseline_events"`
	HoursSinceFirst      float64   `json:"hours_since_first"`
	// FleetRareEndpoints is the subset of NewEndpoints that the fleet
	// hub reports as rare across other hosts in the same role —
	// strong cross-fleet evidence that the endpoint is genuinely
	// novel and not just first-seen on this host.
	FleetRareEndpoints []string `json:"fleet_rare_endpoints,omitempty"`
}

// SetFleetRare loads a per-binary rare-endpoint set learned from the
// fleet hub. Subsequent Score() calls use this set to populate
// Verdict.FleetRareEndpoints.
//
// The fleet rare-set is purely informational: it elevates the
// confidence of the local set-diff verdict, but it doesn't itself
// trigger alerts. We never auto-suppress on "common in the fleet"
// either — being common doesn't make a behaviour benign.
func (s *Scorer) SetFleetRare(binary string, rareEndpoints []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if binary == "" || len(binary) > s.cfg.MaxStateKeyBytes || len(rareEndpoints) > s.cfg.MaxFleetRareEntries {
		s.fleetRareBlocked = true
		return fmt.Errorf("fleet-rare input exceeds scorer capacity")
	}
	set := map[string]struct{}{}
	for _, e := range rareEndpoints {
		if e == "" || len(e) > s.cfg.MaxStateKeyBytes {
			s.fleetRareBlocked = true
			return fmt.Errorf("fleet-rare endpoint exceeds scorer capacity")
		}
		set[e] = struct{}{}
		if len(set) > s.cfg.MaxFleetRareEntries {
			s.fleetRareBlocked = true
			return fmt.Errorf("fleet-rare endpoint capacity exceeded")
		}
	}
	old := s.fleetRare[binary]
	next := make(map[string]map[string]struct{}, len(s.fleetRare)+1)
	for name, values := range s.fleetRare {
		if name != binary {
			next[name] = values
		}
	}
	if len(set) == 0 {
		if old != nil {
			if err := s.replaceScorerInventoryLocked(s.baselines, s.repeats, next); err != nil {
				s.fleetRareBlocked = true
				return err
			}
			s.fleetRare = next
			s.fleetRareEntries -= len(old)
		}
		return nil
	}
	if old == nil && len(s.fleetRare) >= s.cfg.MaxProfiles {
		s.fleetRareBlocked = true
		return fmt.Errorf("fleet-rare profile capacity exceeded")
	}
	if s.fleetRareEntries-len(old)+len(set) > s.cfg.MaxFleetRareEntries {
		s.fleetRareBlocked = true
		return fmt.Errorf("fleet-rare aggregate capacity exceeded")
	}
	if s.fleetRare == nil {
		s.fleetRare = map[string]map[string]struct{}{}
	}
	next[binary] = set
	if err := s.replaceScorerInventoryLocked(s.baselines, s.repeats, next); err != nil {
		s.fleetRareBlocked = true
		return err
	}
	s.fleetRare = next
	s.fleetRareEntries = s.fleetRareEntries - len(old) + len(set)
	return nil
}

// NewScorer returns an unloaded scorer. Call LoadBaseline before
// scoring; otherwise the binary baselines map will be empty and
// nothing will score (which is the safe default during warmup).
func NewScorer(cfg ScorerConfig) *Scorer {
	if cfg.LookbackDays <= 0 {
		cfg.LookbackDays = 7
	}
	if cfg.WarmupHours <= 0 {
		cfg.WarmupHours = 24
	}
	if cfg.HysteresisN <= 0 {
		cfg.HysteresisN = 2
	}
	if cfg.MinFeatureClasses <= 0 {
		cfg.MinFeatureClasses = 1
	}
	if cfg.MaxProfiles <= 0 {
		cfg.MaxProfiles = defaultScorerMaxProfiles
	}
	if cfg.MaxProfiles > maxScorerMaxProfiles {
		cfg.MaxProfiles = maxScorerMaxProfiles
	}
	if cfg.MaxStateEntries <= 0 {
		cfg.MaxStateEntries = defaultScorerMaxStateEntries
	}
	if cfg.MaxStateEntries > maxScorerMaxStateEntries {
		cfg.MaxStateEntries = maxScorerMaxStateEntries
	}
	if cfg.MaxStateKeyBytes <= 0 {
		cfg.MaxStateKeyBytes = defaultScorerMaxKeyBytes
	}
	if cfg.MaxStateKeyBytes > maxScorerMaxKeyBytes {
		cfg.MaxStateKeyBytes = maxScorerMaxKeyBytes
	}
	if cfg.MaxRepeatEntries <= 0 {
		cfg.MaxRepeatEntries = defaultScorerMaxRepeatEntries
	}
	if cfg.MaxRepeatEntries > maxScorerMaxRepeatEntries {
		cfg.MaxRepeatEntries = maxScorerMaxRepeatEntries
	}
	if cfg.MaxFleetRareEntries <= 0 {
		cfg.MaxFleetRareEntries = defaultScorerMaxFleetRareEntries
	}
	if cfg.MaxFleetRareEntries > maxScorerMaxFleetRareEntries {
		cfg.MaxFleetRareEntries = maxScorerMaxFleetRareEntries
	}
	if cfg.IgnoreBinaries == nil {
		cfg.IgnoreBinaries = map[string]bool{}
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.ApprovalKeys))
	for id, key := range cfg.ApprovalKeys {
		keys[id] = append(ed25519.PublicKey(nil), key...)
	}
	cfg.ApprovalKeys = keys
	catalogKeys := make(map[string]ed25519.PublicKey, len(cfg.WorkflowCatalogKeys))
	for id, key := range cfg.WorkflowCatalogKeys {
		catalogKeys[id] = append(ed25519.PublicKey(nil), key...)
	}
	cfg.WorkflowCatalogKeys = catalogKeys
	if cfg.WorkflowCatalog != nil {
		catalog := *cfg.WorkflowCatalog
		catalog.Entries = append([]WorkflowCatalogEntry(nil), cfg.WorkflowCatalog.Entries...)
		for i := range catalog.Entries {
			catalog.Entries[i].Subject = cloneSubject(catalog.Entries[i].Subject)
		}
		cfg.WorkflowCatalog = &catalog
	}
	s := &Scorer{
		cfg:       cfg,
		baselines: map[string]*binaryBaseline{},
		repeats:   map[string]map[string]int{},
	}
	s.inventory = cfg.Inventory
	if err := s.initScorerInventory(); err != nil {
		s.inventoryErr = err
		s.evidenceBlocked = true
		s.capacityBlocked = true
	}
	_ = s.ensureIncidentsLocked() // invalid state is retained as a learning/promotion blocker
	_ = s.loadProposalsLocked()
	return s
}

// LoadBaseline reads every .jsonl and .jsonl.gz file in BaselineDir
// whose filename day is within LookbackDays of `now`, parses each
// Window, and folds it into the per-binary baseline. Atomically
// replaces any prior in-memory baseline.
//
// Returns the number of binaries loaded. Corrupt or unreadable history
// aborts the rebuild and preserves the prior baseline. Only initial warmup
// observations seed features; warmed live envelopes survive maintenance.
// Explicit signed approvals are loaded independently of observation retention.
func (s *Scorer) LoadBaseline(now time.Time) (int, error) {
	if s.cfg.BaselineDir == "" {
		return 0, fmt.Errorf("scorer: empty BaselineDir")
	}
	if err := ValidateEvidenceDirectory(s.cfg.BaselineDir); err != nil {
		return 0, fmt.Errorf("baseline evidence custody: %w", err)
	}
	// Once explicitly approved, retention/rebuilds must never relearn trust.
	s.mu.Lock()
	if s.inventoryErr != nil {
		s.mu.Unlock()
		return 0, fmt.Errorf("scorer shared inventory unavailable: %w", s.inventoryErr)
	}
	if err := s.loadIncidentsLocked(); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	if err := s.loadProposalsLocked(); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	proposalRevision := s.proposals.Revision
	incidentRevision := s.incidents.Revision
	loaded, approvalErr := s.loadApprovedLocked()
	s.approvalBlocked = approvalErr != nil
	count := len(s.baselines)
	approvedHash := s.approvedHash
	s.mu.Unlock()
	if approvalErr != nil {
		return 0, fmt.Errorf("load approved profile: %w", approvalErr)
	}
	if loaded {
		if err := s.replayPostApprovalWorkflowHistory(now, approvedHash); err != nil {
			s.mu.Lock()
			s.evidenceBlocked = true
			s.capacityBlocked = true
			s.mu.Unlock()
			return 0, fmt.Errorf("replay post-approval workflow evidence: %w", err)
		}
		return count, nil
	}
	negativeRevision, err := s.negativeRevision()
	if err != nil {
		return 0, err
	}
	cutoff := now.UTC().AddDate(0, 0, -s.cfg.LookbackDays).Format("2006-01-02")

	entries, err := os.ReadDir(s.cfg.BaselineDir)
	if err != nil {
		return 0, fmt.Errorf("read baseline dir: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if len(name) < 10 {
			continue
		}
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		if name[:10] < cutoff {
			continue
		}
		files = append(files, filepath.Join(s.cfg.BaselineDir, name))
	}
	sort.Strings(files)

	fresh := map[string]*binaryBaseline{}
	stateEntries := 0
	workflowHours := map[string]map[int64]uint64{}
	workflowHourEntries := 0
	for _, metadataOnly := range []bool{true, false} {
		for _, f := range files {
			if err := s.loadFileInto(f, fresh, metadataOnly, &stateEntries, workflowHours, &workflowHourEntries); err != nil {
				return 0, fmt.Errorf("load baseline %s: %w", f, err)
			}
		}
	}

	for _, b := range fresh {
		if s.binaryNegativeAllowed(ApprovedBinary{ObservedSHAs: b.artifactSHAs, Endpoints: b.endpoints}) != nil {
			return 0, fmt.Errorf("negative intelligence rejected rebuilt candidate")
		}
	}
	s.mu.Lock()
	if err := s.negativeRevisionUnchanged(negativeRevision); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	if s.incidents.Revision != incidentRevision || s.incidentErr != nil || s.proposals.Revision != proposalRevision || s.proposalErr != nil {
		s.mu.Unlock()
		return 0, fmt.Errorf("incident state changed during history rebuild")
	}
	// A maintenance rebuild must not replace an established envelope with
	// a sliding historical union. Explicit admissions remain intact.
	for binary, old := range s.baselines {
		if old.lastSeen.Sub(old.firstSeen).Hours() >= float64(s.cfg.WarmupHours) {
			fresh[binary] = old
		}
	}
	stateEntries, err = scorerStateEntries(fresh, s.cfg)
	if err != nil {
		s.mu.Unlock()
		return 0, fmt.Errorf("baseline state exceeds configured capacity: %w", err)
	}
	if err := s.replaceScorerInventoryLocked(fresh, map[string]map[string]int{}, s.fleetRare); err != nil {
		s.mu.Unlock()
		return 0, fmt.Errorf("baseline shared inventory admission: %w", err)
	}
	s.baselines = fresh
	s.stateEntries = stateEntries
	s.repeats = map[string]map[string]int{}
	s.repeatEntries = 0
	s.mu.Unlock()
	return len(fresh), nil
}

// walkHistory streams a file without buffering a day's observations in RAM.
func walkHistory(path string, visit func(Window)) error {
	return walkHistoryBounded(path, visit, maxEvidenceFileBytes)
}

func walkHistoryBounded(path string, visit func(Window), decodedLimit int64) error {
	if decodedLimit <= 0 || decodedLimit > maxEvidenceFileBytes {
		return errEvidenceReadBudget
	}
	f, err := openEvidenceFile(filepath.Dir(path), filepath.Base(path), maxEvidenceFileBytes)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	dec := json.NewDecoder(boundedEvidenceReader(r, decodedLimit))
	for {
		var w Window
		if err := dec.Decode(&w); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		visit(w)
	}
}

func (s *Scorer) loadFileInto(path string, into map[string]*binaryBaseline, metadataOnly bool, stateEntries *int, workflowHours map[string]map[int64]uint64, workflowHourEntries *int) error {
	var capacityErr error
	// Establish the earliest timestamp before admitting features, even when
	// windows were persisted out of order. Metadata is counted exactly once.
	if metadataOnly {
		err := walkHistory(path, func(w Window) {
			if w.Binary == "" || s.cfg.IgnoreBinaries[w.Binary] || !s.subjectLearningAllowed(w.Subject) || w.LearningExcluded || s.windowNegativeAllowed(&w) != nil || !s.windowPolicyEligible(&w) || runtimeLearningEvidenceIncomplete(&w) || s.learningWindowAllowed(w.Subject, w.Hour) != nil {
				return
			}
			profile, ok := boundedProfileKey(&w, s.cfg.MaxStateKeyBytes)
			if !ok {
				capacityErr = fmt.Errorf("scorer profile identity exceeds capacity")
				return
			}
			b := into[profile]
			if b == nil {
				if len(into) >= s.cfg.MaxProfiles {
					capacityErr = fmt.Errorf("scorer profile capacity exceeded")
					return
				}
				b = &binaryBaseline{binary: w.Binary, subject: cloneSubject(w.Subject), firstSeen: w.Hour, lastSeen: w.Hour,
					endpoints: map[string]struct{}{}, children: map[string]struct{}{},
					fileWrites: map[string]struct{}{}, syscalls: map[string]struct{}{}}
				into[profile] = b
			}
			if w.Hour.Before(b.firstSeen) {
				b.firstSeen = w.Hour
			}
			if w.Hour.After(b.lastSeen) {
				b.lastSeen = w.Hour
			}
			if w.Incomplete {
				b.incomplete = true
			}
			for h := range w.BinarySHAs {
				if !evidenceDigest(h) {
					b.incomplete = true
					continue
				}
				if _, exists := b.artifactSHAs[h]; exists {
					continue
				}
				if len(b.artifactSHAs) >= maxArtifactHashes {
					b.incomplete = true
					continue
				}
				if b.artifactSHAs == nil {
					b.artifactSHAs = map[string]struct{}{}
				}
				if !admitLoadedFeature(b.artifactSHAs, h, stateEntries, s.cfg) {
					capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
					b.incomplete = true
				}
			}
			for h := range w.RelatedSHAs {
				if !evidenceDigest(h) {
					b.incomplete = true
					continue
				}
				if _, exists := b.artifactSHAs[h]; exists {
					continue
				}
				if len(b.artifactSHAs) >= maxArtifactHashes {
					b.incomplete = true
					continue
				}
				if b.artifactSHAs == nil {
					b.artifactSHAs = map[string]struct{}{}
				}
				if !admitLoadedFeature(b.artifactSHAs, h, stateEntries, s.cfg) {
					capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
					b.incomplete = true
				}
			}
			b.totalWindows++
			b.totalEvents += w.Events
			if b.subject != nil && b.subject.Workflow != "" {
				hours := workflowHours[profile]
				if hours == nil {
					hours = make(map[int64]uint64)
					workflowHours[profile] = hours
				}
				if err := addLoadedWorkflowMeasurement(b, &w, hours, workflowHourEntries); err != nil {
					capacityErr = err
				}
			}
		})
		if err != nil {
			return err
		}
		return capacityErr
	}
	err := walkHistory(path, func(w Window) {
		if w.Binary == "" || s.cfg.IgnoreBinaries[w.Binary] || !s.subjectLearningAllowed(w.Subject) {
			return
		}
		profile, ok := boundedProfileKey(&w, s.cfg.MaxStateKeyBytes)
		if !ok {
			capacityErr = fmt.Errorf("scorer profile identity exceeds capacity")
			return
		}
		b := into[profile]
		if b == nil || !s.subjectLearningAllowed(w.Subject) || !windowEvidenceEligible(&w) || s.windowNegativeAllowed(&w) != nil || !s.windowPolicyEligible(&w) || s.learningWindowAllowed(w.Subject, w.Hour) != nil || w.Hour.Sub(b.firstSeen).Hours() >= float64(s.cfg.WarmupHours) {
			return
		}
		for k := range scoringEndpoints(&w) {
			if !admitLoadedFeature(b.endpoints, k, stateEntries, s.cfg) {
				capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
				b.incomplete = true
			}
		}
		for k := range w.Children {
			if !admitLoadedFeature(b.children, k, stateEntries, s.cfg) {
				capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
				b.incomplete = true
			}
		}
		for k := range w.FileWrites {
			if !admitLoadedFeature(b.fileWrites, k, stateEntries, s.cfg) {
				capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
				b.incomplete = true
			}
		}
		for k := range w.Syscalls {
			if !admitLoadedFeature(b.syscalls, k, stateEntries, s.cfg) {
				capacityErr = fmt.Errorf("scorer state-entry capacity exceeded")
				b.incomplete = true
			}
		}
	})
	if err != nil {
		return err
	}
	return capacityErr
}

// Score compares one fresh window against the learned baseline. It
// returns a non-nil Verdict only when:
//   - the binary is past warmup,
//   - the window contains at least 1 feature unseen in the baseline,
//   - the feature has been observed-as-new in HysteresisN consecutive
//     scoring calls, and
//   - the unseen features cover at least MinFeatureClasses classes.
//
// Score is goroutine-safe but must only be called once per (binary,
// hour) tuple to keep the hysteresis counter meaningful. The
// aggregator's flush cadence guarantees this.
//
// Implementation note: we hold s.mu (write-lock) for the full body
// rather than the prior RLock/release/Lock pattern. The previous
// release-and-re-acquire created a TOCTOU window where a concurrent
// LoadBaseline() could replace s.baselines mid-Score, leaving the
// `b` pointer detached. Mutations on the orphan would silently
// disappear at the next rebuild. Holding the lock across the body
// is correct; the throughput cost is negligible because Score is
// called from a single goroutine (the flush ticker) in production.
func (s *Scorer) Score(w *Window, now time.Time) *Verdict {
	if w == nil || w.Binary == "" {
		return nil
	}
	if s.cfg.IgnoreBinaries[w.Binary] {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inventoryErr != nil {
		return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, ReferenceUnavailable: true, Binary: w.Binary, Hour: w.Hour, Subject: cloneSubject(w.Subject)}
	}
	if !s.subjectLearningAllowed(w.Subject) {
		return &Verdict{AttributionUnknown: true, LearningFrozen: true, EvidenceIncomplete: true, Binary: w.Binary, Hour: w.Hour}
	}
	profileKey, profileOK := boundedProfileKey(w, s.cfg.MaxStateKeyBytes)
	if !profileOK || !scorerWindowWithinLimits(w, s.cfg) {
		s.evidenceBlocked = true
		s.capacityBlocked = true
		if w.Subject == nil && len(w.Binary) <= s.cfg.MaxStateKeyBytes {
			if b := s.baselines[w.Binary]; b != nil {
				b.incomplete = true
			}
		}
		return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
	}
	if w.Incomplete {
		// Truncated windows cannot train or establish approval evidence, but
		// retained observations can still prove a deviation from an existing
		// expectation. Keep those positive observations visible for scoring.
		s.evidenceBlocked = true
	}
	b, hasBaseline := s.baselines[profileKey]
	runtimeIncomplete := runtimeEvidenceIncomplete(w)
	frozen := s.evidenceBlocked || w.Incomplete || s.windowNegativeAllowed(w) != nil || !s.windowPolicyEligible(w) || w.LearningExcluded || runtimeLearningEvidenceIncomplete(w) || s.learningIncidentLocked(w.Subject, w.Hour, w.Hour.Add(time.Hour)) != nil
	if frozen && !hasBaseline {
		return &Verdict{ReferenceUnavailable: true, EvidenceIncomplete: w.Incomplete || runtimeIncomplete, LearningFrozen: true, ProfileID: ProfileKey(w), Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
	}

	// Without a baseline we can't score. We DO update the in-memory
	// baseline live so subsequent windows get the benefit of what we
	// just saw — but we don't score this very first window for a
	// binary, since by definition every feature is "new".
	if !hasBaseline && (s.approvedRevision != 0 || s.approvalBlocked) {
		return &Verdict{Unprofiled: true, EvidenceIncomplete: w.Incomplete, LearningFrozen: w.Incomplete, ProfileID: ProfileKey(w), Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour, NewEndpoints: setDiff(scoringEndpoints(w), nil), NewChildren: setDiff(w.Children, nil), NewFileWrites: setDiff(w.FileWrites, nil), NewSyscalls: setDiff(w.Syscalls, nil)}
	}
	if !hasBaseline {
		if len(s.baselines) >= s.cfg.MaxProfiles {
			s.evidenceBlocked = true
			s.capacityBlocked = true
			return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, ReferenceUnavailable: true, ProfileID: profileKey, Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
		}
		s.absorbNewBinaryLocked(w)
		if s.inventoryErr != nil {
			return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, ReferenceUnavailable: true, ProfileID: profileKey, Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
		}
		return nil
	}

	// Warmup: reject if the binary has been observed for too short a span.
	hoursSeen := w.Hour.Sub(b.firstSeen).Hours()
	if !frozen && s.approvedRevision == 0 && !s.approvalBlocked && hoursSeen < float64(s.cfg.WarmupHours) {
		// Update baseline so warmup actually accrues.
		s.absorbIntoLocked(b, w)
		if s.inventoryErr != nil {
			return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, ReferenceUnavailable: true, ProfileID: profileKey, Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
		}
		return nil
	}

	// Set-diff per feature class.
	newEndpoints := setDiff(scoringEndpoints(w), b.endpoints)
	newChildren := setDiff(w.Children, b.children)
	newFileWrites := setDiff(w.FileWrites, b.fileWrites)
	newSyscalls := setDiff(w.Syscalls, b.syscalls)

	classes := 0
	if len(newEndpoints) > 0 {
		classes++
	}
	if len(newChildren) > 0 {
		classes++
	}
	if len(newFileWrites) > 0 {
		classes++
	}
	if len(newSyscalls) > 0 {
		classes++
	}

	// Apply hysteresis to each individual feature.
	capacityBeforeHysteresis := s.capacityRevision
	keptEndpoints := s.applyHysteresisLocked(ProfileKey(w), "endpoint", newEndpoints)
	keptChildren := s.applyHysteresisLocked(ProfileKey(w), "child", newChildren)
	keptFileWrites := s.applyHysteresisLocked(ProfileKey(w), "file_write", newFileWrites)
	keptSyscalls := s.applyHysteresisLocked(ProfileKey(w), "syscall", newSyscalls)
	if s.capacityRevision != capacityBeforeHysteresis {
		b.incomplete = true
		return &Verdict{EvidenceIncomplete: true, LearningFrozen: true, ProfileID: profileKey, Subject: cloneSubject(w.Subject), Binary: w.Binary, Hour: w.Hour}
	}

	// Reporting a deviation is not permission to learn it. Only explicit
	// MarkBenign admission may expand a warmed baseline.
	if !frozen {
		if s.approvedRevision == 0 && !s.approvalBlocked {
			s.retainArtifactHashesLocked(b, w.BinarySHAs)
			s.retainArtifactHashesLocked(b, w.RelatedSHAs)
		}
		if w.Hour.After(b.lastSeen) {
			b.lastSeen = w.Hour
		}
		b.totalWindows++
		b.totalEvents += w.Events
		if s.approvedRevision == 0 {
			addWorkflowMeasurement(b, w)
		} else if err := s.addPostApprovalWorkflowMeasurementLocked(profileKey, b, w); err != nil {
			b.incomplete = true
		}

	}
	// Re-count classes after hysteresis filtering.
	classes = 0
	if len(keptEndpoints) > 0 {
		classes++
	}
	if len(keptChildren) > 0 {
		classes++
	}
	if len(keptFileWrites) > 0 {
		classes++
	}
	if len(keptSyscalls) > 0 {
		classes++
	}
	if classes < s.cfg.MinFeatureClasses {
		return nil
	}

	v := &Verdict{
		EvidenceIncomplete: w.Incomplete || runtimeIncomplete,
		LearningFrozen:     frozen,
		ProfileID:          ProfileKey(w), Subject: cloneSubject(w.Subject),
		Binary:          w.Binary,
		Hour:            w.Hour,
		NewEndpoints:    keptEndpoints,
		NewChildren:     keptChildren,
		NewFileWrites:   keptFileWrites,
		NewSyscalls:     keptSyscalls,
		BaselineWindows: b.totalWindows,
		BaselineEvents:  b.totalEvents,
		HoursSinceFirst: hoursSeen,
	}
	// Cross-reference against the fleet-rare set if the hub has fed
	// us one. Endpoints in both lists are doubly suspicious: new on
	// THIS host, AND uncommon across the fleet.
	// (We're already inside Score's outer s.mu.Lock() — direct map
	// read; the prior RLock here would deadlock under the new locking
	// regime since RWMutex doesn't allow lock-downgrade from write.)
	rare := s.fleetRare[ProfileKey(w)]
	if rare != nil {
		for _, ep := range keptEndpoints {
			if _, ok := rare[ep]; ok {
				v.FleetRareEndpoints = append(v.FleetRareEndpoints, ep)
			}
		}
	}
	return v
}

// MarkBenign is a legacy local helper for unsigned, unsealed candidates.
// Signed production policy requires an explicitly reviewed replacement.
// Current negative intelligence always takes precedence over feedback.
func (s *Scorer) MarkBenign(binary, featureClass, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.RequireSignedApprovals || s.approvedRevision != 0 || s.approvalBlocked {
		return fmt.Errorf("signed, sealed or invalid approval requires a reviewed replacement")
	}
	b, ok := s.baselines[binary]
	if !ok {
		return fmt.Errorf("unknown binary %q", binary)
	}
	if err := s.learningIncidentLocked(b.subject, time.Now().UTC(), time.Now().UTC().Add(time.Nanosecond)); err != nil {
		return err
	}

	candidate := ApprovedBinary{ObservedSHAs: copySet(b.artifactSHAs), Endpoints: copySet(b.endpoints), Children: copySet(b.children), FileWrites: copySet(b.fileWrites), Syscalls: copySet(b.syscalls)}
	switch featureClass {
	case "endpoint":
		candidate.Endpoints[value] = struct{}{}
	case "child":
		candidate.Children[value] = struct{}{}
	case "file_write":
		candidate.FileWrites[value] = struct{}{}
	case "syscall":
		candidate.Syscalls[value] = struct{}{}
	default:
		return fmt.Errorf("unknown feature class")
	}
	if len(value) == 0 || len(value) > s.cfg.MaxStateKeyBytes {
		return fmt.Errorf("feature value exceeds scorer capacity")
	}
	if _, exists := mapForFeature(b, featureClass)[value]; !exists && s.stateEntries >= s.cfg.MaxStateEntries {
		return fmt.Errorf("scorer state-entry capacity exceeded")
	}
	if err := s.binaryNegativeAllowed(candidate); err != nil {
		return fmt.Errorf("negative intelligence rejected explicit admission")
	}
	switch featureClass {
	case "endpoint":
		if !s.addScorerFeatureLocked(b, b.endpoints, value) {
			return fmt.Errorf("endpoint admission blocked by scorer capacity or shared inventory")
		}
	case "child":
		if !s.addScorerFeatureLocked(b, b.children, value) {
			return fmt.Errorf("child admission blocked by scorer capacity or shared inventory")
		}
	case "file_write":
		if !s.addScorerFeatureLocked(b, b.fileWrites, value) {
			return fmt.Errorf("file-write admission blocked by scorer capacity or shared inventory")
		}
	case "syscall":
		if !s.addScorerFeatureLocked(b, b.syscalls, value) {
			return fmt.Errorf("syscall admission blocked by scorer capacity or shared inventory")
		}
	default:
		return fmt.Errorf("unknown feature class %q", featureClass)
	}
	return nil
}

// Stats reports current scorer state for the dashboard.
type ScorerStats struct {
	Binaries            int       `json:"binaries"`
	Warmed              int       `json:"warmed"`
	UnderWarmup         int       `json:"under_warmup"`
	StateEntries        int       `json:"state_entries"`
	MaxStateEntries     int       `json:"max_state_entries"`
	RepeatEntries       int       `json:"repeat_entries"`
	MaxRepeatEntries    int       `json:"max_repeat_entries"`
	FleetRareEntries    int       `json:"fleet_rare_entries"`
	MaxFleetRareEntries int       `json:"max_fleet_rare_entries"`
	CapacityBlocked     bool      `json:"capacity_blocked"`
	FleetRareBlocked    bool      `json:"fleet_rare_blocked"`
	OldestWindow        time.Time `json:"oldest_window,omitempty"`
	NewestWindow        time.Time `json:"newest_window,omitempty"`
}

func (s *Scorer) Stats(now time.Time) ScorerStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := ScorerStats{Binaries: len(s.baselines), StateEntries: s.stateEntries, MaxStateEntries: s.cfg.MaxStateEntries, RepeatEntries: s.repeatEntries, MaxRepeatEntries: s.cfg.MaxRepeatEntries, FleetRareEntries: s.fleetRareEntries, MaxFleetRareEntries: s.cfg.MaxFleetRareEntries, CapacityBlocked: s.capacityBlocked, FleetRareBlocked: s.fleetRareBlocked}
	for _, b := range s.baselines {
		hoursSeen := now.Sub(b.firstSeen).Hours()
		if hoursSeen >= float64(s.cfg.WarmupHours) {
			out.Warmed++
		} else {
			out.UnderWarmup++
		}
		if out.OldestWindow.IsZero() || b.firstSeen.Before(out.OldestWindow) {
			out.OldestWindow = b.firstSeen
		}
		if b.lastSeen.After(out.NewestWindow) {
			out.NewestWindow = b.lastSeen
		}
	}
	return out
}

// absorbNewBinaryLocked creates a baseline entry from one window.
// Caller must hold s.mu (write). The entry is "warmup-fresh" — its
// firstSeen is this window's hour, so it won't be scoring-eligible
// until WarmupHours pass.
func (s *Scorer) absorbNewBinaryLocked(w *Window) {
	if _, ok := s.baselines[ProfileKey(w)]; ok {
		return
	}
	b := &binaryBaseline{
		binary:     w.Binary,
		subject:    cloneSubject(w.Subject),
		firstSeen:  w.Hour,
		lastSeen:   w.Hour,
		endpoints:  map[string]struct{}{},
		children:   map[string]struct{}{},
		fileWrites: map[string]struct{}{},
		syscalls:   map[string]struct{}{},
	}
	if len(ProfileKey(w)) > s.cfg.MaxStateKeyBytes {
		s.evidenceBlocked = true
		return
	}
	if !s.admitProfileLocked(ProfileKey(w), b) {
		return
	}
	s.baselines[ProfileKey(w)] = b
	for k := range scoringEndpoints(w) {
		s.addScorerFeatureLocked(b, b.endpoints, k)
	}
	for k := range w.Children {
		s.addScorerFeatureLocked(b, b.children, k)
	}
	for k := range w.FileWrites {
		s.addScorerFeatureLocked(b, b.fileWrites, k)
	}
	for k := range w.Syscalls {
		s.addScorerFeatureLocked(b, b.syscalls, k)
	}
	s.retainArtifactHashesLocked(b, w.BinarySHAs)
	s.retainArtifactHashesLocked(b, w.RelatedSHAs)
	b.totalWindows = 1
	b.totalEvents = w.Events
	addWorkflowMeasurement(b, w)
}

// absorbIntoLocked folds every key of w into b. Caller must hold
// s.mu (write). Used during warmup, when we want the baseline to
// grow as fast as possible — there's no scoring during warmup, so
// over-absorbing is correct.
func (s *Scorer) absorbIntoLocked(b *binaryBaseline, w *Window) {
	s.retainArtifactHashesLocked(b, w.BinarySHAs)
	s.retainArtifactHashesLocked(b, w.RelatedSHAs)
	if w.Hour.After(b.lastSeen) {
		b.lastSeen = w.Hour
	}
	b.totalWindows++
	b.totalEvents += w.Events
	addWorkflowMeasurement(b, w)
	for k := range scoringEndpoints(w) {
		s.addScorerFeatureLocked(b, b.endpoints, k)
	}
	for k := range w.Children {
		s.addScorerFeatureLocked(b, b.children, k)
	}
	for k := range w.FileWrites {
		s.addScorerFeatureLocked(b, b.fileWrites, k)
	}
	for k := range w.Syscalls {
		s.addScorerFeatureLocked(b, b.syscalls, k)
	}
}

// applyHysteresisLocked: a feature value is kept (i.e., reported in
// a Verdict) only after it has appeared as "new" in HysteresisN
// consecutive Score() calls for this binary. State is tracked per
// (binary, feature_class+value). Caller must hold s.mu.
func (s *Scorer) applyHysteresisLocked(binary, class string, candidates []string) []string {
	if s.cfg.HysteresisN <= 1 {
		return candidates
	}
	if s.repeats[binary] == nil {
		s.repeats[binary] = map[string]int{}
	}
	rep := s.repeats[binary]
	kept := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		key := class + "|" + c
		seen[key] = struct{}{}
		if _, exists := rep[key]; !exists {
			if s.repeatEntries >= s.cfg.MaxRepeatEntries {
				s.evidenceBlocked = true
				s.capacityBlocked = true
				s.capacityRevision++
				return nil
			}
			if err := s.adjustScorerInventoryLocked(stateEntryBaseBytes+int64(len(binary)+len(key)), 1); err != nil {
				s.evidenceBlocked = true
				s.capacityBlocked = true
				s.capacityRevision++
				return nil
			}
			s.repeatEntries++
		}
		rep[key]++
		if rep[key] >= s.cfg.HysteresisN {
			kept = append(kept, c)
		}
	}
	// Decay any feature not seen this round (it's no longer "new").
	for key := range rep {
		if _, ok := seen[key]; !ok {
			if strings.HasPrefix(key, class+"|") {
				if err := s.adjustScorerInventoryLocked(-(stateEntryBaseBytes + int64(len(binary)+len(key))), -1); err != nil {
					s.evidenceBlocked = true
					s.capacityBlocked = true
					s.capacityRevision++
					return nil
				}
				delete(rep, key)
				s.repeatEntries--
			}
		}
	}
	return kept
}

func (s *Scorer) resetRepeatsLocked() {
	var bytes int64
	var entries int64
	for binary, values := range s.repeats {
		for key := range values {
			bytes += stateEntryBaseBytes + int64(len(binary)+len(key))
			entries++
		}
	}
	if bytes > 0 || entries > 0 {
		if err := s.adjustScorerInventoryLocked(-bytes, -entries); err != nil {
			s.evidenceBlocked = true
			s.capacityBlocked = true
			return
		}
	}
	s.repeats = map[string]map[string]int{}
	s.repeatEntries = 0
}

// setDiff returns keys in `current` that are not in `baseline`.
// Result is sorted for determinism in alerts.
func setDiff(current map[string]uint64, baseline map[string]struct{}) []string {
	if len(current) == 0 {
		return nil
	}
	var out []string
	for k := range current {
		if _, ok := baseline[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
