package secrettaint

import (
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultMaxLineages = 16384

// memStore is the in-memory Store implementation. Per-lineage entries
// live in a map protected by RWMutex.
type memStore struct {
	admissionMu               sync.RWMutex
	mu                        sync.RWMutex
	entries                   map[uint64]*entry
	maxAge                    time.Duration
	maxEntries                int
	maxGenerationAssociations int
	generationAssociations    int
	admissionAttempts         uint64
	droppedAdmissions         uint64
	overflowUntil             time.Time
	overflowPermanent         bool
	generations               map[ProcessGeneration]*generationEntry
	generationCgroups         map[processGenerationBase]map[uint64]struct{}
	lineageGenerations        map[uint64]map[ProcessGeneration]struct{}
	durable                   *generationDB
	currentBootID             string
	startupBootNS             uint64
	persistenceErr            error
	touchesWithoutGeneration  uint64
}

// Stats is a bounded snapshot of secret-lineage tracking coverage.
type Stats struct {
	TrackedLineages             int
	MaxLineages                 int
	AdmissionAttempts           uint64
	DroppedAdmissions           uint64
	OverflowActive              bool
	TrackedGenerations          int
	GenerationAssociations      int
	MaxGenerationAssociations   int
	GenerationPersistenceFailed bool
	TouchesWithoutGeneration    uint64
}

type entry struct {
	state    TaintState
	classes  map[SecretClass]struct{}
	lastSeen time.Time
	history  []historyRecord
}

type generationEntry struct {
	state    TaintState
	classes  map[SecretClass]struct{}
	lastSeen uint64 // CLOCK_BOOTTIME nanoseconds, stable within current boot
	// persistedSeen is lastSeen as last written to the durable journal. A pure
	// liveness refresh (state and classes unchanged) is only re-journaled once
	// lastSeen has advanced by touchPersistInterval: every journal write is a
	// synchronous(FULL) commit (fsync), and this refresh runs on the pipeline's
	// single dispatch goroutine for every event of a tracked process.
	persistedSeen uint64
}

// touchPersistInterval bounds how stale the journaled lastSeen of an otherwise
// unchanged generation may get. A restart then ages such a generation by at most
// this much earlier, which can only move it toward tracking_overflow (uncertain),
// never toward clean.
var touchPersistInterval = 30 * time.Second

// processGenerationBase identifies one host process lifetime while allowing
// cgroup membership to be tracked as a separately checked binding. A cgroup
// move for the same boot/PID/start time is uncertainty, not a clean identity.
type processGenerationBase struct {
	BootID      string
	PID         uint32
	StartBootNS uint64
}

func generationBase(generation ProcessGeneration) processGenerationBase {
	return processGenerationBase{BootID: generation.BootID, PID: generation.PID, StartBootNS: generation.StartBootNS}
}

type historyRecord struct {
	at     time.Time
	kind   string // "touch" | "promote" | "inherit" | "forget"
	detail string
}

// NewStore returns a fresh in-memory Store with the given max-age TTL.
// maxAge<=0 disables TTL pruning (taint persists until process exit or
// operator override). Recommended: 12-24h for typical workloads.
func NewStore(maxAge time.Duration) Store {
	return NewStoreWithCapacity(maxAge, DefaultMaxLineages)
}

// NewStoreWithCapacity creates a bounded store. A non-positive capacity uses
// the production default rather than disabling the safety limit.
func NewStoreWithCapacity(maxAge time.Duration, maxEntries int) Store {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxLineages
	} else if maxEntries > DefaultMaxLineages {
		maxEntries = DefaultMaxLineages
	}
	return &memStore{
		entries:                   make(map[uint64]*entry),
		maxAge:                    maxAge,
		maxEntries:                maxEntries,
		maxGenerationAssociations: maxEntries * 4,
		generations:               make(map[ProcessGeneration]*generationEntry),
		generationCgroups:         make(map[processGenerationBase]map[uint64]struct{}),
		lineageGenerations:        make(map[uint64]map[ProcessGeneration]struct{}),
	}
}

func (s *memStore) ObserveTouch(t Touch) bool {
	s.admissionMu.RLock()
	defer s.admissionMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observeTouchLocked(t)
}

func (s *memStore) ObserveTouchForGeneration(t Touch, generation ProcessGeneration) bool {
	s.admissionMu.RLock()
	defer s.admissionMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.observeTouchLocked(t) {
		return false
	}
	if !generation.valid() {
		if s.durable != nil {
			s.touchesWithoutGeneration++
			s.noteDroppedAdmission(time.Now().UTC())
			return false
		}
		return true
	}
	if s.currentBootID != "" && generation.BootID != s.currentBootID {
		s.persistenceErr = errors.New("secret-taint generation boot identity mismatch")
		return false
	}
	e := s.generations[generation]
	cgroupChanged := e == nil && s.hasOtherCGroupLocked(generation)
	if e == nil {
		if len(s.generations) >= s.maxEntries {
			s.noteDroppedAdmission(time.Now().UTC())
			return false
		}
		state := TaintClean
		if cgroupChanged {
			state = TaintTrackingOverflow
			s.noteDroppedAdmission(time.Now().UTC())
		}
		e = &generationEntry{state: state, classes: make(map[SecretClass]struct{})}
	}
	if e.state == TaintClean {
		e.state = TaintSecretTouched
	}
	e.classes[t.SecretClass] = struct{}{}
	if s.durable != nil {
		now, err := secretBootNS()
		if err != nil {
			s.persistenceErr = err
			return false
		}
		e.lastSeen = now
		if err := s.durable.put(generation, e); err != nil {
			s.persistenceErr = err
			return false
		}
	} else {
		e.lastSeen = uint64(time.Now().UnixNano())
	}
	s.generations[generation] = e
	s.indexGenerationLocked(generation)
	if t.LineageID != 0 && !s.bindLineageGenerationLocked(t.LineageID, generation) {
		return false
	}
	return !cgroupChanged
}

func (s *memStore) observeTouchLocked(t Touch) bool {
	s.admissionAttempts++
	if t.LineageID == 0 || !validClass(t.SecretClass) {
		s.droppedAdmissions++
		return false
	}
	now := time.Now().UTC()
	e, ok := s.entries[t.LineageID]
	if !ok {
		if len(s.entries) >= s.maxEntries {
			s.noteDroppedAdmission(now)
			return false
		}
		e = s.getOrCreate(t.LineageID)
	}
	if e.state == TaintClean {
		e.state = TaintSecretTouched
	}
	e.classes[t.SecretClass] = struct{}{}
	e.lastSeen = now
	e.appendHistory(t.At, "touch", string(t.SecretClass))
	return true
}

func (s *memStore) StateForLineage(lineage uint64) TaintState {
	if lineage == 0 {
		return TaintClean
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.persistenceErr != nil {
		return TaintTrackingOverflow
	}
	e, ok := s.entries[lineage]
	if !ok {
		if s.overflowActiveLocked(time.Now().UTC()) {
			return TaintTrackingOverflow
		}
		return TaintClean
	}
	return e.state
}

func (s *memStore) StateForGeneration(generation ProcessGeneration, observed bool, lineage uint64) TaintState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceErr != nil {
		return TaintTrackingOverflow
	}
	if observed && generation.valid() {
		if state := s.generations[generation]; state != nil {
			if lineage != 0 && !s.attachGenerationToLineageLocked(generation, lineage, state) {
				return TaintTrackingOverflow
			}
			return state.state
		}
		if s.overflowActiveLocked(time.Now().UTC()) {
			return TaintTrackingOverflow
		}
		if s.durable == nil {
			if e := s.entries[lineage]; e != nil {
				return e.state
			}
			return TaintClean
		}
		if generation.BootID != s.currentBootID {
			return TaintTrackingOverflow
		}
		if s.hasOtherCGroupLocked(generation) {
			s.noteDroppedAdmission(time.Now().UTC())
			return s.recordUnmatchedGenerationLocked(generation, lineage)
		}
		if generation.StartBootNS < s.startupBootNS {
			return s.recordUnmatchedGenerationLocked(generation, lineage)
		}
		if e := s.entries[lineage]; e != nil {
			if e.state != TaintClean {
				if !s.attachGenerationToLineageLocked(generation, lineage, nil) {
					return TaintTrackingOverflow
				}
				return e.state
			}
		}
		return TaintClean
	}
	if s.durable != nil {
		return TaintTrackingOverflow
	}
	if e := s.entries[lineage]; e != nil {
		return e.state
	}
	if s.overflowActiveLocked(time.Now().UTC()) {
		return TaintTrackingOverflow
	}
	return TaintClean
}

func (s *memStore) attachGenerationToLineageLocked(generation ProcessGeneration, lineage uint64, source *generationEntry) bool {
	if lineage == 0 {
		return true
	}
	lineageEntry := s.entries[lineage]
	if source == nil {
		if lineageEntry == nil || lineageEntry.state == TaintClean {
			return true
		}
		now, err := secretBootNS()
		if err != nil {
			s.persistenceErr = err
			return false
		}
		source = &generationEntry{state: lineageEntry.state, classes: make(map[SecretClass]struct{}, len(lineageEntry.classes)), lastSeen: now}
		for class := range lineageEntry.classes {
			source.classes[class] = struct{}{}
		}
	}
	if lineageEntry == nil {
		if len(s.entries) >= s.maxEntries {
			s.noteDroppedAdmission(time.Now().UTC())
			return false
		}
		lineageEntry = &entry{state: source.state, classes: make(map[SecretClass]struct{}, len(source.classes)), lastSeen: time.Now().UTC()}
		for class := range source.classes {
			lineageEntry.classes[class] = struct{}{}
		}
		lineageEntry.appendHistory(lineageEntry.lastSeen, "restore", "matched exact process generation")
		s.entries[lineage] = lineageEntry
	} else {
		if source.state > lineageEntry.state {
			lineageEntry.state = source.state
		}
		for class := range source.classes {
			lineageEntry.classes[class] = struct{}{}
		}
	}
	if !s.bindLineageGenerationLocked(lineage, generation) {
		return false
	}
	if state := s.generations[generation]; state != nil {
		changed := false
		if lineageEntry.state > state.state {
			state.state = lineageEntry.state
			changed = true
		}
		for class := range lineageEntry.classes {
			if _, ok := state.classes[class]; !ok {
				state.classes[class] = struct{}{}
				changed = true
			}
		}
		if now, err := secretBootNS(); err == nil && now > state.lastSeen {
			state.lastSeen = now
		}
		if s.durable != nil && (changed ||
			state.lastSeen-state.persistedSeen >= uint64(s.touchInterval())) {
			if err := s.durable.put(generation, state); err != nil {
				s.persistenceErr = err
				return false
			}
		}
		return true
	}
	if len(s.generations) >= s.maxEntries {
		s.noteDroppedAdmission(time.Now().UTC())
		return false
	}
	state := &generationEntry{state: lineageEntry.state, classes: make(map[SecretClass]struct{}, len(lineageEntry.classes))}
	for class := range lineageEntry.classes {
		state.classes[class] = struct{}{}
	}
	now, err := secretBootNS()
	if err != nil {
		s.persistenceErr = err
		return false
	}
	state.lastSeen = now
	if s.durable != nil {
		if err := s.durable.put(generation, state); err != nil {
			s.persistenceErr = err
			return false
		}
	}
	s.generations[generation] = state
	s.indexGenerationLocked(generation)
	return true
}

func (s *memStore) hasOtherCGroupLocked(generation ProcessGeneration) bool {
	for cgroupID := range s.generationCgroups[generationBase(generation)] {
		if cgroupID != generation.CGroupID {
			return true
		}
	}
	return false
}

func (s *memStore) indexGenerationLocked(generation ProcessGeneration) {
	base := generationBase(generation)
	ids := s.generationCgroups[base]
	if ids == nil {
		ids = make(map[uint64]struct{})
		s.generationCgroups[base] = ids
	}
	ids[generation.CGroupID] = struct{}{}
}

func (s *memStore) recordUnmatchedGenerationLocked(generation ProcessGeneration, lineage uint64) TaintState {
	if !s.attachGenerationToLineageLocked(generation, lineage, &generationEntry{state: TaintTrackingOverflow, classes: make(map[SecretClass]struct{})}) {
		return TaintTrackingOverflow
	}
	return TaintTrackingOverflow
}

func (s *memStore) ClassesForGeneration(generation ProcessGeneration, observed bool, lineage uint64) []SecretClass {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if observed && generation.valid() {
		if e := s.generations[generation]; e != nil {
			return sortedClasses(e.classes)
		}
	}
	if e := s.entries[lineage]; e != nil {
		return sortedClasses(e.classes)
	}
	return nil
}

func sortedClasses(classes map[SecretClass]struct{}) []SecretClass {
	if len(classes) == 0 {
		return nil
	}
	out := make([]SecretClass, 0, len(classes))
	for class := range classes {
		out = append(out, class)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *memStore) ClassesForLineage(lineage uint64) []SecretClass {
	if lineage == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[lineage]
	if !ok || len(e.classes) == 0 {
		return nil
	}
	out := make([]SecretClass, 0, len(e.classes))
	for c := range e.classes {
		out = append(out, c)
	}
	return out
}

func (s *memStore) PromoteOutboundRestricted(lineage uint64, at time.Time, reason string) {
	if lineage == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[lineage]
	if !ok {
		return
	}
	if e.state >= TaintOutboundRestricted {
		return
	}
	e.state = TaintOutboundRestricted
	e.lastSeen = time.Now().UTC()
	e.appendHistory(at, "promote", "outbound_restricted: "+reason)
	s.persistLineageGenerationLocked(lineage)
	slog.Info("secrettaint promote",
		"lineage", lineage, "state", e.state.String(), "reason", reason)
}

func (s *memStore) PromoteContainmentRequired(lineage uint64, at time.Time, reason string) {
	if lineage == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[lineage]
	if !ok {
		return
	}
	if e.state >= TaintContainmentRequired {
		return
	}
	e.state = TaintContainmentRequired
	e.lastSeen = time.Now().UTC()
	e.appendHistory(at, "promote", "containment_required: "+reason)
	s.persistLineageGenerationLocked(lineage)
	slog.Warn("secrettaint containment required",
		"lineage", lineage, "reason", reason)
}

func (s *memStore) InheritFromParent(parentLineage, childLineage uint64) {
	if parentLineage == 0 || childLineage == 0 || parentLineage == childLineage {
		return
	}
	s.admissionMu.RLock()
	defer s.admissionMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	parent, ok := s.entries[parentLineage]
	if !ok || parent.state == TaintClean {
		return
	}
	s.admissionAttempts++
	child, ok := s.entries[childLineage]
	if !ok {
		if len(s.entries) >= s.maxEntries {
			s.noteDroppedAdmission(time.Now().UTC())
			return
		}
		child = s.getOrCreate(childLineage)
	}
	if child.state < parent.state {
		child.state = parent.state
	}
	for c := range parent.classes {
		child.classes[c] = struct{}{}
	}
	now := time.Now().UTC()
	child.lastSeen = now
	child.appendHistory(now, "inherit", "from parent lineage")
	s.persistLineageGenerationLocked(childLineage)
}

// WithAdmissionBarrier holds secret-taint admission stable while fn performs
// a health-gated baseline seal. No touch or inheritance can be admitted or
// dropped between the loss snapshot and the seal commit.
func (s *memStore) WithAdmissionBarrier(fn func() error) error {
	if fn == nil {
		return errors.New("secrettaint: nil admission barrier callback")
	}
	s.admissionMu.Lock()
	defer s.admissionMu.Unlock()
	return fn()
}

func (s *memStore) ForgetLineage(lineage uint64, reason ForgetReason) bool {
	if lineage == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[lineage]
	if !ok {
		return false
	}
	wasTainted := e.state != TaintClean
	for generation := range s.lineageGenerations[lineage] {
		if !s.deleteGenerationLocked(generation) {
			return false
		}
	}
	delete(s.lineageGenerations, lineage)
	delete(s.entries, lineage)
	slog.Info("secrettaint forget",
		"lineage", lineage,
		"reason", reason.String(),
		"was_state", e.state.String(),
		"classes", len(e.classes))
	return wasTainted
}

func (s *memStore) ForgetGeneration(generation ProcessGeneration) bool {
	if !generation.valid() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := generationBase(generation)
	var matches []ProcessGeneration
	for candidate := range s.generations {
		if generationBase(candidate) == base {
			matches = append(matches, candidate)
		}
	}
	if len(matches) == 0 {
		return false
	}
	for _, candidate := range matches {
		if !s.deleteGenerationLocked(candidate) {
			return false
		}
	}
	return true
}

func (s *memStore) deleteGenerationLocked(generation ProcessGeneration) bool {
	e, ok := s.generations[generation]
	if !ok {
		return false
	}
	if s.durable != nil {
		if err := s.durable.delete(generation); err != nil {
			s.persistenceErr = err
			return false
		}
	}
	delete(s.generations, generation)
	base := generationBase(generation)
	if ids := s.generationCgroups[base]; ids != nil {
		delete(ids, generation.CGroupID)
		if len(ids) == 0 {
			delete(s.generationCgroups, base)
		}
	}
	for lineage, generations := range s.lineageGenerations {
		if _, ok := generations[generation]; ok {
			delete(generations, generation)
			s.generationAssociations--
			if len(generations) == 0 {
				delete(s.lineageGenerations, lineage)
				delete(s.entries, lineage)
			}
		}
	}
	return e != nil
}

func (s *memStore) persistLineageGenerationLocked(lineage uint64) {
	if s.durable == nil || s.persistenceErr != nil {
		return
	}
	generations := s.lineageGenerations[lineage]
	if len(generations) == 0 {
		return
	}
	lineageEntry := s.entries[lineage]
	if lineageEntry == nil {
		return
	}
	for generation := range generations {
		e := s.generations[generation]
		if e == nil {
			continue
		}
		if lineageEntry.state > e.state {
			e.state = lineageEntry.state
		}
		for class := range lineageEntry.classes {
			e.classes[class] = struct{}{}
		}
		if now, err := secretBootNS(); err == nil && now > e.lastSeen {
			e.lastSeen = now
		}
		if err := s.durable.put(generation, e); err != nil {
			s.persistenceErr = err
			return
		}
	}
}

func (s *memStore) bindLineageGenerationLocked(lineage uint64, generation ProcessGeneration) bool {
	if lineage == 0 || !generation.valid() {
		return true
	}
	set := s.lineageGenerations[lineage]
	if _, exists := set[generation]; exists {
		return true
	}
	if s.generationAssociations >= s.maxGenerationAssociations {
		s.noteDroppedAdmission(time.Now().UTC())
		return false
	}
	if set == nil {
		set = make(map[ProcessGeneration]struct{})
		s.lineageGenerations[lineage] = set
	}
	set[generation] = struct{}{}
	s.generationAssociations++
	return true
}

func (s *memStore) Size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

func (s *memStore) Stats() Stats {
	now := time.Now().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Stats{
		TrackedLineages: len(s.entries), MaxLineages: s.maxEntries,
		AdmissionAttempts: s.admissionAttempts, DroppedAdmissions: s.droppedAdmissions,
		OverflowActive:     s.overflowActiveLocked(now) || s.persistenceErr != nil,
		TrackedGenerations: len(s.generations), GenerationPersistenceFailed: s.persistenceErr != nil,
		GenerationAssociations: s.generationAssociations, MaxGenerationAssociations: s.maxGenerationAssociations,
		TouchesWithoutGeneration: s.touchesWithoutGeneration,
	}
}

// Sweep clears entries older than maxAge. Returns count reclaimed.
// Caller should run periodically (e.g. hourly).
func (s *memStore) Sweep(now time.Time) int {
	if s.maxAge <= 0 {
		return 0
	}
	cutoff := now.Add(-s.maxAge)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for lineage, e := range s.entries {
		if e.lastSeen.Before(cutoff) {
			s.generationAssociations -= len(s.lineageGenerations[lineage])
			delete(s.lineageGenerations, lineage)
			delete(s.entries, lineage)
			n++
			slog.Info("secrettaint forget",
				"lineage", lineage,
				"reason", ForgetTTLExpiry.String(),
				"was_state", e.state.String(),
				"age", now.Sub(e.lastSeen).String())
		}
	}
	if !s.overflowPermanent && !s.overflowUntil.IsZero() && !now.Before(s.overflowUntil) {
		s.overflowUntil = time.Time{}
	}
	if s.durable != nil && s.persistenceErr == nil {
		nowBoot, err := secretBootNS()
		if err != nil {
			s.persistenceErr = err
			return n
		}
		for generation, e := range s.generations {
			if e.state != TaintTrackingOverflow && nowBoot >= e.lastSeen && nowBoot-e.lastSeen > uint64(s.maxAge) {
				oldState, oldSeen := e.state, e.lastSeen
				e.state, e.lastSeen = TaintTrackingOverflow, nowBoot
				if err := s.durable.put(generation, e); err != nil {
					e.state, e.lastSeen = oldState, oldSeen
					s.persistenceErr = err
					continue
				}
				for lineage := range s.lineageGenerations {
					if _, ok := s.lineageGenerations[lineage][generation]; ok {
						if lineageEntry := s.entries[lineage]; lineageEntry != nil {
							lineageEntry.state = TaintTrackingOverflow
						}
					}
				}
				n++
			}
		}
	}
	return n
}

// History returns a copy of recent history records for lineage.
func (s *memStore) History(lineage uint64) []historyRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[lineage]
	if !ok {
		return nil
	}
	out := make([]historyRecord, len(e.history))
	copy(out, e.history)
	return out
}

func (s *memStore) getOrCreate(lineage uint64) *entry {
	e, ok := s.entries[lineage]
	if !ok {
		e = &entry{
			state:   TaintClean,
			classes: make(map[SecretClass]struct{}),
		}
		s.entries[lineage] = e
	}
	return e
}

func (s *memStore) noteDroppedAdmission(now time.Time) {
	s.droppedAdmissions++
	if s.durable != nil {
		// A dropped exact generation may remain alive beyond the ordinary
		// TTL. Keep unknown generations uncertain for this daemon lifetime;
		// the next startup boundary will fence any surviving process again.
		s.overflowPermanent = true
		return
	}
	if s.maxAge <= 0 {
		s.overflowPermanent = true
		return
	}
	until := now.Add(s.maxAge)
	if until.After(s.overflowUntil) {
		s.overflowUntil = until
	}
}

func (s *memStore) overflowActiveLocked(now time.Time) bool {
	return s.overflowPermanent || !s.overflowUntil.IsZero() && now.Before(s.overflowUntil)
}

func validClass(class SecretClass) bool {
	switch class {
	case SecretEnv, SecretProcEnviron, SecretCloudCreds, SecretKubeToken,
		SecretGitToken, SecretAPIKey, SecretBrowserSession, SecretSecretFile,
		SecretMetadata, SecretSessionStore, SecretWorkloadIdentity, SecretToken:
		return true
	default:
		return false
	}
}

const historyMax = 16

func (e *entry) appendHistory(at time.Time, kind, detail string) {
	if len(detail) > 256 {
		detail = strings.ToValidUTF8(detail[:256], "�")
	}
	e.history = append(e.history, historyRecord{at: at, kind: kind, detail: detail})
	if len(e.history) > historyMax {
		e.history = e.history[len(e.history)-historyMax:]
	}
}

// AsMemStore exposes the memStore concrete type for test/CLI code that
// needs Sweep + History. Kept off the Store interface to keep the
// interface minimal.
func AsMemStore(s Store) *memStore {
	m, _ := s.(*memStore)
	return m
}

// HistoryRecord exports the audit record for CLI consumers.
type HistoryRecord struct {
	At     time.Time
	Kind   string
	Detail string
}

// HistoryFor returns audit records for lineage (CLI helper).
func HistoryFor(s Store, lineage uint64) []HistoryRecord {
	m := AsMemStore(s)
	if m == nil {
		return nil
	}
	raw := m.History(lineage)
	out := make([]HistoryRecord, len(raw))
	for i, r := range raw {
		out[i] = HistoryRecord{At: r.at, Kind: r.kind, Detail: r.detail}
	}
	return out
}

// AllTainted returns the lineage IDs currently tracked (test + CLI).
func AllTainted(s Store) []uint64 {
	m := AsMemStore(s)
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]uint64, 0, len(m.entries))
	for l := range m.entries {
		out = append(out, l)
	}
	return out
}

// touchInterval is the minimum lastSeen advance that justifies re-journaling an
// otherwise unchanged generation: touchPersistInterval, never more than an
// eighth of the TTL so a short-TTL store still persists liveness in time.
func (s *memStore) touchInterval() time.Duration {
	d := touchPersistInterval
	if s.maxAge > 0 && s.maxAge/8 < d {
		d = s.maxAge / 8
	}
	return d
}
