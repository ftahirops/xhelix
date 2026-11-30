package shadowgate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/review"
)

// Clock separates wall time from a monotonic reading so a wall-clock
// manipulation (NTP step, `date -s`, VM restore) is detected: a window in
// which wall time and monotonic time disagree is incomplete.
type Clock interface {
	Wall() time.Time
	Mono() time.Duration
}

type realClock struct{ base time.Time }

func (c realClock) Wall() time.Time     { return time.Now().UTC() }
func (c realClock) Mono() time.Duration { return time.Since(c.base) } // base carries a monotonic reading

// RealClock is the production clock.
func RealClock() Clock { return realClock{base: time.Now()} }

// ErrNoShadow means no shadow record exists for the policy version: the gate
// fails closed exactly like RefuseGate.
var ErrNoShadow = errors.New("no shadow soak exists for this policy version (run `xhelixctl shadow start`): activation of a new version is refused")

// Config wires a Service. It holds no policy store handle of its own: the
// policy lookups are injected so the package never reaches around the
// policy store's verification.
type Config struct {
	Dir       string // <root>: records live under <Dir>/<unit>/<sha>/<id>/
	MachineID string
	Clock     Clock
	// Loss samples the cumulative sensor loss counters. nil or an error makes
	// every window incomplete (fail closed).
	Loss func() (Loss, error)
	// Signer attests reports; nil makes Gate fail closed.
	Signer cagepolicy.GateSigner
	// Policy returns a verified compiled policy version.
	Policy func(unit, sha string, version int) (cagepolicy.Policy, error)
	// Active returns the active policy of (unit, sha) for the diff summary
	// of status/report views (Gate gets it from the store). nil = none.
	Active func(unit, sha string) *cagepolicy.Policy
	Log    *slog.Logger
}

// Service owns the active shadow instances.
type Service struct {
	cfg Config
	mu  sync.Mutex // structure + Tick + Start/Stop
	// byUnit is the copy-on-write snapshot the event path reads.
	byUnit atomic.Pointer[map[string][]*instance]
	insts  []*instance

	cgMu    sync.RWMutex
	cgUnits map[string]string // cgroup path -> unit ("" = not a learnable unit)

	lastTick atomic.Int64
}

const maxCgroupCache = 8192

// New builds the service. Call Resume to re-arm the active records found on
// disk (their open window was lost: the first window after a restart is
// incomplete).
func New(cfg Config) (*Service, error) {
	if cfg.Dir == "" || cfg.MachineID == "" {
		return nil, fmt.Errorf("shadowgate: dir and machine id are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = RealClock()
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, cgUnits: map[string]string{}}
	s.publish()
	return s, nil
}

// Resume re-arms the records that were active when the daemon last stopped.
// It is separate from New because the policy source may only be usable after
// the policy store is open.
func (s *Service) Resume() { s.resume() }

func (s *Service) publish() {
	m := map[string][]*instance{}
	for _, i := range s.insts {
		m[i.rec.Unit] = append(m[i.rec.Unit], i)
	}
	s.byUnit.Store(&m)
}

func (s *Service) lossNow() (Loss, error) {
	if s.cfg.Loss == nil {
		return Loss{}, fmt.Errorf("loss counters unavailable")
	}
	return s.cfg.Loss()
}

// resume re-arms the active records after a daemon restart.
func (s *Service) resume() {
	if s.cfg.Policy == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	units, _ := os.ReadDir(s.cfg.Dir)
	for _, u := range units {
		if !u.IsDir() || !review.ValidUnitName(u.Name()) {
			continue
		}
		shas, _ := os.ReadDir(filepath.Join(s.cfg.Dir, u.Name()))
		for _, sh := range shas {
			if !sh.IsDir() || !review.ValidSHA256(sh.Name()) {
				continue
			}
			recs, _ := listRecords(s.cfg.Dir, u.Name(), sh.Name())
			for _, d := range recs {
				r, err := d.loadRecord()
				if err != nil || r.State != StateActive {
					continue
				}
				if err := s.rearm(d, r); err != nil {
					s.cfg.Log.Warn("shadow record not resumed", "unit", review.CleanText(r.Unit, 80), "err", review.CleanText(err.Error(), 200))
				}
			}
		}
	}
	s.publish()
}

func (s *Service) rearm(d recDir, r Record) error {
	stop := func(reason string) error {
		r.State, r.StoppedAt, r.StopReason = StateStopped, s.cfg.Clock.Wall(), reason
		_ = d.saveRecord(r)
		_, _ = d.appendAudit(r, "stop", reason, r.StoppedAt)
		return fmt.Errorf("%s", reason)
	}
	p, err := s.cfg.Policy(r.Unit, r.SHA, r.PolicyVersion)
	if err != nil || p.Hash != r.PolicyHash {
		return stop("policy missing or hash changed at daemon start: shadow stopped")
	}
	ev, err := NewEvaluator(p)
	if err != nil {
		return stop("policy does not verify at daemon start: shadow stopped")
	}
	ws, head, problem := d.loadWindows(r)
	if problem != "" {
		return stop("window chain does not verify at daemon start: " + problem)
	}
	es, _, aprob := d.loadAudit(r)
	if aprob != "" {
		return stop("audit log does not verify at daemon start: " + aprob)
	}
	missing, mprob := verifyWindowsAgainstAudit(ws, es)
	if mprob != "" {
		return stop("window/audit cross-check failed at daemon start: " + mprob)
	}
	if missing {
		_, _ = d.appendAudit(r, "healed", windowDetail(ws[len(ws)-1]), s.cfg.Clock.Wall())
		_, _ = d.appendAudit(r, "window", windowDetail(ws[len(ws)-1]), s.cfg.Clock.Wall())
	}
	if head == "" {
		head = r.Genesis
	}
	i := newInstance(s, d, r, ev, head)
	if len(ws) > 0 {
		i.lastHour = ws[len(ws)-1].Hour
	}
	i.openWindow(s.cfg.Clock.Wall(), s.cfg.Clock.Mono(), "daemon_restart")
	_, _ = d.appendAudit(r, "restart", "daemon restart: the open window's counters were lost; this hour is incomplete", s.cfg.Clock.Wall())
	s.insts = append(s.insts, i)
	return nil
}

// ---- Start / Stop ----

// Start begins (or returns the already active) shadow of policy version
// `version` of (unit, sha). Observation only: it needs no signature and
// changes nothing but its own record; it is written to the audit log.
func (s *Service) Start(unit, sha string, version int) (Record, bool, error) {
	if s.cfg.Policy == nil {
		return Record{}, false, fmt.Errorf("policy source unavailable")
	}
	p, err := s.cfg.Policy(unit, sha, version)
	if err != nil {
		return Record{}, false, err
	}
	if p.Unit != unit || p.SHA256 != sha || p.PolicyVersion != version {
		return Record{}, false, fmt.Errorf("policy does not match the requested unit, binary or version")
	}
	ev, err := NewEvaluator(p) // verifies the hash
	if err != nil {
		return Record{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.insts {
		if i.rec.Unit == unit && i.rec.SHA == sha {
			if i.rec.PolicyVersion == version && i.rec.PolicyHash == p.Hash {
				return i.snapshotRecord(), false, nil
			}
			return Record{}, false, fmt.Errorf("a shadow of v%d is already active for this unit and binary: stop it first (one active shadow per unit and binary)", i.rec.PolicyVersion)
		}
	}
	recs, err := listRecords(s.cfg.Dir, unit, sha)
	if err != nil {
		return Record{}, false, err
	}
	for _, d := range recs {
		if r, err := d.loadRecord(); err == nil && r.PolicyVersion == version && r.PolicyHash != p.Hash {
			return Record{}, false, fmt.Errorf("the policy hash of v%d changed since an earlier shadow of it began: refusing", version)
		}
	}
	now := s.cfg.Clock.Wall()
	id := recordID(version, p.Hash, now)
	td, err := targetDir(s.cfg.Dir, unit, sha)
	if err != nil {
		return Record{}, false, err
	}
	d := recDir{dir: filepath.Join(td, id)}
	if _, err := os.Stat(d.dir); err == nil {
		return Record{}, false, fmt.Errorf("a shadow record %s already exists (started in the same second)", id)
	}
	r := Record{Format: RecordFormat, ID: id, Unit: unit, SHA: sha, PolicyVersion: version, PolicyHash: p.Hash, PolicyCreatedAt: p.CreatedAt,
		MachineID: s.cfg.MachineID, StartedAt: now, Genesis: genesisOf(id, p.Hash, s.cfg.MachineID), State: StateActive}
	if err := d.saveRecord(r); err != nil {
		return Record{}, false, err
	}
	if _, err := d.appendAudit(r, "start", fmt.Sprintf("policy v%d %s", version, p.Hash[:12]), now); err != nil {
		os.RemoveAll(d.dir)
		return Record{}, false, err
	}
	i := newInstance(s, d, r, ev, r.Genesis)
	i.openWindow(now, s.cfg.Clock.Mono(), "partial_hour")
	s.insts = append(s.insts, i)
	s.publish()
	s.prune(unit, sha)
	return r, true, nil
}

// prune keeps the newest MaxRecordsPerTarget records of (unit, sha); only
// STOPPED records are ever removed.
func (s *Service) prune(unit, sha string) {
	recs, _ := listRecords(s.cfg.Dir, unit, sha)
	for n, d := range recs {
		if n < MaxRecordsPerTarget {
			continue
		}
		if r, err := d.loadRecord(); err == nil && r.State == StateStopped {
			os.RemoveAll(d.dir)
		}
	}
}

// Stop ends the active shadow of (unit, sha). Its open window is closed as
// incomplete (stopped mid-hour).
func (s *Service) Stop(unit, sha, reason string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, i := range s.insts {
		if i.rec.Unit == unit && i.rec.SHA == sha {
			now := s.cfg.Clock.Wall()
			loss, lerr := s.lossNow()
			i.closeWindow(now, loss, lerr, "shadow_stopped", nil)
			i.stop(now, review.CleanText(reason, 120))
			r := i.snapshotRecord()
			s.insts = append(s.insts[:n], s.insts[n+1:]...)
			s.publish()
			return r, nil
		}
	}
	return Record{}, fmt.Errorf("no active shadow for this unit and binary")
}

// ActiveCount is the number of active shadows.
func (s *Service) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.insts)
}

// ---- Tick ----

// Tick advances every active instance: it samples loss, detects clock
// anomalies and closes the window whose hour has ended. The daemon calls it
// every few seconds (Run); tests call it with a fake clock.
func (s *Service) Tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, mono := s.cfg.Clock.Wall(), s.cfg.Clock.Mono()
	loss, lerr := s.lossNow()
	var done []*instance
	for _, i := range s.insts {
		if i.tick(now, mono, loss, lerr) {
			done = append(done, i)
		}
	}
	if len(done) > 0 {
		var keep []*instance
		for _, i := range s.insts {
			stopped := false
			for _, d := range done {
				if d == i {
					stopped = true
				}
			}
			if !stopped {
				keep = append(keep, i)
			}
		}
		s.insts = keep
		s.publish()
	}
	s.lastTick.Store(now.Unix())
}

// Run ticks until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Tick()
		}
	}
}

// ---- event path ----

func (s *Service) unitOf(class, path string) string {
	s.cgMu.RLock()
	u, ok := s.cgUnits[path]
	s.cgMu.RUnlock()
	if ok {
		return u
	}
	u, _ = baseline.UnitFromCgroup(class, path)
	s.cgMu.Lock()
	if len(s.cgUnits) >= maxCgroupCache {
		s.cgUnits = map[string]string{}
	}
	s.cgUnits[path] = u
	s.cgMu.Unlock()
	return u
}

// ObserveUnitEvent is the pipeline's hook (pkg/pipeline.UnitShadowSink): the
// SAME attribution point as unit learning (kernel cgroup -> systemd unit,
// verified exe digest). It never blocks, never mutates the event and never
// returns an error: shadow evaluation is observation only.
func (s *Service) ObserveUnitEvent(ev model.Event, obs baseline.UnitObservation) {
	m := s.byUnit.Load()
	if m == nil || len(*m) == 0 || obs.CGroupClass != "system" {
		return
	}
	unit := s.unitOf(obs.CGroupClass, obs.CGroupPath)
	if unit == "" {
		return
	}
	insts := (*m)[unit]
	if len(insts) == 0 {
		return
	}
	sha := obs.ExeSHA256
	var o Observation
	var judged, converted bool
	for _, i := range insts {
		switch {
		case sha == i.rec.SHA:
			if !converted {
				o, judged = Convert(&ev, &obs)
				converted = true
			}
			if obs.ExePath != "" {
				i.learnExePath(obs.ExePath)
			}
			if judged {
				i.observe(o, ev.Time)
			}
		case sha == "":
			// attributable to the unit, but not to a binary: never guessed
			if !converted {
				o, judged = Convert(&ev, &obs)
				converted = true
			}
			if judged {
				i.unattributed()
			}
		default:
			i.otherBinary(&ev, &obs)
		}
	}
}

// ---- instance ----

type instance struct {
	svc   *Service
	dir   recDir
	eval  *Evaluator
	rec   Record // guarded by recMu for the mutable fields
	recMu sync.Mutex

	mu  sync.RWMutex // event path: RLock; window rotation: Lock
	cur *acc

	// tick-owned (under Service.mu)
	baseLoss     Loss
	baseOK       bool
	lastWall     time.Time
	lastMono     time.Duration
	holes        []string
	sawUnhealthy bool
	reset        bool
	prevHash     string
	lastHour     time.Time
	lastErr      string

	exePath  atomic.Pointer[string]
	replaced atomic.Bool
	dirty    atomic.Bool
}

func newInstance(s *Service, d recDir, r Record, ev *Evaluator, head string) *instance {
	i := &instance{svc: s, dir: d, rec: r, eval: ev, prevHash: head}
	if r.ExePath != "" {
		p := r.ExePath
		i.exePath.Store(&p)
	}
	if r.BinaryReplaced {
		i.replaced.Store(true)
	}
	return i
}

func (i *instance) snapshotRecord() Record {
	i.recMu.Lock()
	defer i.recMu.Unlock()
	return i.rec
}

// openWindow starts the accumulator for the hour containing now (used at
// start and resume, when no window is open).
func (i *instance) openWindow(now time.Time, mono time.Duration, startReason string) {
	a := newAcc(now.UTC().Truncate(time.Hour), now)
	i.beginWindow(now, mono, startReason)
	i.mu.Lock()
	i.cur = a
	i.mu.Unlock()
}

// beginWindow resets the per-window tick state. A window that does not
// start within StartTolerance of its hour start is a partial hour;
// startReason is recorded as a hole.
func (i *instance) beginWindow(now time.Time, mono time.Duration, startReason string) {
	hour := now.UTC().Truncate(time.Hour)
	i.holes = nil
	late := now.Sub(hour) > StartTolerance
	if startReason != "" && startReason != "partial_hour" {
		i.holes = append(i.holes, startReason)
	}
	if late {
		i.holes = appendHole(i.holes, "partial_hour")
	}
	i.sawUnhealthy, i.reset = false, false
	i.lastWall, i.lastMono = now, mono
	loss, err := i.svc.lossNow()
	i.baseLoss, i.baseOK = loss, err == nil
}

func (i *instance) observe(o Observation, at time.Time) {
	v := i.eval.Eval(o)
	ki := kindIndex(o.Kind)
	i.mu.RLock()
	a := i.cur
	switch v.Result {
	case Allowed:
		a.evaluated[ki].Add(1)
		a.allowed.Add(1)
	case AllowedAmbiguousProto:
		a.evaluated[ki].Add(1)
		a.ambiguousProto.Add(1)
	case ExpectedBlock:
		a.evaluated[ki].Add(1)
		a.expected.Add(1)
		a.block(v, o.Kind, at)
	case WouldBlock:
		a.evaluated[ki].Add(1)
		a.unexpected.Add(1)
		a.block(v, o.Kind, at)
	default:
		a.unattributed.Add(1)
	}
	i.mu.RUnlock()
}

func (i *instance) unattributed() {
	i.mu.RLock()
	i.cur.unattributed.Add(1)
	i.mu.RUnlock()
}

func (i *instance) learnExePath(p string) {
	if i.exePath.Load() == nil {
		if len(p) > 512 {
			return
		}
		q := p // escapes only on this rare path, never per event
		if i.exePath.CompareAndSwap(nil, &q) {
			i.dirty.Store(true)
		}
	}
}

// otherBinary handles an event of the same unit running a DIFFERENT binary:
// usually a child (counted, never judged: the learned profile of that child
// is another (unit, sha)); but the SAME path now running another sha256 is a
// replaced binary (package upgrade or tampering) and ends the shadow's
// validity.
func (i *instance) otherBinary(ev *model.Event, obs *baseline.UnitObservation) {
	if isExecEvent(ev) && obs.ParentSHA256 == i.rec.SHA {
		i.mu.RLock()
		i.cur.childExecs.Add(1)
		i.mu.RUnlock()
	}
	if p := i.exePath.Load(); p != nil && obs.ExePath == *p && obs.ExePath != "" {
		if i.replaced.CompareAndSwap(false, true) {
			i.dirty.Store(true)
		}
	}
}

// tick returns true when the instance has finished (expired) and must be
// removed.
func (i *instance) tick(now time.Time, mono time.Duration, loss Loss, lerr error) bool {
	// persist the mutable record fields learned on the event path
	if i.dirty.Swap(false) {
		i.recMu.Lock()
		if p := i.exePath.Load(); p != nil {
			i.rec.ExePath = *p
		}
		wasReplaced := i.rec.BinaryReplaced
		i.rec.BinaryReplaced = i.replaced.Load()
		r := i.rec
		i.recMu.Unlock()
		if err := i.dir.saveRecord(r); err != nil {
			i.lastErr = err.Error()
		}
		if r.BinaryReplaced && !wasReplaced {
			i.holes = appendHole(i.holes, "unit_binary_replaced")
			_, _ = i.dir.appendAudit(r, "binary_replaced", "the unit's binary path now runs another sha256: shadow invalid, restart it for the new binary", now)
		}
	}
	// clock anomalies
	if !i.lastWall.IsZero() {
		wallD, monoD := now.Sub(i.lastWall), mono-i.lastMono
		if monoD > MaxTickGap {
			i.holes = appendHole(i.holes, "tick_gap")
		}
		if d := wallD - monoD; d > ClockTolerance || d < -ClockTolerance {
			i.holes = appendHole(i.holes, "clock_jump")
			_, _ = i.dir.appendAudit(i.rec, "clock", fmt.Sprintf("wall %s vs monotonic %s", wallD, monoD), now)
		}
	}
	i.lastWall, i.lastMono = now, mono
	if lerr != nil {
		i.holes = appendHole(i.holes, "loss_unavailable")
	} else if loss.Unhealthy > 0 {
		i.sawUnhealthy = true
	}
	if now.Sub(i.rec.StartedAt) > MaxRecordDays*24*time.Hour {
		i.closeWindow(now, loss, lerr, "shadow_expired", nil)
		i.stop(now, "expired (bounded record): restart for a fresh soak")
		return true
	}
	hour := now.UTC().Truncate(time.Hour)
	if hour.After(i.cur.hour) {
		i.closeWindow(now, loss, lerr, "", newAcc(hour, now))
		i.beginWindow(now, mono, "partial_hour")
	}
	return false
}

func appendHole(h []string, r string) []string {
	for _, x := range h {
		if x == r {
			return h
		}
	}
	return append(h, r)
}

// closeWindow freezes the open window, classifies it, chains it and
// persists it. extraHole is an additional observation hole for this window.
// next, when not nil, becomes the open window atomically with the close, so
// no event is counted into a window that was already frozen.
func (i *instance) closeWindow(now time.Time, loss Loss, lerr error, extraHole string, next *acc) {
	i.mu.Lock()
	old := i.cur
	if next != nil {
		i.cur = next
	}
	i.mu.Unlock()
	w := old.snapshot()
	w.End = now
	holes := append([]string(nil), i.holes...)
	holes = append(holes, w.Reasons...)
	if extraHole != "" {
		holes = appendHole(holes, extraHole)
	}
	reset := i.reset
	if lerr == nil && i.baseOK {
		w.Loss, reset = loss.Sub(i.baseLoss)
	} else {
		holes = appendHole(holes, "loss_unavailable")
	}
	w.State, w.Reasons = ClassifyWindow(w, holes, reset, i.sawUnhealthy)
	if !w.Hour.After(i.lastHour) && !i.lastHour.IsZero() {
		i.lastErr = "clock regression: a window for this hour already exists; this one is discarded"
		return
	}
	w.PrevHash = i.prevHash
	w.Hash = w.ComputeHash()
	if err := i.dir.writeWindow(w); err != nil {
		i.lastErr = "window write failed: " + err.Error()
		i.svc.cfg.Log.Error("shadow window not persisted", "unit", review.CleanText(i.rec.Unit, 80), "err", err)
		return
	}
	i.prevHash, i.lastHour = w.Hash, w.Hour
	if _, err := i.dir.appendAudit(i.rec, "window", windowDetail(w), now); err != nil {
		i.lastErr = "audit append failed: " + err.Error()
	}
}

func (i *instance) stop(now time.Time, reason string) {
	i.recMu.Lock()
	i.rec.State, i.rec.StoppedAt, i.rec.StopReason = StateStopped, now, reason
	r := i.rec
	i.recMu.Unlock()
	if err := i.dir.saveRecord(r); err != nil {
		i.lastErr = err.Error()
	}
	_, _ = i.dir.appendAudit(r, "stop", reason, now)
}

// ---- views ----

// WindowBrief is a window row for status tables.
type WindowBrief struct {
	Hour         time.Time `json:"hour"`
	State        State     `json:"state"`
	Reasons      []string  `json:"reasons,omitempty"`
	Events       uint64    `json:"events"`
	Allowed      uint64    `json:"allowed"`
	Expected     uint64    `json:"expected_blocks"`
	Unexpected   uint64    `json:"unexpected_blocks"`
	Unattributed uint64    `json:"unattributed"`
}

// Status is the view behind `shadow.status` / `shadow.report`.
type Status struct {
	Record    Record                 `json:"record"`
	Active    bool                   `json:"active"`
	Integrity string                 `json:"integrity_problem,omitempty"`
	Windows   []WindowBrief          `json:"windows"` // newest last, bounded
	Report    cagepolicy.GateReport  `json:"report"`  // computed now, unattested
	Attested  *cagepolicy.GateReport `json:"attested,omitempty"`
	Needed    int                    `json:"windows_needed"`
	ETA       time.Time              `json:"earliest_pass,omitempty"`
	Open      *WindowBrief           `json:"open_window,omitempty"`
	LastError string                 `json:"last_error,omitempty"`
}

const maxStatusWindows = 24 * 14

// load finds the record to report on: the newest record of (unit, sha)
// whose version matches (version 0 = any).
func (s *Service) load(unit, sha string, version int) (recDir, Record, error) {
	recs, err := listRecords(s.cfg.Dir, unit, sha)
	if err != nil {
		return recDir{}, Record{}, err
	}
	for _, d := range recs {
		r, err := d.loadRecord()
		if err != nil {
			continue
		}
		if version != 0 && r.PolicyVersion != version {
			continue
		}
		return d, r, nil
	}
	return recDir{}, Record{}, ErrNoShadow
}

// Status computes the live view of the newest record of (unit, sha) for
// `version` (0 = newest of any version). attest adds an attested report.
func (s *Service) Status(unit, sha string, version int, attest bool) (Status, error) {
	d, r, err := s.load(unit, sha, version)
	if err != nil {
		return Status{}, err
	}
	p, err := s.cfg.Policy(unit, sha, r.PolicyVersion)
	if err != nil {
		return Status{}, err
	}
	var active *cagepolicy.Policy
	if s.cfg.Active != nil {
		active = s.cfg.Active(unit, sha)
	}
	g, ws, problem, err := s.compute(d, r, p, active)
	if err != nil {
		return Status{}, err
	}
	st := Status{Record: r, Integrity: problem, Report: g}
	s.mu.Lock()
	for _, i := range s.insts {
		if i.rec.ID == r.ID {
			st.Active, st.LastError = true, i.lastErr
			i.mu.RLock()
			a := i.cur
			var ev, tot uint64
			for k := range a.evaluated {
				ev += a.evaluated[k].Load()
			}
			tot = a.allowed.Load() + a.ambiguousProto.Load()
			st.Open = &WindowBrief{Hour: a.hour, State: "open", Events: ev, Allowed: tot, Expected: a.expected.Load(), Unexpected: a.unexpected.Load(), Unattributed: a.unattributed.Load()}
			i.mu.RUnlock()
		}
	}
	s.mu.Unlock()
	from := 0
	if len(ws) > maxStatusWindows {
		from = len(ws) - maxStatusWindows
	}
	for _, w := range ws[from:] {
		st.Windows = append(st.Windows, WindowBrief{Hour: w.Hour, State: w.State, Reasons: w.Reasons, Events: w.Events(), Allowed: w.Allowed + w.AmbiguousProto,
			Expected: w.Expected, Unexpected: w.Unexpected, Unattributed: w.Unattributed})
	}
	if g.Shadow != nil {
		if need := MinRunWindows - g.Shadow.RunWindows; need > 0 {
			st.Needed = need
			if st.Active && len(ws) > 0 && ws[len(ws)-1].State == StateComplete {
				st.ETA = s.cfg.Clock.Wall().UTC().Add(time.Duration(need) * time.Hour)
			}
		}
	}
	if attest && s.cfg.Signer != nil {
		a := g
		if err := cagepolicy.AttestGate(&a, s.cfg.Signer); err == nil {
			st.Attested = &a
		}
	}
	return st, nil
}

// compute loads and verifies a record and builds its report. A record that
// fails verification yields a FAILING report carrying the problem.
func (s *Service) compute(d recDir, r Record, p cagepolicy.Policy, active *cagepolicy.Policy) (cagepolicy.GateReport, []Window, string, error) {
	ws, _, problem := d.loadWindows(r)
	es, auditHead, aprob := d.loadAudit(r)
	if problem == "" && aprob != "" {
		problem = "audit log: " + aprob
	}
	if problem == "" {
		if _, mp := verifyWindowsAgainstAudit(ws, es); mp != "" {
			problem = mp
		}
	}
	ev, err := NewEvaluator(p)
	if err != nil {
		return cagepolicy.GateReport{}, nil, "", err
	}
	g := ComputeReport(ReportInput{Unit: r.Unit, SHA: r.SHA, Policy: p, Active: active, Record: r, Windows: ws, AuditHead: auditHead,
		Integrity: problem, CannotShadow: ev.CannotShadow, Critical: ev.Critical, Machine: s.cfg.MachineID, Now: s.cfg.Clock.Wall()})
	return g, ws, problem, nil
}

// Gate implements cagepolicy.GateVerifier: the REAL gate. It builds the
// report from the persisted shadow record and attests it with the daemon
// key. No shadow record, no policy match or no signing key is an ERROR
// (fail closed, exactly like RefuseGate); a record that exists but does not
// qualify yields a signed FAIL report whose blockers say why.
func (s *Service) Gate(ctx context.Context, unit, sha string, p cagepolicy.Policy, active *cagepolicy.Policy) (cagepolicy.GateReport, error) {
	if s.cfg.Signer == nil {
		return cagepolicy.GateReport{}, fmt.Errorf("no shadow-gate attestation key: activation is refused")
	}
	if err := ctx.Err(); err != nil {
		return cagepolicy.GateReport{}, err
	}
	d, r, err := s.load(unit, sha, p.PolicyVersion)
	if err != nil {
		return cagepolicy.GateReport{}, err
	}
	// prefer the newest record of THIS policy hash
	if r.PolicyHash != p.Hash {
		recs, _ := listRecords(s.cfg.Dir, unit, sha)
		for _, cand := range recs {
			if cr, e := cand.loadRecord(); e == nil && cr.PolicyVersion == p.PolicyVersion && cr.PolicyHash == p.Hash {
				d, r = cand, cr
				break
			}
		}
	}
	g, _, _, err := s.compute(d, r, p, active)
	if err != nil {
		return cagepolicy.GateReport{}, err
	}
	if err := cagepolicy.AttestGate(&g, s.cfg.Signer); err != nil {
		return cagepolicy.GateReport{}, err
	}
	return g, nil
}

// SortedUnits is a small helper for status listings.
func (s *Service) ActiveRecords() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.insts))
	for _, i := range s.insts {
		out = append(out, i.snapshotRecord())
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out
}
