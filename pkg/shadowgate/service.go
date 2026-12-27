package shadowgate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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
	// WorkloadResolver must be the same resolver unit learning uses, so the
	// gate judges a registered workload's events under its workload key.
	WorkloadResolver baseline.WorkloadResolver
	// StrayWorkload reports that a cgroup path is a registered workload's
	// unit running OUTSIDE its cage slice (pkg/cageworkload StrayUnit). An
	// event from such a process marks the workload's open shadow window
	// incomplete: the app is running but is not being judged. nil = off.
	StrayWorkload baseline.WorkloadResolver
	// WorkloadRegistered reports whether a workload name is in the loaded
	// registry. A shadow for an unregistered workload key can receive no
	// events, so its windows are incomplete. nil = not checked.
	WorkloadRegistered func(name string) bool
	Log                *slog.Logger
	// Names supplies, for the policy's signed hostnames (egress:name:...),
	// the addresses each resolved to at event time (pkg/cagedns validated).
	// nil: named entries stay in CannotShadow and HOLD the gate.
	Names NameAddrSource
}

// Service owns the active shadow instances.
type Service struct {
	cfg Config
	mu  sync.Mutex // structure + Tick + Start/Stop
	// byUnit is the copy-on-write snapshot the event path reads.
	byUnit atomic.Pointer[map[string][]*instance]
	insts  []*instance
	// retired are stopped/expired instances that still hold evidence_lost
	// marks that are not yet durable (F2): retried each tick, consulted by
	// every report, never forgotten while pending.
	retired []*instance

	cgMu    sync.RWMutex
	cgUnits map[string]cgIdentity // cgroup path -> identity

	lastTick atomic.Int64
}

const maxCgroupCache = 8192

// cgIdentity is what one cgroup path means to the gate.
type cgIdentity struct {
	unit  string // learning key ("" = not a learnable identity)
	stray string // workload key whose unit runs here, outside its slice ("" = none)
}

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
	s := &Service{cfg: cfg, cgUnits: map[string]cgIdentity{}}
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
	ev, err := NewEvaluatorWith(p, s.cfg.Names)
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
	ev, err := NewEvaluatorWith(p, s.cfg.Names) // verifies the hash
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
	sameVersion := 0
	for _, d := range recs {
		if r, err := d.loadRecord(); err == nil && r.PolicyVersion == version {
			if r.PolicyHash != p.Hash {
				return Record{}, false, fmt.Errorf("the policy hash of v%d changed since an earlier shadow of it began: refusing", version)
			}
			sameVersion++
		}
	}
	// F1: shadow records are EVIDENCE and are never evicted; the number of
	// start/stop cycles is capped instead.
	if sameVersion >= MaxRecordsPerTarget || len(recs) >= MaxRecordsPerUnitSHA {
		return Record{}, false, fmt.Errorf("refusing to start: %d shadow records of v%d (%d for this binary) already exist and shadow evidence is never evicted; compile a new policy version to start a fresh soak", sameVersion, version, len(recs))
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
	return r, true, nil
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
			if strings.TrimSpace(reason) == "" {
				reason = "operator: no reason given"
			}
			i.closeWindow(now, loss, lerr, "shadow_stopped", nil)
			i.stop(now, review.CleanText(reason, 120))
			r := i.snapshotRecord()
			s.retire(i)
			s.insts = append(s.insts[:n], s.insts[n+1:]...)
			s.publish()
			return r, nil
		}
	}
	return Record{}, fmt.Errorf("no active shadow for this unit and binary")
}

// retire keeps a finished instance reachable while it has non-durable
// evidence_lost marks. Called under s.mu.
func (s *Service) retire(i *instance) {
	if len(i.lostPending) > 0 {
		s.retired = append(s.retired, i)
	}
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
			s.retire(i)
		}
	}
	var still []*instance
	for _, i := range s.retired {
		i.flushLost(now)
		if len(i.lostPending) > 0 {
			still = append(still, i)
		}
	}
	s.retired = still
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

// judgedClass: unit identity exists only for "system" cgroups, except under
// the workload-cage root, where the path alone decides. The classifier can
// label a workload's own cgroup "user" (a unit named user-*.service) or
// "container" (a container below the slice); the cage covers those processes,
// so the gate must judge them too.
func judgedClass(obs baseline.UnitObservation) bool {
	return obs.CGroupClass == "system" || baseline.InCageRoot(obs.CGroupPath)
}

func (s *Service) unitOf(class, path string) string { return s.identityOf(class, path).unit }

func (s *Service) identityOf(class, path string) cgIdentity {
	s.cgMu.RLock()
	id, ok := s.cgUnits[path]
	s.cgMu.RUnlock()
	if ok {
		return id
	}
	id.unit, _ = baseline.UnitFromCgroupWith(s.cfg.WorkloadResolver, class, path)
	if s.cfg.StrayWorkload != nil && !baseline.InCageRoot(path) {
		if name, ok := s.cfg.StrayWorkload(path); ok && baseline.IsWorkloadKey(baseline.WorkloadKey(name)) {
			id.stray = baseline.WorkloadKey(name)
		}
	}
	s.cgMu.Lock()
	if len(s.cgUnits) >= maxCgroupCache {
		s.cgUnits = map[string]cgIdentity{}
	}
	s.cgUnits[path] = id
	s.cgMu.Unlock()
	return id
}

// ObserveUnitEvent is the pipeline's hook (pkg/pipeline.UnitShadowSink): the
// SAME attribution point as unit learning (kernel cgroup -> systemd unit,
// verified exe digest). It never blocks, never mutates the event and never
// returns an error: shadow evaluation is observation only.
func (s *Service) ObserveUnitEvent(ev model.Event, obs baseline.UnitObservation) {
	m := s.byUnit.Load()
	if m == nil || len(*m) == 0 || !judgedClass(obs) {
		return
	}
	id := s.identityOf(obs.CGroupClass, obs.CGroupPath)
	if id.stray != "" {
		// The workload's unit is alive outside its slice: whatever it does
		// now is not judged. Its shadow must not count this hour.
		hour := ev.Time.UTC().Truncate(time.Hour).Unix()
		for _, i := range (*m)[id.stray] {
			for {
				old := i.outsideHour.Load()
				if hour <= old || i.outsideHour.CompareAndSwap(old, hour) {
					break
				}
			}
		}
	}
	unit := id.unit
	if unit == "" {
		return
	}
	insts := (*m)[unit]
	if len(insts) == 0 {
		return
	}
	sha := obs.ExeSHA256
	// F3: the cage is per unit cgroup, so EVERY process in the unit's cgroup
	// (any binary, any depth) is judged against the policy; the event's own
	// exe sha is no longer the judgement key. The record stays bound to the
	// unit's MAIN binary sha (i.rec.SHA).
	o, judged := Convert(&ev, &obs)
	for _, i := range insts {
		switch {
		case sha == i.rec.SHA:
			if obs.ExePath != "" {
				i.learnExePath(obs.ExePath)
			}
		case sha != "":
			i.noteOtherBinary(&obs)
		}
		if judged {
			i.observe(o, ev.Time, sha != i.rec.SHA)
		} else if dst, ok := udpBytesDest(&ev, &obs); ok {
			i.observeUDPBytes(dst) // F4: evidence the connect-based shadow cannot judge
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

	// outsideHour is the (unix) hour of the latest event that showed the
	// workload's unit running outside its cage slice. The tick turns it into
	// a hole of the window for THAT hour (an event seen just after an hour
	// boundary must not mark the hour that is about to be closed).
	outsideHour atomic.Int64

	// tick-owned (under Service.mu)
	baseLoss     Loss
	baseOK       bool
	lastWall     time.Time
	lastMono     time.Duration
	holes        []string
	sawUnhealthy bool
	sawSkipped   bool
	reset        bool
	lastLoss     Loss
	lastLossOK   bool
	lostPending  []string // evidence_lost marks not yet durable (F2); tick-owned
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
	a := newAcc(now.UTC().Truncate(time.Hour), now, i.eval)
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
	i.sawUnhealthy, i.sawSkipped, i.reset = false, false, false
	i.lastWall, i.lastMono = now, mono
	loss, err := i.svc.lossNow()
	i.baseLoss, i.baseOK = loss, err == nil
	i.lastLoss, i.lastLossOK = loss, err == nil
	if err == nil && loss.Skipped > 0 {
		i.sawSkipped = true
	}
}

func (i *instance) observe(o Observation, at time.Time, child bool) {
	if o.At.IsZero() {
		o.At = at
	}
	ki := kindIndex(o.Kind)
	i.mu.RLock()
	a := i.cur
	if o.Datagram && o.Addr.IsValid() {
		// One decision per (destination, udp) per window: the datagrams of one
		// flow are not N decisions. A full table never passes silently: the
		// window becomes incomplete and this destination is not judged.
		first, over := a.noteUDPJudged(o.Addr, o.Port)
		if over {
			a.addReason("udp_destinations_overflow")
		}
		if !first {
			i.mu.RUnlock()
			return
		}
	}
	v := i.eval.Eval(o)
	if child && o.Kind == KindExec {
		a.childExecs.Add(1)
	}
	switch v.Result {
	case Allowed:
		a.evaluated[ki].Add(1)
		a.allowed.Add(1)
		if v.Entry > 0 && v.Entry <= len(a.covered) {
			a.covered[v.Entry-1].Add(1)
		}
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
		// a judgeable kind inside the unit's cgroup that cannot be judged
		// (F5): counted, listed and bounded by MaxUnattributedJudgeable
		a.unattributed.Add(1)
		a.unattributedJudgeable(describeUnjudged(o))
	}
	i.mu.RUnlock()
}

func describeUnjudged(o Observation) string {
	q := func(s string) string {
		if s == "" {
			return "?"
		}
		return clean(s)
	}
	switch o.Kind {
	case KindExec:
		return "exec:" + q(o.SHA) + "|" + q(o.Path)
	case KindEgress:
		return "egress:" + q(o.Addr.String()) + "|" + strconv.Itoa(int(o.Port))
	case KindListen:
		return "listen:" + q(protoName(o.Proto)) + ":" + strconv.Itoa(int(o.Port))
	}
	return "file:" + q(o.FilePath)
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

// noteOtherBinary handles an event of the same unit running a DIFFERENT
// binary. The event itself is judged by observe; here only the replaced-binary
// rule remains: the SAME path now running another sha256 is a replaced binary
// (package upgrade or tampering) and ends the shadow's validity.
func (i *instance) noteOtherBinary(obs *baseline.UnitObservation) {
	if p := i.exePath.Load(); p != nil && obs.ExePath == *p && obs.ExePath != "" {
		if i.replaced.CompareAndSwap(false, true) {
			i.dirty.Store(true)
		}
	}
}

// tick returns true when the instance has finished (expired) and must be
// removed.
func (i *instance) tick(now time.Time, mono time.Duration, loss Loss, lerr error) bool {
	i.flushLost(now)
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
	// workload-cage observation holes
	if seen := i.outsideHour.Load(); seen != 0 {
		i.mu.RLock()
		open := int64(0)
		if i.cur != nil {
			open = i.cur.hour.Unix()
		}
		i.mu.RUnlock()
		if seen <= open { // for the open window (or older): consume it
			i.outsideHour.CompareAndSwap(seen, 0)
		}
		if seen == open && open != 0 {
			if !hasHole(i.holes, "workload_outside_slice") {
				_, _ = i.dir.appendAudit(i.rec, "workload_outside_slice", "the workload's unit was seen running outside its cage slice: it is not being judged", now)
			}
			i.holes = appendHole(i.holes, "workload_outside_slice")
		}
		// seen > open: it belongs to the next window; keep it for the tick
		// after the rotation.
	}
	if name, ok := strings.CutPrefix(i.rec.Unit, baseline.WorkloadKeyPrefix); ok && i.svc.cfg.WorkloadRegistered != nil && !i.svc.cfg.WorkloadRegistered(name) {
		i.holes = appendHole(i.holes, "workload_not_registered")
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
		i.lastLossOK = false
	} else {
		if loss.Unhealthy > 0 {
			i.sawUnhealthy = true
		}
		if loss.Skipped > 0 {
			i.sawSkipped = true
		}
		// per-tick monotonicity: a sensor restart that zeroes the counters
		// and regrows them past the window base within the window is
		// invisible to the base/end comparison alone
		if i.lastLossOK {
			if _, rs := loss.Sub(i.lastLoss); rs {
				i.reset = true
			}
		}
		i.lastLoss, i.lastLossOK = loss, true
	}
	if now.Sub(i.rec.StartedAt) > MaxRecordDays*24*time.Hour {
		i.closeWindow(now, loss, lerr, "shadow_expired", nil)
		i.stop(now, "expired (bounded record): restart for a fresh soak")
		return true
	}
	hour := now.UTC().Truncate(time.Hour)
	if hour.After(i.cur.hour) {
		i.closeWindow(now, loss, lerr, "", newAcc(hour, now, i.eval))
		i.beginWindow(now, mono, "partial_hour")
	}
	return false
}

func hasHole(h []string, r string) bool {
	for _, x := range h {
		if x == r {
			return true
		}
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
		var rs bool
		w.Loss, rs = loss.Sub(i.baseLoss)
		reset = reset || rs // the per-tick monotonicity check may have caught a reset the base/end comparison cannot see
	} else {
		holes = appendHole(holes, "loss_unavailable")
	}
	if i.sawSkipped || loss.Skipped > 0 {
		holes = appendHole(holes, "sensor_programs_skipped")
	}
	w.State, w.Reasons = ClassifyWindow(w, holes, reset, i.sawUnhealthy)
	if !w.Hour.After(i.lastHour) && !i.lastHour.IsZero() {
		i.lastErr = "clock regression: a window for this hour already exists; this one is discarded"
		i.markLost(now, fmt.Sprintf("window %s discarded (clock regression): its counters, including any would-block, are lost", w.Hour.Format("2006-01-02T15Z")))
		return
	}
	w.shrinkToFit()
	w.PrevHash = i.prevHash
	w.Hash = w.ComputeHash()
	if err := i.dir.writeWindow(w); err != nil {
		i.lastErr = "window write failed: " + err.Error()
		i.svc.cfg.Log.Error("shadow window not persisted", "unit", review.CleanText(i.rec.Unit, 80), "err", err)
		i.markLost(now, fmt.Sprintf("window %s not persisted (%s): its counters, including any would-block, are lost", w.Hour.Format("2006-01-02T15Z"), review.CleanText(err.Error(), 80)))
		return
	}
	i.prevHash, i.lastHour = w.Hash, w.Hour
	if _, err := i.dir.appendAudit(i.rec, "window", windowDetail(w), now); err != nil {
		i.lastErr = "audit append failed: " + err.Error()
	}
}

const maxLostMarks = 16

// markLost records that evidence of the open window could not be kept: a
// durable tombstone (record header + audit log) when possible, an in-memory
// sticky mark (retried every tick, consulted by every report) otherwise. It
// is a HARD blocker for the whole record.
func (i *instance) markLost(now time.Time, msg string) {
	if len(i.lostPending) < maxLostMarks {
		i.lostPending = append(i.lostPending, msg)
	} else {
		i.lostPending[maxLostMarks-1] = "more evidence lost than the tombstone list can hold"
	}
	i.flushLost(now)
}

// flushLost makes the pending evidence_lost marks durable; a mark leaves the
// pending list only after BOTH the record header and the audit log have it.
func (i *instance) flushLost(now time.Time) {
	if len(i.lostPending) == 0 {
		return
	}
	i.recMu.Lock()
	for _, m := range i.lostPending {
		have := false
		for _, x := range i.rec.EvidenceLost {
			if x == m {
				have = true
			}
		}
		if !have && len(i.rec.EvidenceLost) < maxLostMarks {
			i.rec.EvidenceLost = append(i.rec.EvidenceLost, m)
		}
	}
	r := i.rec
	i.recMu.Unlock()
	if err := i.dir.saveRecord(r); err != nil {
		i.lastErr = "evidence_lost tombstone not durable: " + err.Error()
		return
	}
	for n, m := range i.lostPending {
		if _, err := i.dir.appendAudit(r, "evidence_lost", m, now); err != nil {
			i.lostPending = i.lostPending[n:]
			i.lastErr = "evidence_lost audit entry not durable: " + err.Error()
			return
		}
	}
	i.lostPending = nil
}

func (i *instance) stop(now time.Time, reason string) {
	i.recMu.Lock()
	i.rec.State, i.rec.StoppedAt, i.rec.StopReason = StateStopped, now, reason
	r := i.rec
	i.recMu.Unlock()
	if err := i.dir.saveRecord(r); err != nil {
		i.lastErr = err.Error()
	}
	if _, err := i.dir.appendAudit(r, "stop", reason, now); err != nil {
		i.lastErr = "stop audit entry not durable: " + err.Error()
	}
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
	// UnattributedJudgeable: unjudgeable events of judgeable kinds (F5).
	UnattributedJudgeable uint64 `json:"unattributed_judgeable,omitempty"`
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
			st.Open = &WindowBrief{Hour: a.hour, State: "open", Events: ev, Allowed: tot, Expected: a.expected.Load(), Unexpected: a.unexpected.Load(), Unattributed: a.unattributed.Load(), UnattributedJudgeable: a.unattrJudge.Load()}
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
			Expected: w.Expected, Unexpected: w.Unexpected, Unattributed: w.Unattributed, UnattributedJudgeable: w.UnattributedJudgeable})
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
// fails verification yields a FAILING report carrying the problem. The
// OTHER records of the same policy hash (F1) and the open window of the
// active instance (F7) are included as evidence.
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
	ev, err := NewEvaluatorWith(p, s.cfg.Names)
	if err != nil {
		return cagepolicy.GateReport{}, nil, "", err
	}
	var others []PriorRecord
	if recs, lerr := listRecords(s.cfg.Dir, r.Unit, r.SHA); lerr != nil {
		problem = "cannot list the shadow records of this binary: " + lerr.Error()
	} else {
		for _, od := range recs {
			if filepath.Base(od.dir) == r.ID {
				continue
			}
			or, oerr := od.loadRecord()
			if oerr != nil {
				// an unreadable record could hold anything: fail closed
				others = append(others, PriorRecord{Record: Record{ID: filepath.Base(od.dir)}, Integrity: oerr.Error()})
				continue
			}
			if or.PolicyVersion != r.PolicyVersion || or.PolicyHash != r.PolicyHash {
				continue
			}
			ows, _, op := od.loadWindows(or)
			oes, _, oap := od.loadAudit(or)
			if op == "" && oap != "" {
				op = "audit log: " + oap
			}
			if op == "" {
				if _, mp := verifyWindowsAgainstAudit(ows, oes); mp != "" {
					op = mp
				}
			}
			others = append(others, PriorRecord{Record: or, Windows: ows, Integrity: op, LostPending: s.pendingLost(or.ID)})
		}
	}
	open, pending := s.openState(r.ID)
	g := ComputeReport(ReportInput{Unit: r.Unit, SHA: r.SHA, Policy: p, Active: active, Record: r, Windows: ws, AuditHead: auditHead,
		Integrity: problem, CannotShadow: ev.CannotShadow, Critical: ev.Critical, Machine: s.cfg.MachineID, Now: s.cfg.Clock.Wall(),
		Others: others, Open: open, LostPending: pending})
	return g, ws, problem, nil
}

// openState snapshots the unclosed window and the non-durable evidence_lost
// marks of the instance of record id (nil/empty when it is not active).
func (s *Service) openState(id string) (*Window, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.insts {
		if i.rec.ID == id {
			i.mu.RLock()
			w := i.cur.snapshot()
			i.mu.RUnlock()
			return &w, append([]string(nil), i.lostPending...)
		}
	}
	return nil, s.pendingLostLocked(id)
}

func (s *Service) pendingLost(id string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.insts {
		if i.rec.ID == id {
			return append([]string(nil), i.lostPending...)
		}
	}
	return s.pendingLostLocked(id)
}

func (s *Service) pendingLostLocked(id string) []string {
	for _, i := range s.retired {
		if i.rec.ID == id {
			return append([]string(nil), i.lostPending...)
		}
	}
	return nil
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
