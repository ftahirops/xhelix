// Package releasehealth provides bounded, latched health admission for native
// secret release. Sources are trusted startup dependencies, never app messages.
package releasehealth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
)

const MaxSources = 16
const MaxActive = 128

type Source struct {
	Name  string
	Check func(context.Context) error
}
type Config struct {
	NodeID, BootID                          string
	Interval, TTL, CheckTimeout, MinHealthy time.Duration
}
type Fault struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	BootNS uint64 `json:"boot_ns"`
}
type SourceStatus struct {
	Name                        string `json:"name"`
	Seen                        bool   `json:"seen"`
	Samples                     uint64 `json:"samples"`
	FirstBootNS, ObservedBootNS uint64
}
type Status struct {
	NodeID, BootID                  string
	Started, Closing, Closed, Ready bool
	Active                          int
	Sources                         []SourceStatus
	Fault                           *Fault
	FaultRecorded                   bool
	PersistenceError                string
}
type sourceState struct {
	Source
	status SourceStatus
}
type admission struct{ cancel context.CancelFunc }
type Fence struct {
	mu                       sync.Mutex
	cfg                      Config
	sources                  []sourceState
	sink                     func(Fault) error
	bootNow                  func() (uint64, error)
	id                       string
	startBoot, lastBoot      uint64
	started, closing, closed bool
	run                      context.Context
	parent                   context.Context
	cancel                   context.CancelFunc
	fault                    *Fault
	faultRecorded            bool
	persistenceError         string
	faultReady, done         chan struct{}
	active                   map[*admission]struct{}
	wg                       sync.WaitGroup
}

func name(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// Node targets are opaque authority identifiers, including the daemon's
// machine:<machine-id> form. They are not health-source metric names.
func nodeTarget(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == ':') {
			return false
		}
	}
	return true
}
func boot(v string) bool {
	if len(v) != 36 || v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' || strings.ToLower(v) != v {
		return false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(v, "-", ""))
	return err == nil && len(raw) == 16
}
func New(cfg Config, sources []Source, sink func(Fault) error) (*Fence, error) {
	if cfg.Interval == 0 {
		cfg.Interval = 200 * time.Millisecond
	}
	if cfg.TTL == 0 {
		cfg.TTL = 2 * time.Second
	}
	if cfg.CheckTimeout == 0 {
		cfg.CheckTimeout = 500 * time.Millisecond
	}
	if cfg.MinHealthy == 0 {
		cfg.MinHealthy = 2 * time.Second
	}
	if !nodeTarget(cfg.NodeID) || !boot(cfg.BootID) || len(sources) == 0 || len(sources) > MaxSources || sink == nil || cfg.Interval < 10*time.Millisecond || cfg.Interval > time.Second || cfg.TTL < 3*cfg.Interval || cfg.TTL > 10*time.Second || cfg.CheckTimeout < 10*time.Millisecond || cfg.CheckTimeout > cfg.TTL/2 || cfg.MinHealthy < cfg.Interval || cfg.MinHealthy > time.Minute {
		return nil, fmt.Errorf("explicit bounded native health sources, timing and fault persistence required")
	}
	// Samples are aged from check start. Between two completed observations the
	// old start can be two check budgets plus one poll interval in the past.
	if 2*cfg.CheckTimeout+cfg.Interval >= cfg.TTL {
		return nil, fmt.Errorf("native health TTL must exceed two check budgets plus the poll interval")
	}
	f := &Fence{cfg: cfg, sink: sink, bootNow: runtimecontext.BootNS, done: make(chan struct{}), faultReady: make(chan struct{}), active: map[*admission]struct{}{}}
	seen := map[string]bool{}
	for _, s := range sources {
		if !name(s.Name) || s.Name == "clock" || seen[s.Name] || s.Check == nil {
			return nil, fmt.Errorf("invalid or duplicate native health source")
		}
		seen[s.Name] = true
		f.sources = append(f.sources, sourceState{Source: s, status: SourceStatus{Name: s.Name}})
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	f.id = hex.EncodeToString(id[:])
	return f, nil
}
func (f *Fence) faultLocked(source, code, reason string) {
	if f.fault != nil || f.closing {
		return
	}
	if f.parent != nil && f.parent.Err() != nil {
		f.stopLocked()
		return
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	f.fault = &Fault{ID: f.id, Source: source, Code: code, Reason: reason, BootNS: f.lastBoot}
	for a := range f.active {
		a.cancel()
	}
	close(f.faultReady)
	if f.cancel != nil {
		f.cancel()
	}
}
func (f *Fence) clockLocked() (uint64, error) {
	at, err := f.bootNow()
	if err != nil || at == 0 || at < f.lastBoot {
		f.faultLocked("clock", "clock_invalid", "native health boot clock unavailable or regressed")
		return 0, fmt.Errorf("native health boot clock invalid")
	}
	f.lastBoot = at
	return at, nil
}
func (f *Fence) readyLocked() error {
	if !f.started || f.closing || f.closed {
		return fmt.Errorf("native health not running")
	}
	if f.parent.Err() != nil {
		f.stopLocked()
		return fmt.Errorf("native health owner stopping")
	}
	if f.fault != nil {
		return fmt.Errorf("native health failure latched")
	}
	at, err := f.clockLocked()
	if err != nil {
		return err
	}
	warming := false
	for _, s := range f.sources {
		last := s.status.ObservedBootNS
		if !s.status.Seen {
			last = f.startBoot
		}
		if at < last || at-last >= uint64(f.cfg.TTL) {
			f.faultLocked(s.Name, "stale", "required native health observation missing or stale")
			return fmt.Errorf("native health source stale")
		}
		if !s.status.Seen || s.status.Samples < 2 || at < s.status.FirstBootNS || at-s.status.FirstBootNS < uint64(f.cfg.MinHealthy) {
			warming = true
		}
	}
	if warming {
		return fmt.Errorf("native health warming")
	}
	return nil
}
func (f *Fence) stopLocked() {
	if f.closing {
		return
	}
	f.closing = true
	if f.cancel != nil {
		f.cancel()
	}
	for a := range f.active {
		a.cancel()
	}
}

// Start is single-use. Unknown/unobserved sources deny until every required
// source has repeated healthy checks over MinHealthy. A first failure latches,
// withdraws admissions and joins fault recording before shutdown can complete.
func (f *Fence) Start(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("native health context required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started || f.closing || f.closed {
		return fmt.Errorf("native health already started or closed")
	}
	f.started = true
	f.parent = ctx
	f.run, f.cancel = context.WithCancel(ctx)
	at, err := f.clockLocked()
	f.startBoot = at
	f.wg.Add(len(f.sources) + 3)
	for i := range f.sources {
		go f.poll(i)
	}
	go f.expire()
	go f.persistFault()
	go func() { defer f.wg.Done(); <-f.run.Done(); f.mu.Lock(); f.stopLocked(); f.mu.Unlock() }()
	go func() {
		f.wg.Wait()
		f.mu.Lock()
		f.closing = true
		f.closed = true
		close(f.done)
		f.mu.Unlock()
	}()
	// A failed initial clock still has a running owner that must record its fault.
	return err
}
func safeCheck(check func(context.Context) error, ctx context.Context) (err error, panicked bool) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("native health source panicked")
			panicked = true
		}
	}()
	return check(ctx), false
}
func (f *Fence) poll(i int) {
	defer f.wg.Done()
	for {
		f.mu.Lock()
		if f.closing || f.fault != nil || f.run.Err() != nil || f.parent.Err() != nil {
			f.mu.Unlock()
			return
		}
		start, err := f.clockLocked()
		f.mu.Unlock()
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(f.run, f.cfg.CheckTimeout)
		var panicked bool
		err, panicked = safeCheck(f.sources[i].Check, ctx)
		deadlineErr := ctx.Err()
		cancel()
		f.mu.Lock()
		if f.closing || f.fault != nil || f.run.Err() != nil || f.parent.Err() != nil {
			f.mu.Unlock()
			return
		}
		at, clockErr := f.clockLocked()
		if clockErr != nil {
			f.mu.Unlock()
			return
		}
		code, reason := "source_failed", "required native health source check failed"
		if panicked {
			code, reason = "source_panic", "required native health source panicked"
		}
		if deadlineErr != nil || at < start || at-start > uint64(f.cfg.CheckTimeout) {
			err = fmt.Errorf("native health check exceeded budget")
			code, reason = "check_timeout", "required native health check exceeded time budget"
		}
		if err != nil {
			f.faultLocked(f.sources[i].Name, code, reason)
			f.mu.Unlock()
			return
		}

		s := &f.sources[i].status
		if !s.Seen {
			s.FirstBootNS = start
		}
		s.Seen = true
		s.ObservedBootNS = start
		if s.Samples < ^uint64(0) {
			s.Samples++
		}
		f.mu.Unlock()
		timer := time.NewTimer(f.cfg.Interval)
		select {
		case <-f.run.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (f *Fence) expire() {
	defer f.wg.Done()
	interval := f.cfg.Interval / 2
	if interval > 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-f.run.Done():
			return
		case <-ticker.C:
			f.mu.Lock()
			_ = f.readyLocked()
			f.mu.Unlock()
		}
	}
}
func safeSink(sink func(Fault) error, fault Fault) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("native health fault persistence panicked")
		}
	}()
	return sink(fault)
}
func (f *Fence) persistFault() {
	defer f.wg.Done()
	select {
	case <-f.faultReady:
	case <-f.run.Done():
	}
	f.mu.Lock()
	var fault *Fault
	if f.fault != nil {
		v := *f.fault
		fault = &v
	}
	f.mu.Unlock()
	if fault == nil {
		return
	}
	err := safeSink(f.sink, *fault)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		f.faultRecorded = true
	} else {
		f.persistenceError = "restriction_record_failed"
	}
}

type healthContext struct {
	context.Context
	fence     *Fence
	admission *admission
}

func (c healthContext) Err() error {
	if err := c.Context.Err(); err != nil {
		return err
	}
	f := c.fence
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readyLocked() != nil {
		c.admission.cancel()
	}
	return c.Context.Err()
}

func (f *Fence) WithHealthy(ctx context.Context, action func(context.Context) error) error {
	if ctx == nil || action == nil {
		return fmt.Errorf("native health admission and callback required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	owned, cancel := context.WithCancel(ctx)
	defer cancel()
	f.mu.Lock()
	if err := f.readyLocked(); err != nil {
		f.mu.Unlock()
		return err
	}
	if len(f.active) >= MaxActive {
		f.mu.Unlock()
		return fmt.Errorf("native health admission capacity exhausted")
	}
	a := &admission{cancel: cancel}
	f.active[a] = struct{}{}
	f.wg.Add(1)
	f.mu.Unlock()
	defer func() { cancel(); f.mu.Lock(); delete(f.active, a); f.mu.Unlock(); f.wg.Done() }()
	admitted := healthContext{owned, f, a}
	if err := admitted.Err(); err != nil {
		return err
	}
	return action(admitted)
}

func (f *Fence) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	ready := false
	if f.started && !f.closing && !f.closed {
		ready = f.readyLocked() == nil
	}
	v := Status{NodeID: f.cfg.NodeID, BootID: f.cfg.BootID, Started: f.started, Closing: f.closing, Closed: f.closed, Ready: ready, Active: len(f.active), FaultRecorded: f.faultRecorded, PersistenceError: f.persistenceError, Sources: make([]SourceStatus, len(f.sources))}
	for i, s := range f.sources {
		v.Sources[i] = s.status
	}
	if f.fault != nil {
		copy := *f.fault
		v.Fault = &copy
	}
	return v
}
func (f *Fence) Done() <-chan struct{} { return f.done }

// Close cancels admissions and source checks, then joins callbacks and fault
// persistence. A timeout keeps ownership with this single-use fence; it never
// spawns replacement workers to evade a blocked dependency.
func (f *Fence) Close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("native health close context required")
	}
	f.mu.Lock()
	if f.done == nil {
		f.closing = true
		f.closed = true
		f.mu.Unlock()
		return nil
	}
	f.stopLocked()
	if !f.started && !f.closed {
		f.closed = true
		close(f.done)
	}
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.done:
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.persistenceError != "" {
		return fmt.Errorf("native health fault persistence failed: %s", f.persistenceError)
	}
	return nil
}
