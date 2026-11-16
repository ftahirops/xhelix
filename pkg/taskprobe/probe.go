// Package taskprobe measures explicitly armed process lifetimes in the kernel.
// It observes identity, never payloads, permissions, modules or business success.
package taskprobe

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

const MaxLeases = 128
const maxResults = 1024
const maxLifetime = 10 * time.Second

var ErrPending = errors.New("kernel task measurement pending")

type Snapshot struct {
	PID, UID                           uint32
	CgroupID, StartBootNS, EventBootNS uint64
}
type Watch interface {
	Sample(context.Context) (Snapshot, error)
	Close() error
}

// Source is an internal trusted dependency. Applications cannot submit these
// snapshots through the native socket; production uses the kernel-backed Open.
type Source interface {
	Arm(context.Context, uint32, uint64) (Watch, error)
	Check() error
	BootID() string
}
type token [16]byte
type target struct {
	Token            token
	AfterNS, UntilNS uint64
}
type backend interface {
	Put(uint32, target) error
	DeleteTarget(uint32) error
	Lookup(token) (Snapshot, error)
	DeleteResult(token) error
	Sweep(map[token]bool) error
	Errors() (uint64, error)
	Close() error
}
type Config struct{ ObjectPath, ObjectSHA256, BootID string }
type pidState struct {
	until  uint64
	refs   int
	token  token
	latest Snapshot
}
type Driver struct {
	mu                     sync.Mutex
	cfg                    Config
	backend                backend
	pids                   map[uint32]*pidState
	leases                 int
	closed                 bool
	failed                 error
	done                   chan struct{}
	bootNow                func() (uint64, error)
	arms, samples, pending uint64
}
type lease struct {
	driver       *Driver
	pid          uint32
	after, until uint64
	closed       bool
}
type Status struct {
	BootID                 string
	ObjectSHA256           string
	Ready                  bool
	Closed                 bool
	ActivePIDs, Leases     int
	Arms, Samples, Pending uint64
	Error                  string
}

func (d *Driver) BootID() string { return d.cfg.BootID }
func (d *Driver) failLocked(err error) error {
	if d.failed == nil {
		d.failed = err
	}
	return d.failed
}
func (d *Driver) checkLocked() error {
	if d.closed || d.backend == nil {
		return fmt.Errorf("task probe closed or unavailable")
	}
	if d.failed != nil {
		return d.failed
	}
	count, err := d.backend.Errors()
	if err != nil {
		return d.failLocked(fmt.Errorf("task probe health unavailable: %w", err))
	}
	if count != 0 {
		return d.failLocked(fmt.Errorf("kernel task measurement loss: %d", count))
	}
	return nil
}
func (d *Driver) Check() error { d.mu.Lock(); defer d.mu.Unlock(); return d.checkLocked() }
func (d *Driver) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	err := d.checkLocked()
	s := Status{BootID: d.cfg.BootID, ObjectSHA256: d.cfg.ObjectSHA256, Ready: err == nil, Closed: d.closed, ActivePIDs: len(d.pids), Leases: d.leases, Arms: d.arms, Samples: d.samples, Pending: d.pending}
	if err != nil {
		s.Error = err.Error()
		if len(s.Error) > 512 {
			s.Error = s.Error[:512]
		}
	}
	return s
}
func (d *Driver) Arm(ctx context.Context, pid uint32, after uint64) (Watch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if pid <= 1 || pid > 1<<31-1 || after == 0 {
		return nil, fmt.Errorf("explicit live process and pin time required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.checkLocked(); err != nil {
		return nil, err
	}
	if d.leases >= MaxLeases {
		return nil, fmt.Errorf("task probe lease capacity reached")
	}
	boot, err := d.bootNow()
	if err != nil || boot < after {
		return nil, fmt.Errorf("task probe boot clock unavailable or future pin")
	}
	life := maxLifetime
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining < life {
			life = remaining
		}
	}
	if life <= 0 {
		return nil, context.DeadlineExceeded
	}
	until := boot + uint64(life)
	if until < boot {
		return nil, fmt.Errorf("task probe clock overflow")
	}
	var id token
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	// Reap only periodically; insertion is immutable and results are hard-bounded.
	// Late old-epoch writers can create orphans, which never authorize a new pin.
	if d.arms%64 == 0 {
		live := map[token]bool{}
		for _, state := range d.pids {
			live[state.token] = true
		}
		if err := d.backend.Sweep(live); err != nil {
			return nil, d.failLocked(fmt.Errorf("task probe result maintenance failed: %w", err))
		}
	}
	state := d.pids[pid]
	targetUntil := until
	if state != nil && state.until > targetUntil {
		targetUntil = state.until
	}
	if err := d.backend.Put(pid, target{Token: id, AfterNS: boot, UntilNS: targetUntil}); err != nil {
		return nil, d.failLocked(fmt.Errorf("task probe arm failed: %w", err))
	}
	if state == nil {
		state = &pidState{}
		d.pids[pid] = state
	} else if err := d.backend.DeleteResult(state.token); err != nil {
		return nil, d.failLocked(fmt.Errorf("task probe epoch retirement failed: %w", err))
	}
	state.token = id
	state.until = targetUntil
	state.refs++
	d.leases++
	d.arms++
	return &lease{driver: d, pid: pid, after: boot, until: until}, nil
}
func (l *lease) read() (Snapshot, error) {
	d := l.driver
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed {
		return Snapshot{}, fmt.Errorf("task probe lease closed")
	}
	if err := d.checkLocked(); err != nil {
		return Snapshot{}, err
	}
	boot, err := d.bootNow()
	if err != nil {
		return Snapshot{}, err
	}
	if boot < l.after {
		return Snapshot{}, d.failLocked(fmt.Errorf("task probe boot clock regressed"))
	}
	if boot >= l.until {
		return Snapshot{}, fmt.Errorf("task probe lease expired")
	}
	state := d.pids[l.pid]
	if state == nil {
		return Snapshot{}, d.failLocked(fmt.Errorf("task probe lease ownership lost"))
	}
	result, err := d.backend.Lookup(state.token)
	if err != nil && !errors.Is(err, ErrPending) {
		return Snapshot{}, d.failLocked(fmt.Errorf("task probe lookup failed: %w", err))
	}
	if err == nil {
		if result.PID != l.pid || result.CgroupID == 0 || result.StartBootNS == 0 || result.EventBootNS < result.StartBootNS || result.EventBootNS > boot {
			return Snapshot{}, d.failLocked(fmt.Errorf("invalid kernel task measurement"))
		}
		if result.EventBootNS > state.latest.EventBootNS {
			state.latest = result
		} else if result.EventBootNS == state.latest.EventBootNS && result != state.latest {
			return Snapshot{}, d.failLocked(fmt.Errorf("ambiguous kernel task measurement"))
		}
	}
	if state.latest.EventBootNS <= l.after {
		d.pending++
		return Snapshot{}, ErrPending
	}
	if boot-state.latest.EventBootNS > uint64(maxLifetime) {
		return Snapshot{}, fmt.Errorf("kernel task measurement stale")
	}
	d.samples++
	return state.latest, nil
}
func (l *lease) Sample(ctx context.Context) (Snapshot, error) {
	for {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		result, err := l.read()
		if !errors.Is(err, ErrPending) {
			return result, err
		}
		timer := time.NewTimer(2 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Snapshot{}, ctx.Err()
		case <-l.driver.done:
			timer.Stop()
			return Snapshot{}, fmt.Errorf("task probe closed")
		case <-timer.C:
		}
	}
}
func (l *lease) Close() error {
	d := l.driver
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if d.closed {
		return nil
	}
	state := d.pids[l.pid]
	if state == nil {
		return d.failLocked(fmt.Errorf("task probe lease ownership lost"))
	}
	state.refs--
	d.leases--
	if state.refs != 0 {
		return nil
	}
	delete(d.pids, l.pid)
	if err := d.backend.DeleteTarget(l.pid); err != nil {
		return d.failLocked(fmt.Errorf("task probe target cleanup failed: %w", err))
	}
	if err := d.backend.DeleteResult(state.token); err != nil {
		return d.failLocked(fmt.Errorf("task probe result cleanup failed: %w", err))
	}
	return nil
}
func (d *Driver) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	if d.done != nil {
		close(d.done)
	}
	d.pids = nil
	d.leases = 0
	if d.backend == nil {
		return nil
	}
	return d.backend.Close()
}
func newDriver(cfg Config, b backend, boot func() (uint64, error)) *Driver {
	return &Driver{cfg: cfg, backend: b, bootNow: boot, pids: map[uint32]*pidState{}, done: make(chan struct{})}
}
