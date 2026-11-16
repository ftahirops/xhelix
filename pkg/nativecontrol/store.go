package nativecontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"time"
)

const maxStateBytes = 8 << 20
const maxOwners = 512
const maxHolds = 1024
const maxActive = 128

type custody interface {
	start(Session) error
	read() ([]byte, error)
	write([]byte) error
	check() error
	close(bool) error
}
type activeRelease struct {
	subject  Subject
	resource string
	lease    Lease
	cancel   context.CancelCauseFunc
}
type Store struct {
	mu              sync.Mutex
	cfg             Config
	state           State
	disk            custody
	now             func() time.Time
	lastWall        time.Time
	failed          error
	closing, closed bool
	active          map[*activeRelease]struct{}
	dependencies    map[*Dependency]struct{}
	idle            chan struct{}
}
type Status struct {
	Revision              uint64
	Epoch                 uint64
	Hash                  string
	Active, Owners, Holds int
	Dependencies          int
	Closing, Closed       bool
	Error                 string
}

// Identity is immutable startup authority; it must match independently observed
// node/boot identity in the release engine. It is not a host-identity discovery API.
func (s *Store) Identity() (string, string) { return s.cfg.Target, s.cfg.BootID }

func copyConfig(cfg Config) (Config, error) {
	if !text(cfg.Target, 128) || !bootID(cfg.BootID) || len(cfg.OwnershipKeys) == 0 || len(cfg.OwnershipKeys) > 64 || len(cfg.RecoveryKeys) == 0 || len(cfg.RecoveryKeys) > 64 {
		return Config{}, fmt.Errorf("explicit bounded ownership and separate recovery authorities required")
	}
	out := cfg
	out.OwnershipKeys = map[string]OwnershipAuthority{}
	out.RecoveryKeys = map[string]ed25519.PublicKey{}
	seen := map[string]bool{}
	floors := 0
	for name, a := range cfg.OwnershipKeys {
		if !text(name, 128) || len(a.PublicKey) != ed25519.PublicKeySize || len(a.Resources) == 0 || len(a.Resources) > 512 || len(a.Controllers) == 0 || len(a.Controllers) > 64 {
			return Config{}, fmt.Errorf("invalid ownership authority")
		}
		floors += len(a.Resources) + len(a.Controllers)
		if floors > 1024 {
			return Config{}, fmt.Errorf("ownership floor capacity exceeded")
		}
		for _, v := range a.Resources {
			if !text(v, 256) {
				return Config{}, fmt.Errorf("invalid resource floor")
			}
		}
		for _, v := range a.Controllers {
			if !text(v, 128) {
				return Config{}, fmt.Errorf("invalid controller floor")
			}
		}
		a.PublicKey = append(ed25519.PublicKey(nil), a.PublicKey...)
		a.Resources = append([]string(nil), a.Resources...)
		a.Controllers = append([]string(nil), a.Controllers...)
		out.OwnershipKeys[name] = a
		seen[string(a.PublicKey)] = true
	}
	for name, key := range cfg.RecoveryKeys {
		if !text(name, 128) || len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return Config{}, fmt.Errorf("recovery authority must be distinct from ownership keys")
		}
		out.RecoveryKeys[name] = append(ed25519.PublicKey(nil), key...)
	}
	return out, nil
}
func includes(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}
func (s *Store) verifyLease(l Lease, at time.Time) bool {
	a, ok := s.cfg.OwnershipKeys[l.Signer]
	return ok && l.Target == s.cfg.Target && l.valid(at) && includes(a.Resources, l.Resource) && includes(a.Controllers, l.Controller) && verify(a.PublicKey, l.Signature, leaseBody(l))
}
func (s *Store) verifyRecovery(r Recovery, at time.Time) bool {
	return r.Target == s.cfg.Target && r.valid(at) && verify(s.cfg.RecoveryKeys[r.Signer], r.Signature, recoveryBody(r))
}

// Open requires a provisioned private directory. Missing state after its durable
// initialization marker is an error, never permission to start an empty store.
func Open(cfg Config) (*Store, error) {
	cfg, err := copyConfig(cfg)
	if err != nil {
		return nil, err
	}
	disk, err := openCustody(cfg.Directory, cfg.Target)
	if err != nil {
		return nil, err
	}
	s := &Store{cfg: cfg, disk: disk, now: time.Now, active: map[*activeRelease]struct{}{}, dependencies: map[*Dependency]struct{}{}, idle: make(chan struct{})}
	close(s.idle)
	raw, err := disk.read()
	if err == nil && raw == nil {
		s.state = State{Version: 1, Target: cfg.Target, Revision: 1, CheckedAt: s.now().UTC(), Owners: map[string]Lease{}, Holds: []Hold{}}
		s.state.Hash = hashState(s.state)
		raw, err = json.Marshal(s.state)
		if err == nil {
			err = disk.write(raw)
		}
	} else if err == nil {
		err = s.decodeState(raw)
	}
	if err == nil {
		if s.now().UTC().Before(s.state.CheckedAt) {
			err = fmt.Errorf("native authority clock precedes durable checkpoint")
		}
	}
	if err == nil {
		var session Session
		session, err = newSession(cfg, s.state.Hash, s.now())
		if err == nil {
			err = disk.start(session)
		}
	}
	if err != nil {
		_ = disk.close(false)
		return nil, err
	}
	s.lastWall = s.now().UTC()
	return s, nil
}
func (s *Store) validateState() error {
	v := s.state
	if v.Version != 1 || v.Target != s.cfg.Target || v.Revision == 0 || v.CheckedAt.IsZero() || v.Owners == nil || len(v.Owners) > maxOwners || len(v.Holds) > maxHolds || !hexString(v.Hash, 64) || hashState(v) != v.Hash {
		return fmt.Errorf("invalid native authority state")
	}
	for key, l := range v.Owners {
		if key != l.Resource || l.ExpectedRevision >= v.Revision || l.Epoch > v.Epoch || l.IssuedAt.After(v.CheckedAt) || !s.verifyLease(l, l.IssuedAt) {
			return fmt.Errorf("invalid stored ownership signature or revision")
		}
	}
	ids, evidence := map[string]bool{}, map[string]bool{}
	for _, h := range v.Holds {
		if !hexString(h.ID, 32) || ids[h.ID] || !h.Scope.valid() || !text(h.Actor, 128) || !text(h.Reason, 1024) || !text(h.EvidenceID, 256) || evidence[h.EvidenceID] || h.OpenedAt.IsZero() || h.OpenedAt.After(v.CheckedAt) {
			return fmt.Errorf("invalid stored restriction")
		}
		ids[h.ID] = true
		evidence[h.EvidenceID] = true
		if h.Recovery == nil {
			if !h.ReleasedAt.IsZero() {
				return fmt.Errorf("unsigned restriction release")
			}
		} else {
			r := *h.Recovery
			if h.ReleasedAt.Before(h.OpenedAt) || h.ReleasedAt.After(v.CheckedAt) || r.HoldID != h.ID || r.ExpectedRevision >= v.Revision || !s.verifyRecovery(r, h.ReleasedAt) {
				return fmt.Errorf("invalid stored recovery authorization")
			}
		}
	}
	return s.validateSessions()
}
func (s *Store) failLocked(err error) error {
	if s.failed == nil {
		s.failed = err
	}
	for a := range s.active {
		a.cancel(context.Canceled)
	}
	for d := range s.dependencies {
		d.cancel()
	}
	return s.failed
}
func (s *Store) readyLocked() error {
	if s.disk == nil {
		return fmt.Errorf("native authority unavailable")
	}
	if s.closing || s.closed {
		return fmt.Errorf("native authority closing")
	}
	if s.failed != nil {
		return s.failed
	}
	now := s.now().UTC()
	if now.Before(s.lastWall) {
		return s.failLocked(fmt.Errorf("native authority wall clock regressed"))
	}
	s.lastWall = now
	if err := s.disk.check(); err != nil {
		return s.failLocked(fmt.Errorf("native authority custody lost: %w", err))
	}
	return nil
}
func (s *Store) commitLocked(next State) error {
	if s.state.Revision == math.MaxUint64 {
		return s.failLocked(fmt.Errorf("native authority revision exhausted"))
	}
	next.Revision = s.state.Revision + 1
	next.CheckedAt = s.now().UTC()
	if next.CheckedAt.Before(s.lastWall) {
		return s.failLocked(fmt.Errorf("native authority clock regressed during persistence"))
	}
	s.lastWall = next.CheckedAt
	next.Hash = hashState(next)
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > maxStateBytes {
		return s.failLocked(fmt.Errorf("native authority state capacity exceeded"))
	}
	if err = s.disk.write(raw); err != nil {
		return s.failLocked(fmt.Errorf("native authority persistence failed: %w", err))
	}
	s.state = next
	return nil
}
func sameOwner(a, b Lease) bool {
	return a.Epoch == b.Epoch && a.BootID == b.BootID && a.Controller == b.Controller && a.Instance == b.Instance && a.Generation == b.Generation && a.ObjectHash == b.ObjectHash
}

// ApplyOwnership verifies before withdrawing current authority, then persists
// under the exclusive writer lock. Extending the same lease never extends the
// deadline of already admitted releases.
func (s *Store) ApplyOwnership(l Lease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.readyLocked(); err != nil {
		return err
	}
	if l.Epoch != s.state.Epoch || l.BootID != s.cfg.BootID || !s.verifyLease(l, s.now()) || l.ExpectedRevision != s.state.Revision || l.ExpectedHash != s.state.Hash {
		return fmt.Errorf("ownership authorization invalid or stale")
	}
	old, exists := s.state.Owners[l.Resource]
	if !exists && len(s.state.Owners) >= maxOwners {
		return fmt.Errorf("ownership capacity exhausted")
	}
	if exists && (l.Generation < old.Generation || !sameOwner(l, old) && l.Generation <= old.Generation) {
		return fmt.Errorf("ownership generation must advance on replacement")
	}
	if exists && (!sameOwner(old, l) || l.ExpiresAt.Before(old.ExpiresAt)) {
		for a := range s.active {
			if a.resource == l.Resource {
				a.cancel(context.Canceled)
			}
		}
	}
	next := cloneState(s.state)
	next.Owners[l.Resource] = l
	return s.commitLocked(next)
}

// OpenHold is a trusted local detector/control operation, not an app API.
// Evidence replay is idempotent even after signed recovery; it cannot reopen a
// recovered hold. Changed evidence scope/content is rejected.
func (s *Store) OpenHold(scope Scope, actor, reason, evidence string) (Hold, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.readyLocked(); err != nil {
		return Hold{}, err
	}
	if !scope.valid() || !text(actor, 128) || !text(reason, 1024) || !text(evidence, 256) {
		return Hold{}, fmt.Errorf("invalid native restriction")
	}
	for _, h := range s.state.Holds {
		if h.EvidenceID == evidence {
			if h.Scope != scope || h.Actor != actor || h.Reason != reason {
				return Hold{}, fmt.Errorf("conflicting restriction evidence")
			}
			return cloneHold(h), nil
		}
	}
	// Restrict first: disk-full or capacity failure must not leave releases live.
	for a := range s.active {
		if scope.matches(a.subject) {
			a.cancel(context.Canceled)
		}
	}
	if len(s.state.Holds) >= maxHolds {
		return Hold{}, s.failLocked(fmt.Errorf("native restriction history full; explicit archive required"))
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Hold{}, s.failLocked(err)
	}
	h := Hold{ID: hex.EncodeToString(nonce[:]), Scope: scope, Actor: actor, Reason: reason, EvidenceID: evidence, OpenedAt: s.now().UTC()}
	next := cloneState(s.state)
	next.Holds = append(next.Holds, h)
	if err := s.commitLocked(next); err != nil {
		return Hold{}, err
	}
	return h, nil
}
func cloneHold(h Hold) Hold {
	if h.Recovery != nil {
		v := *h.Recovery
		h.Recovery = &v
	}
	return h
}
func (s *Store) Recover(r Recovery) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.readyLocked(); err != nil {
		return err
	}
	if !s.verifyRecovery(r, s.now()) || r.ExpectedRevision != s.state.Revision || r.ExpectedHash != s.state.Hash {
		return fmt.Errorf("recovery authorization invalid or stale")
	}
	next := cloneState(s.state)
	for i, h := range next.Holds {
		if h.ID == r.HoldID {
			if h.Recovery != nil {
				return fmt.Errorf("restriction already recovered")
			}
			next.Holds[i].ReleasedAt = s.now().UTC()
			next.Holds[i].Recovery = &r
			return s.commitLocked(next)
		}
	}
	return fmt.Errorf("restriction not found")
}

type authorityContext struct {
	context.Context
	store  *Store
	active *activeRelease
}

func authorityError(ctx context.Context) error {
	err := ctx.Err()
	if err != nil && context.Cause(ctx) == context.DeadlineExceeded {
		return context.DeadlineExceeded
	}
	return err
}

func (c authorityContext) Err() error {
	if err := authorityError(c.Context); err != nil {
		return err
	}
	s := c.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readyLocked() != nil {
		return authorityError(c.Context)
	}
	if !s.now().Before(c.active.lease.ExpiresAt) {
		c.active.cancel(context.DeadlineExceeded)
		return authorityError(c.Context)
	}
	return authorityError(c.Context)
}

// WithAuthority supplies a cancellable ownership fence, not a full release Gate.
// Health and verified confinement remain separately mandatory. The action must
// be synchronous, honor ctx through IO, and must not call Close on this store.
func (s *Store) WithAuthority(ctx context.Context, subject Subject, want Expectation, action func(context.Context) error) error {
	if ctx == nil || action == nil || !subject.valid(true) || !text(want.Resource, 256) || !hexString(want.ObjectHash, 64) || !text(want.Controller, 128) || !hexString(want.Instance, 32) {
		return fmt.Errorf("explicit native authority request required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	base, cancelBase := context.WithCancelCause(ctx)
	defer cancelBase(context.Canceled)
	s.mu.Lock()
	if err := s.readyLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	l, ok := s.state.Owners[want.Resource]
	if !ok || l.Epoch != s.state.Epoch || l.BootID != s.cfg.BootID || l.ObjectHash != want.ObjectHash || l.Controller != want.Controller || l.Instance != want.Instance || !window(l.IssuedAt, l.ExpiresAt, s.now(), time.Hour) {
		s.mu.Unlock()
		return fmt.Errorf("no current exact native resource owner")
	}
	for _, h := range s.state.Holds {
		if h.Recovery == nil && h.Scope.matches(subject) {
			s.mu.Unlock()
			return fmt.Errorf("native release restricted by hold")
		}
	}
	if len(s.active) >= maxActive {
		s.mu.Unlock()
		return fmt.Errorf("native authority admission capacity exhausted")
	}
	owned, cancel := context.WithDeadline(base, l.ExpiresAt)
	a := &activeRelease{subject: subject, resource: want.Resource, lease: l, cancel: cancelBase}
	if len(s.active)+len(s.dependencies) == 0 {
		s.idle = make(chan struct{})
	}
	s.active[a] = struct{}{}
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.active, a)
		if len(s.active)+len(s.dependencies) == 0 {
			close(s.idle)
		}
		s.mu.Unlock()
	}()
	admitted := authorityContext{owned, s, a}
	if err := admitted.Err(); err != nil {
		return err
	}
	return action(admitted)
}
func (s *Store) Snapshot() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.readyLocked(); err != nil {
		return State{}, err
	}
	return cloneState(s.state), nil
}
func (s *Store) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closing && !s.closed && s.disk != nil {
		_ = s.readyLocked()
	}
	v := Status{Revision: s.state.Revision, Epoch: s.state.Epoch, Hash: s.state.Hash, Active: len(s.active), Dependencies: len(s.dependencies), Owners: len(s.state.Owners), Holds: len(s.state.Holds), Closing: s.closing, Closed: s.closed}
	if s.failed != nil {
		v.Error = s.failed.Error()
	}
	return v
}

// Close cancels admissions and retains the process lock until every callback
// returns. A caller timeout leaves the store closing and locked; retry joins it.
func (s *Store) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("close context required")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	for a := range s.active {
		a.cancel(context.Canceled)
	}
	for d := range s.dependencies {
		d.cancel()
	}
	idle := s.idle
	s.mu.Unlock()
	if idle == nil {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-idle:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	// Persist the last observed wall time before declaring a clean session.
	// A failed/unclean session keeps its marker and cannot silently reopen.
	var checkpointErr error
	if s.failed == nil {
		checkpointErr = s.commitLocked(cloneState(s.state))
	}
	err := s.disk.close(s.failed == nil)
	s.closed = true
	if checkpointErr != nil {
		return checkpointErr
	}
	return err
}
