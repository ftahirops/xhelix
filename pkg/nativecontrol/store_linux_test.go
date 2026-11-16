//go:build linux

package nativecontrol

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	s               *Store
	cfg             Config
	owner, recovery ed25519.PrivateKey
	subject         Subject
	want            Expectation
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	op, okey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rp, rkey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &fixture{owner: okey, recovery: rkey, cfg: Config{Directory: dir, Target: "node-a", BootID: "11111111-1111-1111-1111-111111111111", OwnershipKeys: map[string]OwnershipAuthority{"owner": {PublicKey: op, Resources: []string{"secret/main", "secret/side"}, Controllers: []string{"xhelix", "xgenstack"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": rp}}, subject: Subject{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}, want: Expectation{Resource: "secret/main", ObjectHash: strings.Repeat("a", 64), Controller: "xhelix", Instance: strings.Repeat("b", 32)}}
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = f.s.Close(ctx)
	})
	return f
}
func (f *fixture) lease(t *testing.T, generation uint64, want Expectation) Lease {
	t.Helper()
	state, err := f.s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	l, err := SignLease(Lease{Target: f.cfg.Target, BootID: f.cfg.BootID, Resource: want.Resource, ObjectHash: want.ObjectHash, Controller: want.Controller, Instance: want.Instance, Generation: generation, Epoch: state.Epoch, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), Signer: "owner"}, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
func (f *fixture) claim(t *testing.T) {
	t.Helper()
	if err := f.s.ApplyOwnership(f.lease(t, 1, f.want)); err != nil {
		t.Fatal(err)
	}
}
func (f *fixture) recover(t *testing.T, h Hold) Recovery {
	t.Helper()
	v, err := f.s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r, err := SignRecovery(Recovery{Target: f.cfg.Target, HoldID: h.ID, ExpectedRevision: v.Revision, ExpectedHash: v.Hash, Reason: "independent investigation complete", IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "recovery"}, f.recovery)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func (f *fixture) allowed(t *testing.T, subject Subject, want Expectation) bool {
	t.Helper()
	called := false
	err := f.s.WithAuthority(context.Background(), subject, want, func(ctx context.Context) error { called = true; return ctx.Err() })
	return called && err == nil
}
func (f *fixture) hold(t *testing.T, scope Scope, evidence string) Hold {
	t.Helper()
	h, err := f.s.OpenHold(scope, "native-detector", "unexpected secret access", evidence)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDefaultDenySignedOwnershipFloorsAndReplay(t *testing.T) {
	f := newFixture(t)
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("empty state granted access")
	}
	l := f.lease(t, 1, f.want)
	for _, mode := range []string{"resource", "controller", "hash", "boot", "target", "expiry", "signature", "revision"} {
		t.Run(mode, func(t *testing.T) {
			bad := l
			switch mode {
			case "resource":
				bad.Resource = "secret/other"
			case "controller":
				bad.Controller = "unknown"
			case "hash":
				bad.ObjectHash = strings.Repeat("c", 64)
			case "boot":
				bad.BootID = "22222222-2222-2222-2222-222222222222"
			case "target":
				bad.Target = "other"
			case "expiry":
				bad.ExpiresAt = bad.IssuedAt
			case "signature":
				bad.Signature = strings.Repeat("x", 88)
			case "revision":
				bad.ExpectedRevision++
			}
			if mode != "signature" && mode != "expiry" {
				var err error
				bad, err = SignLease(bad, f.owner)
				if err != nil {
					t.Fatal(err)
				}
			}
			// A trusted owner is allowed to approve another object hash. A changed
			// body without a replacement signature is instead an invalid command.
			if mode == "hash" {
				bad.Signature = l.Signature
			}
			if err := f.s.ApplyOwnership(bad); err == nil {
				t.Fatal("invalid lease accepted")
			}
		})
	}
	if err := f.s.ApplyOwnership(l); err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t, f.subject, f.want) {
		t.Fatal("exact signed owner denied")
	}
	if err := f.s.ApplyOwnership(l); err == nil {
		t.Fatal("stale ownership replay accepted")
	}
	for _, mode := range []string{"resource", "object", "controller", "instance"} {
		bad := f.want
		switch mode {
		case "resource":
			bad.Resource = "secret/other"
		case "object":
			bad.ObjectHash = strings.Repeat("f", 64)
		case "controller":
			bad.Controller = "xgenstack"
		case "instance":
			bad.Instance = strings.Repeat("d", 32)
		}
		if f.allowed(t, f.subject, bad) {
			t.Fatalf("mismatch %s allowed", mode)
		}
	}
}

func TestOwnershipTransferIsExclusiveAndOtherResourceRemainsAvailable(t *testing.T) {
	f := newFixture(t)
	f.claim(t)

	// A separate logical surface can be owned by another controller at the
	// same time; ownership is keyed by resource, not globally serialized.
	side := f.want
	side.Resource = "secret/side"
	side.ObjectHash = strings.Repeat("c", 64)
	side.Controller = "xgenstack"
	side.Instance = strings.Repeat("d", 32)
	if err := f.s.ApplyOwnership(f.lease(t, 1, side)); err != nil {
		t.Fatalf("claim independent resource: %v", err)
	}
	if !f.allowed(t, f.subject, f.want) || !f.allowed(t, f.subject, side) {
		t.Fatal("independent resource ownership interfered")
	}

	// Transfer the original resource through a newer signed generation. Only
	// the new controller may use that resource; the unrelated resource remains
	// available to its current controller.
	transferred := f.want
	transferred.Controller = "xgenstack"
	transferred.Instance = strings.Repeat("e", 32)
	if err := f.s.ApplyOwnership(f.lease(t, 2, transferred)); err != nil {
		t.Fatalf("transfer original resource: %v", err)
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("previous controller retained access after transfer")
	}
	if !f.allowed(t, f.subject, transferred) {
		t.Fatal("new controller did not own transferred resource")
	}
	if !f.allowed(t, f.subject, side) {
		t.Fatal("transfer revoked an unrelated resource")
	}

	state, err := f.s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Owners) != 2 || state.Owners[f.want.Resource].Controller != transferred.Controller || state.Owners[side.Resource].Controller != side.Controller {
		t.Fatalf("durable owner index does not have exactly one owner per resource: %+v", state.Owners)
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t, f.subject, transferred) || !f.allowed(t, f.subject, side) || f.allowed(t, f.subject, f.want) {
		t.Fatal("ownership exclusivity changed after durable reopen")
	}
}

func TestDurableScopedHoldsSignedRecoveryAndBootReplacement(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	h := f.hold(t, Scope{Kind: "application", Subject: Subject{Organization: "org", Tenant: "tenant", Application: "app"}}, "evidence-1")
	worker := f.subject
	worker.Role = "worker"
	if f.allowed(t, f.subject, f.want) || f.allowed(t, worker, f.want) {
		t.Fatal("application hold did not span roles")
	}
	other := f.subject
	other.Tenant = "other"
	if !f.allowed(t, other, f.want) {
		t.Fatal("hold escaped its tenant")
	}
	r := f.recover(t, h)
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var err error
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("restart cleared hold")
	}
	r = f.recover(t, h)
	bad := r
	bad.Reason = "modified"
	if err := f.s.Recover(bad); err == nil {
		t.Fatal("unsigned recovery modification accepted")
	}
	if err := f.s.Recover(r); err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t, f.subject, f.want) {
		t.Fatal("signed recovery did not release exact hold")
	}
	replayed, err := f.s.OpenHold(h.Scope, h.Actor, h.Reason, h.EvidenceID)
	if err != nil || replayed.ID != h.ID || replayed.Recovery == nil {
		t.Fatal("evidence replay reopened recovered hold", err)
	}
	if err := f.s.Recover(r); err == nil {
		t.Fatal("recovery replay accepted")
	}
	if _, err := f.s.OpenHold(Scope{Kind: "host"}, h.Actor, h.Reason, h.EvidenceID); err == nil {
		t.Fatal("evidence conflict accepted")
	}
	f.hold(t, Scope{Kind: "host"}, "evidence-2")
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.cfg.BootID = "22222222-2222-2222-2222-222222222222"
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, other, f.want) {
		t.Fatal("old boot ownership survived")
	}
	if err := f.s.ApplyOwnership(f.lease(t, 1, f.want)); err == nil {
		t.Fatal("new boot reused ownership generation")
	}
	if err := f.s.ApplyOwnership(f.lease(t, 2, f.want)); err != nil {
		t.Fatal(err)
	}
	if f.allowed(t, other, f.want) {
		t.Fatal("boot replacement cleared host hold")
	}
}

func TestRecoveryCannotClearNewerIncidentState(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	h := f.hold(t, Scope{Kind: "host"}, "incident-1")
	r := f.recover(t, h)
	f.hold(t, Scope{Kind: "host"}, "incident-2")
	if err := f.s.Recover(r); err == nil {
		t.Fatal("stale recovery cleared state")
	}
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("restrictions cleared")
	}
}

type pending struct {
	done   chan error
	resume chan struct{}
	ctx    context.Context
}

func (f *fixture) begin(t *testing.T) *pending {
	t.Helper()
	p := &pending{done: make(chan error, 1), resume: make(chan struct{})}
	started := make(chan struct{})
	go func() {
		p.done <- f.s.WithAuthority(context.Background(), f.subject, f.want, func(ctx context.Context) error { p.ctx = ctx; close(started); <-p.resume; return ctx.Err() })
	}()
	select {
	case <-started:
	case err := <-p.done:
		t.Fatalf("admission failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("admission did not start")
	}
	return p
}
func (p *pending) finish(t *testing.T, canceled bool) {
	t.Helper()
	close(p.resume)
	select {
	case err := <-p.done:
		if canceled && err == nil || !canceled && err != nil {
			t.Fatalf("release result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("release did not finish")
	}
}

func TestHoldsAndOwnerReplacementCancelInflight(t *testing.T) {
	for _, mode := range []string{"hold", "transfer", "shorten", "invalid", "renew", "other-tenant"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.claim(t)
			p := f.begin(t)
			defer func() {
				select {
				case <-p.resume:
				default:
					close(p.resume)
				}
			}()
			switch mode {
			case "hold":
				f.hold(t, Scope{Kind: "host"}, "incident")
			case "other-tenant":
				f.hold(t, Scope{Kind: "application", Subject: Subject{Organization: "org", Tenant: "other", Application: "app"}}, "incident")
			default:
				want := f.want
				generation := uint64(1)
				if mode == "transfer" {
					want.Controller = "xgenstack"
					want.Instance = strings.Repeat("c", 32)
					generation = 2
				}
				l := f.lease(t, generation, want)
				if mode == "shorten" {
					l.ExpiresAt = l.IssuedAt.Add(time.Minute)
					l, _ = SignLease(l, f.owner)
				}
				if mode == "invalid" {
					l.Signature = strings.Repeat("x", 88)
				}
				err := f.s.ApplyOwnership(l)
				if mode == "invalid" {
					if err == nil {
						t.Fatal("invalid mutation accepted")
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			canceled := mode == "hold" || mode == "transfer" || mode == "shorten"
			if canceled && p.ctx.Err() == nil || !canceled && p.ctx.Err() != nil {
				t.Fatal("wrong inflight authority state")
			}
			p.finish(t, canceled)
		})
	}
}

type failingCustody struct {
	custody
	failure     error
	beforeWrite func()
}

type ambiguousCustody struct{ custody }

func (d ambiguousCustody) write(raw []byte) error {
	if err := d.custody.write(raw); err != nil {
		return err
	}
	return errors.New("simulated lost persistence confirmation after durable write")
}

func TestAmbiguousRestrictionCommitCannotRestoreOldPermission(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	p := f.begin(t)
	defer func() {
		select {
		case <-p.resume:
		default:
			close(p.resume)
		}
	}()
	f.s.mu.Lock()
	f.s.disk = ambiguousCustody{f.s.disk}
	f.s.mu.Unlock()
	if _, err := f.s.OpenHold(Scope{Kind: "host"}, "detector", "new incident", "ambiguous-incident"); err == nil {
		t.Fatal("ambiguous commit reported accepted")
	}
	if p.ctx.Err() == nil {
		t.Fatal("ambiguous commit left release active")
	}
	p.finish(t, true)
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("old memory authority continued after ambiguous commit")
	}
	_ = f.s.Close(context.Background())
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("ambiguous session resumed without recovery")
	}
}

func (d failingCustody) write([]byte) error {
	if d.beforeWrite != nil {
		d.beforeWrite()
	}
	return d.failure
}
func TestFailedRestrictionPersistenceCancelsAndPoisonsRestart(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	p := f.begin(t)
	defer func() {
		select {
		case <-p.resume:
		default:
			close(p.resume)
		}
	}()
	f.s.mu.Lock()
	f.s.disk = failingCustody{custody: f.s.disk, failure: errors.New("disk full"), beforeWrite: func() {
		select {
		case <-p.ctx.Done():
		default:
			t.Fatal("restriction was not canceled before persistence")
		}
	}}
	f.s.mu.Unlock()
	if _, err := f.s.OpenHold(Scope{Kind: "host"}, "detector", "secret violation", "incident"); err == nil {
		t.Fatal("failed persistence accepted")
	}
	if p.ctx.Err() == nil {
		t.Fatal("failure left admission active")
	}
	p.finish(t, true)
	if f.allowed(t, f.subject, f.want) {
		t.Fatal("failed store continued admission")
	}
	if err := f.s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("restart erased failed restriction")
	}
}

func TestCloseCancelsButRetainsExclusiveWriterUntilCallbacksExit(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	p := f.begin(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.s.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if p.ctx.Err() == nil {
		t.Fatal("close did not cancel action")
	}
	if other, err := Open(f.cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("lock released before callback exit")
	}
	p.finish(t, true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.s.Close(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var err error
	f.s, err = Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t, f.subject, f.want) {
		t.Fatal("clean joined shutdown poisoned state")
	}
}

func TestAuthorityKeysAreClonedAndRecoveryIsSeparate(t *testing.T) {
	f := newFixture(t)
	a := f.cfg.OwnershipKeys["owner"]
	a.PublicKey[0] ^= 255
	f.cfg.RecoveryKeys["recovery"][0] ^= 255
	f.claim(t)
	h := f.hold(t, Scope{Kind: "host"}, "incident")
	if err := f.s.Recover(f.recover(t, h)); err != nil {
		t.Fatal("caller mutated retained authority", err)
	}
	cfg := f.cfg
	cfg.Directory = t.TempDir()
	os.Chmod(cfg.Directory, 0700)
	cfg.RecoveryKeys = map[string]ed25519.PublicKey{"alias": a.PublicKey}
	if other, err := Open(cfg); err == nil {
		other.Close(context.Background())
		t.Fatal("ownership key reused for recovery")
	}
}

func TestAuthorityFilesArePrivate(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{stateName, markerName, lockName, sessionName} {
		st, err := os.Stat(filepath.Join(f.cfg.Directory, name))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unsafe file mode", name, err)
		}
	}
}
