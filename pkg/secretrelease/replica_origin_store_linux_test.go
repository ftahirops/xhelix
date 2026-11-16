//go:build linux

package secretrelease

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type originStoreFixture struct {
	t        *testing.T
	cfg      ReplicaOriginStoreConfig
	store    *ReplicaOriginStore
	protocol replicaOriginV3Fixture
	now      time.Time
}

func newOriginStoreFixture(t *testing.T) *originStoreFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected origin store requires root; only private temporary resources used")
	}
	protocol := newReplicaOriginV3Fixture(t)
	id := protocol.origin.Origin.Identity
	evidence := protocol.origin.Origin.Evidence
	now := time.Now().UTC().Truncate(time.Millisecond)
	key := func(pub ed25519.PublicKey) ReplicaOriginKey {
		return ReplicaOriginKey{PublicKey: pub, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), MaxValidity: MaxReplicaOriginV3Lifetime}
	}
	f := &originStoreFixture{t: t, protocol: protocol, now: now}
	f.cfg = ReplicaOriginStoreConfig{Directory: t.TempDir(), NodeID: id.Target.NodeID, BootID: id.Target.BootID, LauncherKeys: map[string]ReplicaOriginKey{protocol.origin.Signer: key(protocol.launcherKey.Public().(ed25519.PublicKey))}, AdmissionKeys: map[string]ReplicaOriginKey{protocol.admission.Signer: key(protocol.admissionKey.Public().(ed25519.PublicKey))}, Floors: []ReplicaOriginFloor{{Target: id.Target, RoleEpoch: id.RoleEpoch, Generation: id.Generation, GenerationApprovalDigest: id.GenerationApprovalDigest, DeploymentDigest: id.DeploymentDigest, ConfinementFloorDigest: id.ConfinementFloorDigest, UID: id.UID, GID: id.GID, CgroupIDs: []uint64{id.Process.CgroupID}, HelperSHA256: evidence.HelperSHA256, AppSHA256: evidence.AppSHA256, HostNamespaces: evidence.HostNamespaces, LauncherSigner: protocol.origin.Signer, AdmissionSigner: protocol.admission.Signer}}}
	if err := os.Chmod(f.cfg.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	var err error
	f.store, err = OpenReplicaOriginStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.store.now = func() time.Time { return f.now }
	t.Cleanup(func() { _ = f.store.Close(context.Background()) })
	return f
}
func (f *originStoreFixture) messages(mutate func(*ReplicaNativeIdentityV3)) (SignedReplicaConfinementAdmissionV3, SignedReplicaLaunchOriginV3) {
	f.t.Helper()
	a := f.protocol.admission.Admission
	a.Fence = workloadidentity.ReplicaFence{StoreInstance: f.store.state.Instance, ExpectedRevision: f.store.state.Revision, ExpectedHash: f.store.state.Hash}
	a.IssuedAt = f.now.Add(-time.Minute)
	a.ExpiresAt = f.now.Add(time.Hour)
	if mutate != nil {
		mutate(&a.Identity)
	}
	admission, err := SignReplicaConfinementAdmissionV3(a, f.protocol.admission.Signer, f.protocol.admissionKey)
	if err != nil {
		f.t.Fatal(err)
	}
	o := f.protocol.origin.Origin
	o.Identity = a.Identity
	o.AdmissionDigest = HashReplicaConfinementAdmissionV3(admission)
	o.IssuedAt = f.now.Add(-30 * time.Second)
	o.ExpiresAt = a.ExpiresAt
	origin, err := SignReplicaLaunchOriginV3(o, f.protocol.origin.Signer, f.protocol.launcherKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return admission, origin
}
func (f *originStoreFixture) admit() (SignedReplicaConfinementAdmissionV3, SignedReplicaLaunchOriginV3) {
	f.t.Helper()
	a, o := f.messages(nil)
	if _, err := f.store.ApplyAdmission(context.Background(), a); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.store.ApplyOrigin(context.Background(), o); err != nil {
		f.t.Fatal(err)
	}
	return a, o
}

func TestReplicaOriginStoreProtectedHistoryRestartAndHistoricalExpiry(t *testing.T) {
	f := newOriginStoreFixture(t)
	a, o := f.admit()
	head := f.store.state.Hash
	var escaped context.Context
	if err := f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, record ReplicaOriginRecord) error {
		escaped = ctx
		record.Origin.Origin.Evidence.SupplementaryGroups = append(record.Origin.Origin.Evidence.SupplementaryGroups, 42)
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if escaped.Err() == nil {
		t.Fatal("escaped callback retained admission")
	}
	if len(f.store.records[a.Admission.Identity.BindingID].Origin.Origin.Evidence.SupplementaryGroups) != 0 {
		t.Fatal("callback mutated retained signed evidence")
	}
	f.now = time.Now().UTC()
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var err error
	f.store, err = OpenReplicaOriginStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.store.now = func() time.Time { return f.now }
	record := f.store.records[a.Admission.Identity.BindingID]
	if HashReplicaLaunchOriginV3(record.Origin) != HashReplicaLaunchOriginV3(o) || f.store.state.Revision < 3 || f.store.state.Hash == "" || head == "" {
		t.Fatal("clean replay lost signed origin")
	}
	// Historical signature expiry does not replace current independent registry
	// leases. This store only preserves evidence and current prerequisite keys.
	f.now = o.Origin.ExpiresAt.Add(time.Second)
	if err := f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, _ ReplicaOriginRecord) error { return ctx.Err() }); err != nil {
		t.Fatal("historical signature expiry erased accepted origin", err)
	}
}

func TestReplicaOriginStoreRequiresAdmissionExactFenceAndOriginCongruence(t *testing.T) {
	f := newOriginStoreFixture(t)
	a, o := f.messages(nil)
	if _, err := f.store.ApplyOrigin(context.Background(), o); err == nil {
		t.Fatal("origin admitted without independent prior approval")
	}
	wrong := a.Admission
	wrong.Fence.ExpectedRevision++
	bad, err := SignReplicaConfinementAdmissionV3(wrong, a.Signer, f.protocol.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ApplyAdmission(context.Background(), bad); err == nil {
		t.Fatal("stale/unreviewed head accepted")
	}
	if _, err := f.store.ApplyAdmission(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"helper", "application", "namespace", "admission"} {
		p := o.Origin
		switch field {
		case "helper":
			p.Evidence.HelperSHA256 = strings.Repeat("7", 64)
		case "application":
			p.Evidence.AppSHA256 = strings.Repeat("7", 64)
		case "namespace":
			p.Evidence.HostNamespaces.Mount++
		case "admission":
			p.AdmissionDigest = strings.Repeat("7", 64)
		}
		signed, err := SignReplicaLaunchOriginV3(p, o.Signer, f.protocol.launcherKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.ApplyOrigin(context.Background(), signed); err == nil {
			t.Fatal("origin exceeded exact protected floor", field)
		}
	}
	if _, err := f.store.ApplyOrigin(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"binding", "birth", "session"} {
		a2, _ := f.messages(func(id *ReplicaNativeIdentityV3) {
			if field != "binding" {
				id.BindingID = strings.Repeat("8", 64)
			}
			if field == "binding" {
				id.Process.StartBootNS++
				id.SessionNonce = strings.Repeat("8", 64)
			}
			if field == "session" {
				id.Process.StartBootNS++
			}
		})
		if _, err := f.store.ApplyAdmission(context.Background(), a2); err == nil {
			t.Fatal("retained global ownership reused", field)
		}
	}
}

func TestReplicaOriginStoreCallbackDirectlyChecksCustodyAndLatchesFault(t *testing.T) {
	f := newOriginStoreFixture(t)
	a, o := f.admit()
	statePath := filepath.Join(f.cfg.Directory, replicaOriginStateFile)
	err := f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, _ ReplicaOriginRecord) error {
		if err := os.Chmod(statePath, 0644); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() == nil {
			t.Fatal("final-I/O context ignored lost checkpoint custody")
		}
		if err := os.Chmod(statePath, 0600); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() == nil {
			t.Fatal("repair silently restored callback authority")
		}
		return ctx.Err()
	})
	if err == nil || f.store.CheckContext(context.Background()) == nil {
		t.Fatal("custody fault was not sticky")
	}
}

func TestReplicaOriginStoreCloseTimeoutRetainsCustodyUntilUseJoins(t *testing.T) {
	f := newOriginStoreFixture(t)
	a, o := f.admit()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, _ ReplicaOriginRecord) error {
			close(entered)
			<-ctx.Done()
			<-release
			return ctx.Err()
		})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback did not enter")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err := f.store.Close(ctx)
	cancel()
	if err == nil {
		close(release)
		<-done
		t.Fatal("close abandoned unjoined callback")
	}
	if replacement, err := OpenReplicaOriginStore(f.cfg); err == nil {
		_ = replacement.Close(context.Background())
		close(release)
		<-done
		t.Fatal("timed out close released active writer lock")
	}
	close(release)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closing callback returned clean")
		}
	case <-time.After(time.Second):
		t.Fatal("callback failed to join")
	}
	f.now = time.Now().UTC()
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	replacement, err := OpenReplicaOriginStore(f.cfg)
	if err != nil {
		t.Fatal("joined clean close retained unclean marker", err)
	}
	_ = replacement.Close(context.Background())
}

func TestReplicaOriginStoreRefusesStateErasureLockReplacementAndUncleanRestart(t *testing.T) {
	for _, fault := range []string{"state-erasure", "lock-replacement", "unclean"} {
		t.Run(fault, func(t *testing.T) {
			f := newOriginStoreFixture(t)
			f.admit()
			if fault == "unclean" {
				if err := f.store.disk.close(false); err != nil {
					t.Fatal(err)
				}
				f.store.closed = true
			} else {
				target := replicaOriginStateFile
				if fault == "lock-replacement" {
					target = replicaOriginLockFile
				}
				if err := os.Remove(filepath.Join(f.cfg.Directory, target)); err != nil {
					t.Fatal(err)
				}
				if fault == "lock-replacement" {
					if err := os.WriteFile(filepath.Join(f.cfg.Directory, target), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if f.store.CheckContext(context.Background()) == nil {
					t.Fatal("owner lost protected custody without fault")
				}
				_ = f.store.Close(context.Background())
			}
			if replacement, err := OpenReplicaOriginStore(f.cfg); err == nil {
				_ = replacement.Close(context.Background())
				t.Fatal("unclean/missing state reopened")
			}
		})
	}
}

func TestReplicaOriginStoreCurrentKeyRetirementIsScopedNotSharedFault(t *testing.T) {
	f := newOriginStoreFixture(t)
	// Provision retirement before actual owner open; historical issuer stays in
	// the protected policy for audit, but current use ends at its retirement.
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	k := f.cfg.LauncherKeys[f.protocol.origin.Signer]
	k.RetiredAt = f.now.Add(10 * time.Minute)
	f.cfg.LauncherKeys[f.protocol.origin.Signer] = k
	var err error
	f.store, err = OpenReplicaOriginStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.store.now = func() time.Time { return f.now }
	a, o := f.admit()
	f.now = k.RetiredAt
	if err := f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(context.Context, ReplicaOriginRecord) error {
		t.Fatal("retired launcher remained current")
		return nil
	}); err == nil {
		t.Fatal("retired prerequisite authority accepted")
	}
	if err := f.store.CheckContext(context.Background()); err != nil {
		t.Fatal("scoped key retirement became global custody fault", err)
	}
}

func TestReplicaOriginStoreReplayRejectsRehashedOriginTamper(t *testing.T) {
	f := newOriginStoreFixture(t)
	f.admit()
	f.now = time.Now().UTC()
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.cfg.Directory, replicaOriginStateFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state ReplicaOriginStoreState
	if err = json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	for i := range state.Events {
		e := &state.Events[i]
		if e.Kind == "origin" {
			var origin SignedReplicaLaunchOriginV3
			_ = json.Unmarshal(e.Payload, &origin)
			origin.Origin.Evidence.AppSHA256 = strings.Repeat("9", 64)
			e.Payload, _ = json.Marshal(origin)
		}
		if i > 0 {
			e.PreviousHash = state.Events[i-1].Hash
		}
		e.Hash = replicaOriginEventHash(state.Instance, *e)
	}
	state.Hash = state.Events[len(state.Events)-1].Hash
	raw, _ = json.Marshal(state)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenReplicaOriginStore(f.cfg); err == nil {
		_ = opened.Close(context.Background())
		t.Fatal("rehashed unsigned origin tamper reopened")
	}
}

func TestReplicaOriginStoreClockRollbackAndJoinedUseBound(t *testing.T) {
	t.Run("rollback", func(t *testing.T) {
		f := newOriginStoreFixture(t)
		f.admit()
		if err := f.store.CheckContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(-time.Nanosecond)
		if f.store.CheckContext(context.Background()) == nil {
			t.Fatal("backward clock retained authority")
		}
		f.now = f.now.Add(time.Second)
		if f.store.CheckContext(context.Background()) == nil {
			t.Fatal("clock repair silently cleared uncertainty")
		}
	})
	t.Run("borrow-bound", func(t *testing.T) {
		f := newOriginStoreFixture(t)
		a, o := f.admit()
		entered := make(chan struct{}, maxReplicaOriginBorrowedUses)
		release := make(chan struct{})
		done := make(chan error, maxReplicaOriginBorrowedUses)
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		defer unblock()
		for i := 0; i < maxReplicaOriginBorrowedUses; i++ {
			go func() {
				done <- f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, _ ReplicaOriginRecord) error {
					entered <- struct{}{}
					<-release
					return ctx.Err()
				})
			}()
		}
		for i := 0; i < maxReplicaOriginBorrowedUses; i++ {
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("bounded callbacks did not enter")
			}
		}
		if err := f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(context.Context, ReplicaOriginRecord) error { t.Fatal("overcapacity callback entered"); return nil }); err == nil {
			t.Fatal("joined use budget not enforced")
		}
		unblock()
		for i := 0; i < maxReplicaOriginBorrowedUses; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("callback failed to join")
			}
		}
	})
}

type originUncertainWriteDisk struct{ replicaOriginDisk }

func (d originUncertainWriteDisk) write(raw []byte) error {
	if err := d.replicaOriginDisk.write(raw); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
func TestReplicaOriginStoreAmbiguousWriteCancelsAndPreservesUncleanCustody(t *testing.T) {
	f := newOriginStoreFixture(t)
	a, o := f.admit()
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.store.withOrigin(context.Background(), a.Admission.Identity.BindingID, HashReplicaLaunchOriginV3(o), func(ctx context.Context, _ ReplicaOriginRecord) error { close(entered); <-ctx.Done(); return ctx.Err() })
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback did not enter")
	}
	f.store.disk = originUncertainWriteDisk{f.store.disk}
	next, _ := f.messages(func(id *ReplicaNativeIdentityV3) {
		id.BindingID = strings.Repeat("9", 64)
		id.SessionNonce = strings.Repeat("9", 64)
		id.Process.StartBootNS++
	})
	if _, err := f.store.ApplyAdmission(context.Background(), next); err == nil {
		t.Fatal("uncertain post-write error reported success")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("failed-write callback returned clean")
		}
	case <-time.After(time.Second):
		t.Fatal("uncertain write failed to cancel active use")
	}
	if err := f.store.Close(context.Background()); err == nil {
		t.Fatal("uncertain owner closed as clean")
	}
	if opened, err := OpenReplicaOriginStore(f.cfg); err == nil {
		_ = opened.Close(context.Background())
		t.Fatal("uncertain committed state automatically reopened")
	}
}

func TestReplicaOriginStoreBoundedExactConfiguration(t *testing.T) {
	f := newOriginStoreFixture(t)
	raw, err := json.Marshal(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"directory-utf8", "large-path", "large-role", "large-cgroups", "purpose-key-material", "unknown-issuer"} {
		t.Run(name, func(t *testing.T) {
			var cfg ReplicaOriginStoreConfig
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "directory-utf8":
				cfg.Directory = "/tmp/bad\xff"
			case "large-path":
				cfg.Directory = strings.Repeat("x", 1<<20)
			case "large-role":
				cfg.Floors[0].Target.Scope.Role = strings.Repeat("x", 1<<20)
			case "large-cgroups":
				cfg.Floors[0].CgroupIDs = make([]uint64, 257)
			case "purpose-key-material":
				key := cfg.AdmissionKeys[f.protocol.admission.Signer]
				key.PublicKey = cfg.LauncherKeys[f.protocol.origin.Signer].PublicKey
				cfg.AdmissionKeys[f.protocol.admission.Signer] = key
			case "unknown-issuer":
				cfg.Floors[0].AdmissionSigner = "unprovisioned"
			}
			if _, err := cloneReplicaOriginConfig(cfg); err == nil {
				t.Fatal("invalid exact configuration accepted")
			}
		})
	}
}
