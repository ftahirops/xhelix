//go:build linux

package secretrelease

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type nativeFixture struct {
	*fixture
	gate       *NativeGate
	cfg        NativeGateConfig
	controlCfg nativecontrol.Config
	store      *nativecontrol.Store
	registry   *workloadidentity.Registry
	observer   *PeerObserver
	probe      *socketTestProbe
	recovery   ed25519.PrivateKey
}

// This exercises real store/observer lifecycle with synthetic identity/probe
// evidence and an explicitly supplied test confinement guard. It is not live
// kernel collection or production all-thread confinement qualification.
func newNativeFixture(t *testing.T, guard Gate) *nativeFixture {
	t.Helper()
	f := newFixture(t)
	observer, err := NewPeerObserver(testHostView(t))
	if err != nil {
		t.Skip("local peer view unavailable", err)
	}
	t.Cleanup(func() { _ = observer.Close() })
	boot, ready := observer.NativeHealth()
	if !ready {
		t.Fatal("observer unavailable")
	}
	b := f.signed.Grant.Binding
	b.BootID = boot
	grant := f.signed.Grant
	grant.Binding = b
	f.signed, err = Sign(grant, f.signed.Signer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.BootID = boot
	a := f.cfg.Policy.Authorities[f.signed.Signer]
	a.Floors = []Binding{b}
	f.cfg.Policy.Authorities[f.signed.Signer] = a
	f.id.BootID = boot
	f.id.Observation.BootID = boot
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: b.NodeID, BootID: boot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployment": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: b.Scope, BootID: boot, CgroupIDs: []uint64{f.id.Observation.CgroupID}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	op, owner, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rp, recovery, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	control := nativecontrol.Config{Directory: dir, Target: b.NodeID, BootID: boot, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: op, Resources: []string{b.SecretID}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": rp}}
	store, err := nativecontrol.Open(control)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = store.Close(ctx)
	})
	state, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lease, err := nativecontrol.SignLease(nativecontrol.Lease{Target: b.NodeID, BootID: boot, Resource: b.SecretID, ObjectHash: b.ObjectHash, Controller: "xhelix", Instance: strings.Repeat("a", 32), Generation: 1, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), Signer: "owner"}, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyOwnership(lease); err != nil {
		t.Fatal(err)
	}
	probe := &socketTestProbe{boot: boot}
	cfg := NativeGateConfig{NodeID: b.NodeID, BootID: boot, Controller: "xhelix", Instance: strings.Repeat("a", 32), Health: releasehealth.Config{Interval: 20 * time.Millisecond, TTL: 3 * time.Second, CheckTimeout: time.Second, MinHealthy: 40 * time.Millisecond}}
	gate, err := NewNativeGate(cfg, store, registry, observer, probe, guard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = gate.Close(ctx)
	})
	engine, err := New(f.cfg, f.broker, f.journal, gate, registry)
	if err != nil {
		t.Fatal(err)
	}
	engine.now = func() time.Time { return f.now }
	engine.bootNow = func() (uint64, error) { return uint64(100 * time.Second), nil }
	f.engine = engine
	return &nativeFixture{fixture: f, gate: gate, cfg: cfg, controlCfg: control, store: store, registry: registry, observer: observer, probe: probe, recovery: recovery}
}
func nativeWait(t *testing.T, fn func() bool) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !fn() {
		select {
		case <-timer.C:
			t.Fatal("native health transition timed out")
		case <-tick.C:
		}
	}
}
func startNative(t *testing.T, g *NativeGate) {
	t.Helper()
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	nativeWait(t, func() bool { return g.Status().Ready })
}

func TestNativeGateRequiresHealthyStartedDependencies(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("unstarted native gate admitted"); return nil }); err == nil {
		t.Fatal("unknown health allowed")
	}
	if f.journal.Stats().Records != 0 {
		t.Fatal("unready health consumed capability")
	}
	startNative(t, f.gate)
	if f.store.Status().Dependencies != 1 {
		t.Fatal("native health work not joined to store custody")
	}
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(ctx context.Context, _ []byte) error { return ctx.Err() }); err != nil {
		t.Fatal(err)
	}
	if err := f.gate.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.store.Status().Dependencies != 0 {
		t.Fatal("native gate retained dependency after joined close")
	}
}

func TestNativeHealthFaultCannotBeErasedOrRecoveredByHealthyReturn(t *testing.T) {
	for _, stage := range []string{"confinement", "after-authorization"} {
		t.Run(stage, func(t *testing.T) {
			var f *nativeFixture
			fail := func() {
				t.Helper()
				f.probe.mu.Lock()
				f.probe.mode = "source-loss"
				f.probe.mu.Unlock()
				nativeWait(t, func() bool { return f.gate.Status().Fault != nil })
			}
			guard := gateFunc(func(ctx context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
				if stage == "confinement" {
					fail()
				}
				return action(context.Background())
			})
			f = newNativeFixture(t, guard)
			startNative(t, f.gate)
			if stage == "after-authorization" {
				triggered := false
				f.engine.now = func() time.Time {
					if !triggered && f.journal.Stats().Records > 0 {
						triggered = true
						fail()
					}
					return f.now
				}
			}
			if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("health fault delivered secret"); return nil }); err == nil {
				t.Fatal("health loss allowed")
			}
			select {
			case <-f.gate.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("faulted native gate did not join")
			}
			status := f.gate.Status()
			if !status.FaultRecorded || status.Fault == nil {
				t.Fatal("health fault not durably held")
			}
			want := int64(0)
			if stage == "after-authorization" {
				want = 1
			}
			if f.journal.Stats().Records != want {
				t.Fatal("wrong durable consumption boundary")
			}
			state, err := f.store.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if len(state.Holds) != 1 || state.Holds[0].Scope.Kind != "host" || state.Holds[0].Actor != "native.health" {
				t.Fatal("health uncertainty not persisted as host hold")
			}
			f.probe.mu.Lock()
			f.probe.mode = ""
			f.probe.mu.Unlock()
			fresh, err := NewNativeGate(f.cfg, f.store, f.registry, f.observer, f.probe, admitGate)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fresh.Close(context.Background()) })
			startNative(t, fresh)
			if err := fresh.WithAllowedRelease(context.Background(), f.id, f.signed.Grant, func(context.Context) error { t.Fatal("healthy controller restart cleared incident"); return nil }); err == nil {
				t.Fatal("healthy return bypassed durable hold")
			}
			state, err = f.store.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			recovery, err := nativecontrol.SignRecovery(nativecontrol.Recovery{Target: f.controlCfg.Target, HoldID: state.Holds[0].ID, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, Reason: "independent review complete; source health revalidated", IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "recovery"}, f.recovery)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.store.Recover(recovery); err != nil {
				t.Fatal(err)
			}
			if err = fresh.WithAllowedRelease(context.Background(), f.id, f.signed.Grant, func(ctx context.Context) error { return ctx.Err() }); err != nil {
				t.Fatal("explicit signed recovery did not restore eligible gate", err)
			}
		})
	}
}

func TestStoreShutdownJoinsNativeGateWithoutInventingHealthIncident(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	startNative(t, f.gate)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := f.store.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.gate.Done():
	default:
		t.Fatal("store closed before native health work released custody")
	}
	status := f.gate.Status()
	if status.Fault != nil || !status.Closed {
		t.Fatal("planned owner shutdown invented health fault")
	}
	review, err := nativecontrol.InspectSession(f.controlCfg)
	if err != nil {
		t.Fatal(err)
	}
	if review.Session != nil || len(review.State.Holds) != 0 {
		t.Fatal("clean owner shutdown left unclean marker or hold")
	}
}

func TestNativeGateDependencyAffinityAndConfinementAreMandatory(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	if _, err := New(f.fixture.cfg, f.broker, f.journal, f.gate, &workloadidentity.Registry{}); err == nil {
		t.Fatal("engine substituted registry")
	}
	catalog, err := NewCatalog(map[string]*credbroker.SealedFile{f.signed.Grant.Binding.SecretID: f.sf})
	if err != nil {
		t.Fatal(err)
	}
	other := &socketTestProbe{boot: f.cfg.BootID}
	if _, err := NewSocketServer(SocketConfig{Path: "/unused/native", TaskProbe: other}, f.engine, f.observer, catalog); err == nil {
		t.Fatal("socket substituted kernel source")
	}
	if _, err := NewNativeGate(f.cfg, f.store, f.registry, f.observer, f.probe, nil); err == nil {
		t.Fatal("missing confinement guard accepted")
	}
	var typedNil gateFunc
	if _, err := NewNativeGate(f.cfg, f.store, f.registry, f.observer, f.probe, typedNil); err == nil {
		t.Fatal("typed nil confinement accepted")
	}
	var zero NativeGate
	if err := zero.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
