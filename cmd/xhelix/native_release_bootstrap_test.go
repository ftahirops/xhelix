//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const nativeBootstrapBoot = "01234567-89ab-cdef-0123-456789abcdef"

type bootstrapCalls struct {
	mu     sync.Mutex
	values []string
}

func (c *bootstrapCalls) add(v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.values = append(c.values, v)
}
func (c *bootstrapCalls) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.values...)
}

type bootstrapProbe struct{ calls *bootstrapCalls }

func (p *bootstrapProbe) BootID() string { return nativeBootstrapBoot }
func (p *bootstrapProbe) Check() error   { return nil }
func (p *bootstrapProbe) Arm(context.Context, uint32, uint64) (taskprobe.Watch, error) {
	return nil, fmt.Errorf("synthetic lifecycle fixture never measures a process")
}
func (p *bootstrapProbe) Close() error { p.calls.add("probe.close"); return nil }

type bootstrapConfinement struct {
	calls      *bootstrapCalls
	checkError error
}

func (p *bootstrapConfinement) Check() error { return p.checkError }
func (p *bootstrapConfinement) Close() error { p.calls.add("confinement.close"); return nil }
func (p *bootstrapConfinement) WithAllowedRelease(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
	return errors.New("synthetic lifecycle fixture cannot release")
}

type bootstrapGate struct {
	calls                       *bootstrapCalls
	mu                          sync.Mutex
	started, closed, blockClose bool
	polls                       int
	closeError                  error
	joinedCloseError            bool
}

func (g *bootstrapGate) Start(context.Context) error {
	g.mu.Lock()
	g.started = true
	g.mu.Unlock()
	g.calls.add("gate.start")
	return nil
}
func (g *bootstrapGate) Status() releasehealth.Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.polls++
	return releasehealth.Status{Started: g.started, Closed: g.closed, Ready: g.started && !g.closed && g.polls >= 3}
}
func (g *bootstrapGate) Close(ctx context.Context) error {
	g.calls.add("gate.close")
	g.mu.Lock()
	block := g.blockClose
	closeError := g.closeError
	if closeError != nil && g.joinedCloseError {
		g.closed = true
	}
	g.mu.Unlock()
	if closeError != nil {
		return closeError
	}
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	return nil
}
func (g *bootstrapGate) ShutdownJoined() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed
}
func (g *bootstrapGate) WithAllowedRelease(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
	return errors.New("synthetic lifecycle fixture cannot release")
}

type bootstrapSocket struct {
	calls            *bootstrapCalls
	gate             *bootstrapGate
	mu               sync.Mutex
	started, stopped bool
	startError       error
}

type bootstrapCloseDep struct {
	name     string
	calls    *bootstrapCalls
	failOnce bool
}

func (d *bootstrapCloseDep) Close(context.Context) error {
	d.calls.add(d.name)
	if d.failOnce {
		d.failOnce = false
		return errors.New(d.name + " close failed")
	}
	return nil
}

type bootstrapReplicaProvider struct{ *bootstrapCloseDep }

func (*bootstrapReplicaProvider) PeerObserver() *secretrelease.PeerObserver {
	return &secretrelease.PeerObserver{}
}

func (s *bootstrapSocket) Start(context.Context) error {
	if !s.gate.Status().Ready {
		return errors.New("socket preceded warm health")
	}
	s.calls.add("socket.start")
	if s.startError != nil {
		return s.startError
	}
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	return nil
}
func (s *bootstrapSocket) Close(context.Context) error {
	s.calls.add("socket.close")
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	return nil
}
func (s *bootstrapSocket) Stats() secretrelease.SocketStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return secretrelease.SocketStats{Started: s.started, Stopped: s.stopped}
}

type bootstrapFixture struct {
	policy      *secretrelease.BootstrapPolicy
	deps        nativeReleaseDeps
	factory     nativeReleaseFactory
	calls       *bootstrapCalls
	probe       *bootstrapProbe
	confinement *bootstrapConfinement
	gate        *bootstrapGate
	socket      *bootstrapSocket
	observer    *secretrelease.PeerObserver
	authority   *nativecontrol.Store
}

func newBootstrapFixture(t *testing.T) *bootstrapFixture {
	t.Helper()
	f := &bootstrapFixture{calls: &bootstrapCalls{}}
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	recoverPub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}
	registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity"), NodeID: "node", BootID: nativeBootstrapBoot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: nativeBootstrapBoot, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	journal, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	f.deps = nativeReleaseDeps{Journal: journal, Workloads: registry, BeforeListen: func(store *nativecontrol.Store) error {
		f.calls.add("restrictions.import")
		if store != f.authority {
			t.Fatal("restriction import received a second authority")
		}
		return nil
	}}
	authorityDirectory := t.TempDir()
	if err := os.Chmod(authorityDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	f.deps.WithBehaviorAdmission = func(ctx context.Context, _ workloadidentity.ObservedProcess, _ secretrelease.Grant, action func(context.Context) error) error {
		return action(ctx)
	}
	f.policy = &secretrelease.BootstrapPolicy{NodeID: "node", BootID: nativeBootstrapBoot, Controller: "native", Instance: strings.Repeat("a", 32), HostNamespaces: secretrelease.HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}, MasterKeyPath: "/independently-provisioned/key", SealerKeyID: "native-key", TaskProbe: taskprobe.Config{BootID: nativeBootstrapBoot}, Authority: nativecontrol.Config{Directory: authorityDirectory, Target: "node", BootID: nativeBootstrapBoot, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: pub, Resources: []string{"db"}, Controllers: []string{"native"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": recoverPub}}, Release: secretrelease.Config{NodeID: "node", BootID: nativeBootstrapBoot}, Confinement: secretrelease.AppArmorConfinementConfig{NodeID: "node", BootID: nativeBootstrapBoot, HostNamespaces: secretrelease.HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}}}
	f.probe = &bootstrapProbe{calls: f.calls}
	f.confinement = &bootstrapConfinement{calls: f.calls}
	f.gate = &bootstrapGate{calls: f.calls}
	f.socket = &bootstrapSocket{calls: f.calls, gate: f.gate}
	f.observer = &secretrelease.PeerObserver{}
	f.factory = nativeReleaseFactory{
		broker: func(path, keyID string) (*credbroker.Broker, error) {
			f.calls.add("broker.open")
			if path != f.policy.MasterKeyPath || keyID != f.policy.SealerKeyID {
				t.Fatal("native broker used legacy key")
			}
			s, e := credbroker.NewAESGCMSealer(bytes.Repeat([]byte{3}, 32), keyID)
			return credbroker.NewBroker(s, 8), e
		},
		authority: func(cfg nativecontrol.Config) (*nativecontrol.Store, error) {
			f.calls.add("authority.open")
			store, e := nativecontrol.Open(cfg)
			f.authority = store
			return store, e
		},
		observer: func(h secretrelease.HostNamespaces) (*secretrelease.PeerObserver, error) {
			f.calls.add("observer.open")
			if h != f.policy.HostNamespaces {
				t.Fatal("observer namespace authority differs")
			}
			return f.observer, nil
		},
		probe: func(context.Context, taskprobe.Config) (nativeReleaseProbe, error) {
			f.calls.add("probe.open")
			return f.probe, nil
		},
		confinement: func(secretrelease.AppArmorConfinementConfig) (nativeReleaseConfinement, error) {
			f.calls.add("confinement.open")
			return f.confinement, nil
		},
		gate: func(cfg secretrelease.NativeGateConfig, s *nativecontrol.Store, w *workloadidentity.Registry, o *secretrelease.PeerObserver, p taskprobe.Source, c secretrelease.Gate) (nativeReleaseGate, error) {
			f.calls.add("gate.new")
			adapter, ok := c.(*nativeBehaviorConfinementGate)
			if s != f.authority || w != registry || o != f.observer || p != f.probe || !ok || adapter.confinement != f.confinement || adapter.admit == nil {
				t.Fatal("gate dependency affinity changed")
			}
			if len(cfg.ExtraSources) < 2 || cfg.ExtraSources[0].Name != "durable_journal" || cfg.ExtraSources[1].Name != "confinement" {
				t.Fatal("mandatory native sources missing")
			}
			for _, source := range cfg.ExtraSources {
				if err := source.Check(context.Background()); err != nil {
					return nil, err
				}
			}
			return f.gate, nil
		},
		engine: func(cfg secretrelease.Config, b *credbroker.Broker, j *alert.DurableJournal, g secretrelease.Gate, w *workloadidentity.Registry) (*secretrelease.Engine, error) {
			f.calls.add("engine.new")
			if b == nil || j != journal || g != f.gate || w != registry || !f.gate.Status().Ready {
				t.Fatal("engine used mismatched or cold dependencies")
			}
			return &secretrelease.Engine{}, nil
		},
		socket: func(cfg secretrelease.SocketConfig, e *secretrelease.Engine, o *secretrelease.PeerObserver, c *secretrelease.Catalog) (nativeReleaseSocket, error) {
			f.calls.add("socket.new")
			if cfg.TaskProbe != f.probe || o != f.observer || e == nil {
				t.Fatal("socket dependency affinity changed")
			}
			return f.socket, nil
		},
		closeObserver: func(o *secretrelease.PeerObserver) error {
			if o != f.observer {
				t.Fatal("closed a different observer")
			}
			f.calls.add("observer.close")
			return nil
		},
	}
	return f
}
func TestNativeBootstrapOwnsAffinityWarmupAndOrderedCleanShutdown(t *testing.T) {
	f := newBootstrapFixture(t)
	f.deps.Sources = []releasehealth.Source{{Name: "independent_intelligence", Check: func(context.Context) error { f.calls.add("intelligence.check"); return nil }}}
	r, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Status().Socket.Started || r.Authority() != f.authority {
		t.Fatal("runtime not ready or authority not retained")
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := f.calls.snapshot()
	expected := []string{"broker.open", "authority.open", "restrictions.import", "observer.open", "probe.open", "confinement.open", "gate.new", "intelligence.check", "gate.start", "engine.new", "socket.new", "socket.start", "socket.close", "gate.close", "confinement.close", "observer.close", "probe.close"}
	if !reflect.DeepEqual(calls, expected) {
		t.Fatalf("dependency ordering mismatch:\n%v\nwant %v", calls, expected)
	}
	if !r.Status().Closed || !r.Status().Authority.Closed {
		t.Fatal("native runtime did not close")
	}
	reopened, err := nativecontrol.Open(f.policy.Authority)
	if err != nil {
		t.Fatalf("joined clean session failed reopen: %v", err)
	}
	_ = reopened.Close(context.Background())
	if err := f.deps.Journal.Check(context.Background()); err != nil {
		t.Fatal("runtime closed borrowed journal")
	}
	if !f.deps.Workloads.NativeHealth().Ready {
		t.Fatal("runtime closed borrowed registry")
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestNativeBootstrapPrerequisitesNeverReachListener(t *testing.T) {
	for _, which := range []string{"journal", "target", "confinement", "nil-provider", "source", "behavior", "initial-restrictions"} {
		t.Run(which, func(t *testing.T) {
			f := newBootstrapFixture(t)
			switch which {
			case "initial-restrictions":
				f.deps.BeforeListen = nil
			case "behavior":
				f.deps.WithBehaviorAdmission = nil
			case "journal":
				_ = f.deps.Journal.Close()
			case "target":
				f.policy.TaskProbe.BootID = "different"
			case "confinement":
				f.confinement.checkError = errors.New("kernel policy not immutable")
			case "nil-provider":
				f.factory.confinement = func(secretrelease.AppArmorConfinementConfig) (nativeReleaseConfinement, error) {
					var c *bootstrapConfinement
					return c, nil
				}
			case "source":
				f.deps.Sources = []releasehealth.Source{{Name: "intelligence", Check: func(context.Context) error { return errors.New("intelligence unavailable") }}}
			}
			if r, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory); err == nil || r != nil {
				t.Fatal("unqualified native startup succeeded")
			}
			for _, call := range f.calls.snapshot() {
				if call == "socket.new" || call == "socket.start" {
					t.Fatal("failed prerequisite reached native listener")
				}
			}
			if f.authority != nil {
				reopened, err := nativecontrol.Open(f.policy.Authority)
				if err != nil {
					t.Fatalf("pre-admission failure leaked custody: %v", err)
				}
				_ = reopened.Close(context.Background())
			}
		})
	}
}

func TestNativeBootstrapV3FailsBeforeOpeningAnythingWithoutTypedIncidentBridge(t *testing.T) {
	f := newBootstrapFixture(t)
	f.policy.ReplicaV3Enabled = true
	f.deps.WithReplicaBehaviorAdmission = nil
	if r, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory); err == nil || r != nil {
		t.Fatal("V3 without typed incident bridge unexpectedly initialized")
	}
	if got := f.calls.snapshot(); len(got) != 0 {
		t.Fatalf("V3 setup began before fail-closed bridge check: %v", got)
	}
}

func TestNativeRuntimeJoinsV3OwnersBeforeConfinementAndRetriesFailedStage(t *testing.T) {
	calls := &bootstrapCalls{}
	provider := &bootstrapReplicaProvider{&bootstrapCloseDep{name: "provider.close", calls: calls}}
	origin := &bootstrapCloseDep{name: "origin.close", calls: calls, failOnce: true}
	ledger := &bootstrapCloseDep{name: "ledger.close", calls: calls}
	r := &nativeReleaseRuntime{lock: make(chan struct{}, 1), replicaProvider: provider, originStore: origin, replicaStore: ledger, stage: 2,
		closeReplicaProvider: func(_ context.Context, p nativeReleaseReplicaProvider) error { return p.Close(context.Background()) },
		closeOriginStore:     func(_ context.Context, s nativeReleaseOriginStore) error { return s.Close(context.Background()) },
		closeReplicaStore:    func(_ context.Context, s nativeReleaseReplicaStore) error { return s.Close(context.Background()) },
	}
	if err := r.Close(context.Background()); err == nil {
		t.Fatal("origin close failure disappeared")
	}
	if got := calls.snapshot(); !reflect.DeepEqual(got, []string{"provider.close", "origin.close"}) {
		t.Fatalf("lower owner closed before origin joined: %v", got)
	}
	if err := r.Close(context.Background()); err == nil {
		t.Fatal("joined cleanup history was not retained")
	}
	if got := calls.snapshot(); !reflect.DeepEqual(got, []string{"provider.close", "origin.close", "origin.close", "ledger.close"}) {
		t.Fatalf("V3 retry did not resume at failed stage: %v", got)
	}
	if !r.Status().Closed {
		t.Fatal("runtime did not finish joined teardown")
	}
}
func TestNativeBootstrapFailedRestrictionImportRetainsUncleanSession(t *testing.T) {
	f := newBootstrapFixture(t)
	f.deps.BeforeListen = func(*nativecontrol.Store) error { return errors.New("detector hold could not persist") }
	if _, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory); err == nil {
		t.Fatal("missing initial incident restrictions accepted")
	}
	for _, call := range f.calls.snapshot() {
		if call == "observer.open" || call == "socket.start" {
			t.Fatal("failed detector import reached native resources")
		}
	}
	if reopened, err := nativecontrol.Open(f.policy.Authority); err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("failed detector import silently became a clean restart")
	}
}
func TestNativeBootstrapCloseTimeoutRetainsCustodyUntilRetryAndNeverCleansFailure(t *testing.T) {
	f := newBootstrapFixture(t)
	r, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	f.gate.mu.Lock()
	f.gate.blockClose = true
	f.gate.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.Close(ctx); err == nil {
		t.Fatal("blocked native gate reported joined shutdown")
	}
	for _, call := range f.calls.snapshot() {
		if call == "observer.close" || call == "probe.close" {
			t.Fatal("lower native dependency closed before gate joined")
		}
	}
	if r.Status().Authority.Dependencies == 0 {
		t.Fatal("timeout lost native custody")
	}
	if reopened, err := nativecontrol.Open(f.policy.Authority); err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("second controller acquired timed-out runtime custody")
	}
	f.gate.mu.Lock()
	f.gate.blockClose = false
	f.gate.mu.Unlock()
	if err := r.Close(context.Background()); err == nil {
		t.Fatal("retry hid prior unclean shutdown")
	}
	if !r.Status().Closed {
		t.Fatal("retry did not join remaining resources")
	}
	if reopened, err := nativecontrol.Open(f.policy.Authority); err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("failed shutdown session reopened clean")
	}
}

type bootstrapAdmissionFunc func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error

func (f bootstrapAdmissionFunc) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, grant secretrelease.Grant, action func(context.Context) error) error {
	return f(ctx, id, grant, action)
}
func TestNativeBootstrapBehaviorAdmissionCannotBypassConfinementOrIncidentDenial(t *testing.T) {
	var order []string
	denied := errors.New("active durable behavior incident")
	gate := &nativeBehaviorConfinementGate{
		confinement: bootstrapAdmissionFunc(func(ctx context.Context, _ workloadidentity.ObservedProcess, _ secretrelease.Grant, action func(context.Context) error) error {
			order = append(order, "confinement")
			return action(ctx)
		}),
		admit: func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
			order = append(order, "behavior")
			return denied
		},
	}
	released := false
	err := gate.WithAllowedRelease(context.Background(), workloadidentity.ObservedProcess{}, secretrelease.Grant{}, func(context.Context) error { released = true; return nil })
	if !errors.Is(err, denied) || released || !reflect.DeepEqual(order, []string{"confinement", "behavior"}) {
		t.Fatalf("behavior incident bypass: %v %v %v", err, released, order)
	}
	gate.confinement = bootstrapAdmissionFunc(func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
		return errors.New("policy unavailable")
	})
	order = nil
	if gate.WithAllowedRelease(context.Background(), workloadidentity.ObservedProcess{}, secretrelease.Grant{}, func(context.Context) error { released = true; return nil }) == nil || released || len(order) != 0 {
		t.Fatal("behavior admission bypassed mandatory confinement")
	}
}
func TestNativeBootstrapBehaviorAdmissionPreservesConfinementDeadlineAndCancellation(t *testing.T) {
	for _, which := range []string{"cancel", "deadline", "nil"} {
		t.Run(which, func(t *testing.T) {
			confined, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var called bool
			gate := &nativeBehaviorConfinementGate{
				confinement: bootstrapAdmissionFunc(func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error {
					return nil
				}),
			}
			gate.confinement = bootstrapAdmissionFunc(func(_ context.Context, _ workloadidentity.ObservedProcess, _ secretrelease.Grant, action func(context.Context) error) error {
				return action(confined)
			})
			gate.admit = func(_ context.Context, _ workloadidentity.ObservedProcess, _ secretrelease.Grant, action func(context.Context) error) error {
				if which == "cancel" {
					cancel()
				}
				if which == "nil" {
					return action(nil)
				}
				return action(context.Background())
			}
			err := gate.WithAllowedRelease(context.Background(), workloadidentity.ObservedProcess{}, secretrelease.Grant{}, func(ctx context.Context) error {
				called = true
				got, ok := ctx.Deadline()
				want, _ := confined.Deadline()
				if !ok || got.After(want) {
					t.Fatal("behavior context extended confinement deadline")
				}
				return nil
			})
			if which == "deadline" {
				if err != nil || !called {
					t.Fatal("live admitted callback did not run", err)
				}
			} else if err == nil || called {
				t.Fatal("canceled or missing admission context reached release")
			}
		})
	}
}

func TestNativeBootstrapReturnsPendingCleanupOwnerOnStartupFailure(t *testing.T) {
	f := newBootstrapFixture(t)
	f.socket.startError = errors.New("listener startup failed")
	f.gate.closeError = errors.New("dependency did not join")
	r, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	if err == nil || r == nil || r.Status().Closed {
		t.Fatalf("startup discarded pending cleanup owner: %v %+v", err, r)
	}
	if r.Status().Authority.Dependencies == 0 {
		t.Fatal("pending cleanup dropped custody")
	}
	f.gate.mu.Lock()
	f.gate.closeError = nil
	f.gate.mu.Unlock()
	if err := r.Close(context.Background()); err == nil || !r.Status().Closed {
		t.Fatal("cleanup retry hid error or did not finish")
	}
	if reopened, err := nativecontrol.Open(f.policy.Authority); err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("failed startup cleanup reopened clean")
	}
}
