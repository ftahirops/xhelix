package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Dependencies are borrowed. Native release must use an independently opened
// durable journal; turning off statistical baselines does not waive this gate.
type nativeReleaseDeps struct {
	Emit                         func(model.Alert)
	Journal                      *alert.DurableJournal
	Workloads                    *workloadidentity.Registry
	BeforeListen                 func(*nativecontrol.Store) error
	Sources                      []releasehealth.Source
	WithBehaviorAdmission        func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error
	WithReplicaBehaviorAdmission func(context.Context, workloadidentity.ObservedReplicaProcess, secretrelease.NativeGrantV3, func(context.Context) error) error
}

// NativeGate remains the actual outer gate so its observer/probe affinity checks
// cannot be bypassed by the extra behavior admission. Neither this callback nor
// any health source may re-enter the scorer while incident admission is held.
type nativeBehaviorConfinementGate struct {
	confinement secretrelease.Gate
	admit       func(context.Context, workloadidentity.ObservedProcess, secretrelease.Grant, func(context.Context) error) error
}

func (g *nativeBehaviorConfinementGate) MeasuredConfinementProvider() *secretrelease.AppArmorConfinement {
	if g == nil {
		return nil
	}
	provider, _ := g.confinement.(*secretrelease.AppArmorConfinement)
	return provider
}

func (g *nativeBehaviorConfinementGate) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, grant secretrelease.Grant, action func(context.Context) error) error {
	if g == nil || nilNativeDependency(g.confinement) || g.admit == nil || action == nil {
		return fmt.Errorf("qualified confinement and behavioral incident admission required")
	}
	return g.confinement.WithAllowedRelease(ctx, id, grant, func(confined context.Context) error {
		if confined == nil {
			return fmt.Errorf("confinement admission context required")
		}
		return g.admit(confined, id, grant, func(behavior context.Context) error {
			if behavior == nil {
				return fmt.Errorf("behavior admission context required")
			}
			combined, cancel := context.WithCancel(behavior)
			defer cancel()
			stop := context.AfterFunc(confined, cancel)
			defer stop()
			if deadline, ok := confined.Deadline(); ok {
				var deadlineCancel context.CancelFunc
				combined, deadlineCancel = context.WithDeadline(combined, deadline)
				defer deadlineCancel()
			}
			if err := confined.Err(); err != nil {
				return err
			}
			if err := combined.Err(); err != nil {
				return err
			}
			return action(combined)
		})
	})
}

type nativeReleaseProbe interface {
	taskprobe.Source
	Close() error
}
type nativeReleaseConfinement interface {
	secretrelease.Gate
	Check() error
	Close() error
}
type nativeReleaseGate interface {
	secretrelease.Gate
	Start(context.Context) error
	Status() releasehealth.Status
	Close(context.Context) error
}
type nativeReleaseSocket interface {
	Start(context.Context) error
	Stats() secretrelease.SocketStats
	Close(context.Context) error
}
type nativeReleaseReplicaProvider interface {
	PeerObserver() *secretrelease.PeerObserver
	Close(context.Context) error
}
type nativeReleaseReplicaStore interface{ Close(context.Context) error }
type nativeReleaseOriginStore interface{ Close(context.Context) error }

type nativeSocketAuditHealth struct{ check func(context.Context) error }

// Test seams belong to this assembly, not user configuration. The production
// entrypoint below always selects real kernel observation and confinement APIs.
type nativeReleaseFactory struct {
	broker               func(string, string) (*credbroker.Broker, error)
	authority            func(nativecontrol.Config) (*nativecontrol.Store, error)
	observer             func(secretrelease.HostNamespaces) (*secretrelease.PeerObserver, error)
	probe                func(context.Context, taskprobe.Config) (nativeReleaseProbe, error)
	confinement          func(secretrelease.AppArmorConfinementConfig) (nativeReleaseConfinement, error)
	gate                 func(secretrelease.NativeGateConfig, *nativecontrol.Store, *workloadidentity.Registry, *secretrelease.PeerObserver, taskprobe.Source, secretrelease.Gate) (nativeReleaseGate, error)
	engine               func(secretrelease.Config, *credbroker.Broker, *alert.DurableJournal, secretrelease.Gate, *workloadidentity.Registry) (*secretrelease.Engine, error)
	replicaStore         func(workloadidentity.ReplicaStoreConfig) (*workloadidentity.ReplicaStore, error)
	originStore          func(secretrelease.ReplicaOriginStoreConfig) (*secretrelease.ReplicaOriginStore, error)
	replicaProvider      func(context.Context, *secretrelease.AppArmorConfinement, *workloadidentity.Registry, *workloadidentity.ReplicaStore, *secretrelease.ReplicaOriginStore) (*secretrelease.NativeReplicaProvider, error)
	replicaEngine        func(secretrelease.Config, *credbroker.Broker, *alert.DurableJournal, secretrelease.Gate, *workloadidentity.Registry, secretrelease.ReplicaResourcePolicy) (*secretrelease.Engine, error)
	socket               func(secretrelease.SocketConfig, *secretrelease.Engine, *secretrelease.PeerObserver, *secretrelease.Catalog) (nativeReleaseSocket, error)
	closeObserver        func(*secretrelease.PeerObserver) error
	closeReplicaProvider func(context.Context, nativeReleaseReplicaProvider) error
	closeReplicaStore    func(context.Context, nativeReleaseReplicaStore) error
	closeOriginStore     func(context.Context, nativeReleaseOriginStore) error
}

func realNativeReleaseFactory() nativeReleaseFactory {
	return nativeReleaseFactory{
		broker:    secretrelease.LoadNativeBroker,
		authority: nativecontrol.Open,
		observer:  secretrelease.NewPeerObserver,
		probe: func(ctx context.Context, cfg taskprobe.Config) (nativeReleaseProbe, error) {
			return taskprobe.Open(ctx, cfg)
		},
		confinement: func(cfg secretrelease.AppArmorConfinementConfig) (nativeReleaseConfinement, error) {
			return secretrelease.NewAppArmorConfinement(cfg)
		},
		gate: func(cfg secretrelease.NativeGateConfig, s *nativecontrol.Store, w *workloadidentity.Registry, o *secretrelease.PeerObserver, p taskprobe.Source, c secretrelease.Gate) (nativeReleaseGate, error) {
			return secretrelease.NewNativeGate(cfg, s, w, o, p, c)
		},
		engine:          secretrelease.New,
		replicaStore:    workloadidentity.OpenReplicaStore,
		originStore:     secretrelease.OpenReplicaOriginStore,
		replicaProvider: secretrelease.NewNativeReplicaProvider,
		replicaEngine:   secretrelease.NewWithReplicaPolicy,
		socket: func(cfg secretrelease.SocketConfig, e *secretrelease.Engine, o *secretrelease.PeerObserver, c *secretrelease.Catalog) (nativeReleaseSocket, error) {
			return secretrelease.NewSocketServer(cfg, e, o, c)
		},
		closeObserver:        func(o *secretrelease.PeerObserver) error { return o.Close() },
		closeReplicaProvider: func(ctx context.Context, p nativeReleaseReplicaProvider) error { return p.Close(ctx) },
		closeReplicaStore:    func(ctx context.Context, s nativeReleaseReplicaStore) error { return s.Close(ctx) },
		closeOriginStore:     func(ctx context.Context, s nativeReleaseOriginStore) error { return s.Close(ctx) },
	}
}

type nativeReleaseRuntimeStatus struct {
	Closing, Closed bool
	Authority       nativecontrol.Status
	Health          releasehealth.Status
	Socket          secretrelease.SocketStats
}

// Runtime owns its native dependencies and their teardown order. Fields are
// immutable after publication except the serialized shutdown progress. A close
// timeout in an owned dependency retains custody and marks the session unclean; retry joins
// the same objects rather than opening a replacement controller.
type nativeReleaseRuntime struct {
	workloads            *workloadidentity.Registry
	authority            *nativecontrol.Store
	custody              *nativecontrol.Dependency
	observer             *secretrelease.PeerObserver
	observerOwned        bool
	replicaProvider      nativeReleaseReplicaProvider
	replicaStore         nativeReleaseReplicaStore
	originStore          nativeReleaseOriginStore
	probe                nativeReleaseProbe
	confinement          nativeReleaseConfinement
	gate                 nativeReleaseGate
	socket               nativeReleaseSocket
	broker               *credbroker.Broker
	closeObserver        func(*secretrelease.PeerObserver) error
	closeReplicaProvider func(context.Context, nativeReleaseReplicaProvider) error
	closeReplicaStore    func(context.Context, nativeReleaseReplicaStore) error
	closeOriginStore     func(context.Context, nativeReleaseOriginStore) error
	lock                 chan struct{}
	mu                   sync.Mutex
	egressMu             sync.Mutex
	egressAdmissions     map[uint64]nativeEgressAdmission
	egressAdmissionPath  string
	egressBootID         string
	closing, closed      bool
	stage                int
	closeErrors          error
}

func (r *nativeReleaseRuntime) Authority() *nativecontrol.Store {
	if r == nil {
		return nil
	}
	return r.authority
}
func (r *nativeReleaseRuntime) Status() nativeReleaseRuntimeStatus {
	if r == nil {
		return nativeReleaseRuntimeStatus{Closed: true}
	}
	r.mu.Lock()
	status := nativeReleaseRuntimeStatus{Closing: r.closing, Closed: r.closed}
	r.mu.Unlock()
	if r.authority != nil {
		status.Authority = r.authority.Status()
	}
	if !nilNativeDependency(r.gate) {
		status.Health = r.gate.Status()
	}
	if !nilNativeDependency(r.socket) {
		status.Socket = r.socket.Stats()
	}
	return status
}
func nilNativeDependency(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}
func openNativeReleaseRuntime(ctx context.Context, policy *secretrelease.BootstrapPolicy, deps nativeReleaseDeps) (*nativeReleaseRuntime, error) {
	return openNativeReleaseRuntimeWithFactory(ctx, policy, deps, realNativeReleaseFactory())
}
func openNativeReleaseRuntimeWithFactory(ctx context.Context, policy *secretrelease.BootstrapPolicy, deps nativeReleaseDeps, f nativeReleaseFactory) (runtime *nativeReleaseRuntime, err error) {
	if ctx == nil || policy == nil || deps.Journal == nil || deps.Workloads == nil || deps.WithBehaviorAdmission == nil || deps.BeforeListen == nil {
		return nil, fmt.Errorf("native release requires protected policy, durable journal and workload registry")
	}
	if policy.ReplicaV3Enabled && deps.WithReplicaBehaviorAdmission == nil {
		return nil, fmt.Errorf("V3 requires typed behavior incident admission")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if policy.NodeID == "" || policy.BootID == "" || policy.Authority.Target != policy.NodeID || policy.Authority.BootID != policy.BootID || policy.Release.NodeID != policy.NodeID || policy.Release.BootID != policy.BootID || policy.TaskProbe.BootID != policy.BootID || policy.Confinement.NodeID != policy.NodeID || policy.Confinement.BootID != policy.BootID || policy.Confinement.HostNamespaces != policy.HostNamespaces {
		return nil, fmt.Errorf("native bootstrap dependency node/boot mismatch")
	}
	identity := deps.Workloads.NativeHealth()
	if !identity.Ready || identity.NodeID != policy.NodeID || identity.BootID != policy.BootID {
		return nil, fmt.Errorf("native bootstrap workload registry target/boot mismatch")
	}
	if err := deps.Journal.Check(ctx); err != nil {
		return nil, fmt.Errorf("native durable journal prerequisite: %w", err)
	}
	r := &nativeReleaseRuntime{workloads: deps.Workloads, lock: make(chan struct{}, 1), closeObserver: f.closeObserver, closeReplicaProvider: f.closeReplicaProvider, closeReplicaStore: f.closeReplicaStore, closeOriginStore: f.closeOriginStore}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			err = errors.Join(err, r.Close(cleanup))
			if !r.Status().Closed {
				runtime = r // caller retains the same custody owner for cleanup retry
			}
		}
	}()
	r.broker, err = f.broker(policy.MasterKeyPath, policy.SealerKeyID)
	if err != nil {
		return nil, fmt.Errorf("native broker: %w", err)
	}
	if r.broker == nil {
		return nil, fmt.Errorf("native broker unavailable")
	}
	r.authority, err = f.authority(policy.Authority)
	if err != nil {
		return nil, fmt.Errorf("native authority: %w", err)
	}
	if r.authority == nil {
		return nil, fmt.Errorf("native authority unavailable")
	}
	r.custody, err = r.authority.RegisterDependency("native.release.runtime")
	if err != nil {
		return nil, err
	}
	if deps.BeforeListen != nil {
		if err = deps.BeforeListen(r.authority); err != nil {
			_ = r.custody.MarkUnclean("initial detector restrictions could not be admitted")
			return nil, fmt.Errorf("native startup restrictions: %w", err)
		}
	}
	if !policy.ReplicaV3Enabled {
		r.observer, err = f.observer(policy.HostNamespaces)
		if err != nil {
			return nil, fmt.Errorf("native peer observer: %w", err)
		}
		if r.observer == nil {
			return nil, fmt.Errorf("native peer observer unavailable")
		}
		r.observerOwned = true
	}
	r.probe, err = f.probe(ctx, policy.TaskProbe)
	if err != nil {
		return nil, fmt.Errorf("native task probe: %w", err)
	}
	if nilNativeDependency(r.probe) {
		return nil, fmt.Errorf("native task probe unavailable")
	}
	confinementConfig := policy.Confinement
	confinementConfig.TaskProbe = r.probe
	r.confinement, err = f.confinement(confinementConfig)
	if err != nil {
		return nil, fmt.Errorf("native confinement: %w", err)
	}
	if nilNativeDependency(r.confinement) {
		return nil, fmt.Errorf("qualified native confinement unavailable")
	}
	if err = r.confinement.Check(); err != nil {
		return nil, fmt.Errorf("native confinement prerequisite: %w", err)
	}
	if policy.ReplicaV3Enabled {
		measured, ok := r.confinement.(*secretrelease.AppArmorConfinement)
		if !ok || deps.WithReplicaBehaviorAdmission == nil || f.replicaStore == nil || f.originStore == nil || f.replicaProvider == nil || f.replicaEngine == nil {
			return nil, fmt.Errorf("V3 requires measured confinement, typed incident admission and complete replica factories")
		}
		if !deps.Workloads.MatchesReplicaTrust(policy.ReplicaTrustPolicy) {
			return nil, fmt.Errorf("V3 trust policy differs from the already opened workload registry")
		}
		r.replicaStore, err = f.replicaStore(workloadidentity.ReplicaStoreConfig{Directory: policy.ReplicaStoreDirectory, NodeID: policy.NodeID, BootID: policy.BootID, Policy: policy.ReplicaTrustPolicy})
		if err != nil {
			return nil, fmt.Errorf("native replica ledger: %w", err)
		}
		if r.replicaStore == nil {
			return nil, fmt.Errorf("native replica ledger unavailable")
		}
		r.originStore, err = f.originStore(policy.ReplicaOriginPolicy)
		if err != nil {
			return nil, fmt.Errorf("native replica origin store: %w", err)
		}
		if r.originStore == nil {
			return nil, fmt.Errorf("native replica origin store unavailable")
		}
		ledger, ok := r.replicaStore.(*workloadidentity.ReplicaStore)
		if !ok {
			return nil, fmt.Errorf("actual V3 replica ledger required")
		}
		origins, ok := r.originStore.(*secretrelease.ReplicaOriginStore)
		if !ok {
			return nil, fmt.Errorf("actual V3 origin store required")
		}
		r.replicaProvider, err = f.replicaProvider(ctx, measured, deps.Workloads, ledger, origins)
		if err != nil {
			return nil, fmt.Errorf("native replica provider: %w", err)
		}
		if r.replicaProvider == nil || r.replicaProvider.PeerObserver() == nil {
			return nil, fmt.Errorf("native replica provider/observer unavailable")
		}
		r.observer = r.replicaProvider.PeerObserver() // borrowed from confinement via provider
	}
	var socketAudit atomic.Pointer[nativeSocketAuditHealth]
	gateConfig := secretrelease.NativeGateConfig{NodeID: policy.NodeID, BootID: policy.BootID, Controller: policy.Controller, Instance: policy.Instance, Health: policy.Health, ExtraSources: []releasehealth.Source{
		{Name: "durable_journal", Check: deps.Journal.Check},
		{Name: "confinement", Check: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if provider, ok := r.confinement.(*secretrelease.AppArmorConfinement); ok {
				return provider.CheckContext(ctx)
			}
			return r.confinement.Check()
		}},
		{Name: "native_terminal_evidence", Check: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Construction has not exposed a socket yet. Publish the real audit
			// checker atomically before Start can accept the first request.
			if health := socketAudit.Load(); health != nil {
				return health.check(ctx)
			}
			return nil
		}},
	}}
	gateConfig.ExtraSources = append(gateConfig.ExtraSources, deps.Sources...)
	gateConfig.MeasuredConfinement, _ = r.confinement.(*secretrelease.AppArmorConfinement)
	if policy.ReplicaV3Enabled {
		provider, ok := r.replicaProvider.(*secretrelease.NativeReplicaProvider)
		if !ok {
			return nil, fmt.Errorf("actual V3 replica provider required")
		}
		gateConfig.ReplicaProvider = provider
		gateConfig.WithReplicaIncidentAdmission = deps.WithReplicaBehaviorAdmission
	}
	r.gate, err = f.gate(gateConfig, r.authority, deps.Workloads, r.observer, r.probe, &nativeBehaviorConfinementGate{confinement: r.confinement, admit: deps.WithBehaviorAdmission})
	if err != nil {
		return nil, err
	}
	if nilNativeDependency(r.gate) {
		return nil, fmt.Errorf("native gate unavailable")
	}
	if err = r.gate.Start(ctx); err != nil {
		return nil, err
	}
	if err = waitNativeReleaseHealthy(ctx, r.gate); err != nil {
		return nil, err
	}
	var engine *secretrelease.Engine
	if policy.ReplicaV3Enabled {
		engine, err = f.replicaEngine(policy.Release, r.broker, deps.Journal, r.gate, deps.Workloads, policy.ReplicaResourcePolicy)
	} else {
		engine, err = f.engine(policy.Release, r.broker, deps.Journal, r.gate, deps.Workloads)
	}
	if err != nil {
		return nil, err
	}
	socketConfig := policy.Socket
	socketConfig.Emit = deps.Emit
	// A loaded policy never chooses a second task source; constructor affinity
	// checks bind this same source and observer through gate, engine and socket.
	socketConfig.TaskProbe = r.probe
	if policy.ReplicaV3Enabled {
		socketConfig.AllowReplicaV3 = true
	}
	r.socket, err = f.socket(socketConfig, engine, r.observer, policy.Catalog)
	if err != nil {
		return nil, err
	}
	if nilNativeDependency(r.socket) {
		return nil, fmt.Errorf("native socket unavailable")
	}
	if audited, ok := r.socket.(interface{ CheckAudit(context.Context) error }); ok {
		socketAudit.Store(&nativeSocketAuditHealth{check: audited.CheckAudit})
	}
	if err = r.socket.Start(ctx); err != nil {
		return nil, err
	}
	return r, nil
}
func waitNativeReleaseHealthy(ctx context.Context, gate nativeReleaseGate) error {
	// The health package caps MinHealthy at a minute and TTL at ten seconds.
	// This independent startup bound prevents waiting forever without binding.
	warm, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		status := gate.Status()
		if status.Fault != nil || status.Closing || status.Closed || status.PersistenceError != "" {
			return fmt.Errorf("native release health failed during startup")
		}
		if status.Ready {
			return nil
		}
		select {
		case <-warm.Done():
			return fmt.Errorf("native health warmup: %w", warm.Err())
		case <-ticker.C:
		}
	}
}

func (r *nativeReleaseRuntime) markUnclean(reason string) {
	if r.custody != nil {
		_ = r.custody.MarkUnclean(reason)
	}
}
func (r *nativeReleaseRuntime) Close(ctx context.Context) error {
	if r == nil || r.lock == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("native runtime close context required")
	}
	select {
	case r.lock <- struct{}{}:
		defer func() { <-r.lock }()
	case <-ctx.Done():
		return ctx.Err()
	}
	r.mu.Lock()
	r.closing = true
	r.mu.Unlock()
	// Preserve each failed stage for retry. Lower dependencies must not close
	// while an upper dependency still owns callbacks or live peer pins.
	for r.stage < 10 {
		if err := ctx.Err(); err != nil {
			r.markUnclean("native runtime shutdown deadline expired before owned resources joined")
			r.closeErrors = errors.Join(r.closeErrors, err)
			return r.closeErrors
		}
		var err error
		switch r.stage {
		case 0:
			if !nilNativeDependency(r.socket) {
				err = r.socket.Close(ctx)
				if err == nil {
					if audited, ok := r.socket.(interface{ CheckAudit(context.Context) error }); ok {
						// The socket has joined, so its terminal evidence fault is
						// final. Do not depend on a periodic health poll winning a
						// race with shutdown. Retain the unclean session marker but
						// continue joining/releasing the remaining owned resources.
						if auditErr := audited.CheckAudit(context.WithoutCancel(ctx)); auditErr != nil {
							r.markUnclean("native terminal evidence failed before shutdown")
							r.closeErrors = errors.Join(r.closeErrors, fmt.Errorf("native terminal evidence failed: %w", auditErr))
						}
					}
				}
			}
		case 1:
			if !nilNativeDependency(r.gate) {
				err = r.gate.Close(ctx)
			}
		case 2:
			if r.replicaProvider != nil {
				err = r.closeReplicaProvider(ctx, r.replicaProvider)
			}
		case 3:
			if r.originStore != nil {
				err = r.closeOriginStore(ctx, r.originStore)
			}
		case 4:
			if r.replicaStore != nil {
				err = r.closeReplicaStore(ctx, r.replicaStore)
			}
		case 5:
			if !nilNativeDependency(r.confinement) {
				err = r.confinement.Close()
			}
		case 6:
			if r.observerOwned && r.observer != nil {
				err = r.closeObserver(r.observer)
			}
		case 7:
			if !nilNativeDependency(r.probe) {
				err = r.probe.Close()
			}
		case 8:
			if r.custody != nil {
				err = r.custody.Close()
			}
		case 9:
			if r.authority != nil {
				err = r.authority.Close(ctx)
			}
		}
		if err != nil {
			r.markUnclean("native runtime shutdown dependency reported failure")
			r.closeErrors = errors.Join(r.closeErrors, err)
			// A health gate can finish joining yet report a permanent failure
			// to persist its terminal hold. That evidence error must remain
			// visible without retaining already-joined lower dependencies
			// forever. Fence Status.Closed alone does not prove its owner's
			// dependency goroutine joined; require the exact gate signal.
			joined := false
			if r.stage == 1 {
				if gate, ok := r.gate.(interface{ ShutdownJoined() bool }); ok {
					joined = gate.ShutdownJoined()
				}
			}
			if !joined {
				return r.closeErrors
			}
		}
		r.stage++
	}
	r.broker = nil // The existing sealer API cannot promise Go-heap key zeroization.
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return r.closeErrors
}
