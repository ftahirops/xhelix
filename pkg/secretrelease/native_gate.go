package secretrelease

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type NativeGateConfig struct {
	MeasuredConfinement                  *AppArmorConfinement                                                                                             `json:"-" yaml:"-"`
	ReplicaProvider                      *NativeReplicaProvider                                                                                           `json:"-" yaml:"-"`
	WithReplicaIncidentAdmission         func(context.Context, workloadidentity.ObservedReplicaProcess, NativeGrantV3, func(context.Context) error) error `json:"-" yaml:"-"`
	NodeID, BootID, Controller, Instance string
	Health                               releasehealth.Config
	ExtraSources                         []releasehealth.Source `json:"-" yaml:"-"`
}

// NativeGate composes durable ownership/holds, latched required-source health
// and a separately mandatory confinement implementation. Construction neither
// proves that confinement nor activates a daemon, BPF program or socket.
type NativeGate struct {
	cfg              NativeGateConfig
	store            *nativecontrol.Store
	workloads        *workloadidentity.Registry
	observer         *PeerObserver
	probe            taskprobe.Source
	fence            *releasehealth.Fence
	authority        *AuthorityGate
	dependency       atomic.Pointer[nativecontrol.Dependency]
	mu               sync.Mutex
	started, stopped bool
	done             chan struct{}
	doneOnce         sync.Once
}
type healthGate struct {
	fence       *releasehealth.Fence
	confinement Gate
}

func (g *healthGate) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, grant Grant, action func(context.Context) error) error {
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("health_admission")
	}
	return g.fence.WithHealthy(ctx, func(healthy context.Context) error {
		if audit := nativeAuditFrom(healthy); audit != nil {
			audit.stage("confinement_admission")
		}
		return g.confinement.WithAllowedRelease(healthy, id, grant, func(confined context.Context) error {
			if confined == nil {
				return fmt.Errorf("confinement admission context required")
			}
			combined, cancel := intersectAdmission(healthy, confined)
			defer cancel()
			combined = propagateMeasuredAdmission(combined, confined)
			if err := combined.Err(); err != nil {
				return err
			}
			return action(combined)
		})
	})
}
func sameProbe(a, b taskprobe.Source) bool {
	if a == nil || b == nil {
		return false
	}
	av, bv := reflect.ValueOf(a), reflect.ValueOf(b)
	return av.Kind() == reflect.Pointer && bv.Kind() == reflect.Pointer && !av.IsNil() && !bv.IsNil() && av.Type() == bv.Type() && av.Pointer() == bv.Pointer()
}
func NewNativeGate(cfg NativeGateConfig, store *nativecontrol.Store, workloads *workloadidentity.Registry, observer *PeerObserver, probe taskprobe.Source, confinement Gate) (*NativeGate, error) {
	if !bounded(cfg.NodeID, 128) || !validBoot(cfg.BootID) || store == nil || workloads == nil || observer == nil || !sameProbe(probe, probe) || !gateAvailable(confinement) {
		return nil, fmt.Errorf("explicit native authority, identity, peer, kernel source and confinement dependencies required")
	}
	if cfg.MeasuredConfinement != nil {
		if cfg.MeasuredConfinement.cfg.NodeID != cfg.NodeID || cfg.MeasuredConfinement.cfg.BootID != cfg.BootID {
			return nil, fmt.Errorf("measured confinement node/boot differs from native authority")
		}
		if len(cfg.MeasuredConfinement.cfg.RoleFloors) > 0 && !sameProbe(cfg.MeasuredConfinement.cfg.TaskProbe, probe) {
			return nil, fmt.Errorf("measured confinement kernel source differs from native task source")
		}
		provider, ok := confinement.(interface{ MeasuredConfinementProvider() *AppArmorConfinement })
		if !ok || provider.MeasuredConfinementProvider() != cfg.MeasuredConfinement {
			return nil, fmt.Errorf("measured native confinement dependency differs from release guard")
		}
		if err := cfg.MeasuredConfinement.Check(); err != nil {
			return nil, err
		}
	}
	if cfg.ReplicaProvider != nil {
		if cfg.WithReplicaIncidentAdmission == nil {
			return nil, fmt.Errorf("typed replica incident admission required")
		}
		if err := cfg.ReplicaProvider.validateAffinity(workloads, observer, probe, cfg.MeasuredConfinement, cfg.NodeID, cfg.BootID); err != nil {
			return nil, err
		}
	}
	node, boot := store.Identity()
	if node != cfg.NodeID || boot != cfg.BootID {
		return nil, fmt.Errorf("native authority target/boot mismatch")
	}
	identity := workloads.NativeHealth()
	peerBoot, peerReady := observer.NativeHealth()
	if !identity.Ready || identity.NodeID != cfg.NodeID || identity.BootID != cfg.BootID || !peerReady || peerBoot != cfg.BootID || probe.BootID() != cfg.BootID {
		return nil, fmt.Errorf("native health dependency identity/boot unavailable")
	}
	if err := probe.Check(); err != nil {
		return nil, err
	}
	if cfg.Health.NodeID != "" && cfg.Health.NodeID != cfg.NodeID || cfg.Health.BootID != "" && cfg.Health.BootID != cfg.BootID {
		return nil, fmt.Errorf("native health target differs from authority")
	}
	cfg.Health.NodeID, cfg.Health.BootID = cfg.NodeID, cfg.BootID
	g := &NativeGate{cfg: cfg, store: store, workloads: workloads, observer: observer, probe: probe, done: make(chan struct{})}
	sources := []releasehealth.Source{
		{Name: "task_probe", Check: func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if probe.BootID() != cfg.BootID {
				return fmt.Errorf("kernel source boot changed")
			}
			return probe.Check()
		}},
		{Name: "workload_identity", Check: func(context.Context) error {
			h := workloads.NativeHealth()
			if !h.Ready || h.NodeID != cfg.NodeID || h.BootID != cfg.BootID {
				return fmt.Errorf("native identity readiness unavailable")
			}
			return nil
		}},
		{Name: "peer_boundary", Check: func(context.Context) error {
			boot, ready := observer.NativeHealth()
			if !ready || boot != cfg.BootID {
				return fmt.Errorf("live peer boundary unavailable")
			}
			return nil
		}},
		{Name: "authority_state", Check: func(context.Context) error {
			h := store.Status()
			if h.Revision == 0 || h.Closing || h.Closed || h.Error != "" {
				return fmt.Errorf("durable native authority unavailable")
			}
			return nil
		}},
	}
	if cfg.ReplicaProvider != nil {
		sources = append(sources, releasehealth.Source{Name: "replica_native_provider", Check: cfg.ReplicaProvider.Check})
	}
	sources = append(sources, cfg.ExtraSources...)
	fence, err := releasehealth.New(cfg.Health, sources, g.recordFault)
	if err != nil {
		return nil, err
	}
	g.fence = fence
	g.authority, err = NewAuthorityGate(store, cfg.Controller, cfg.Instance, &healthGate{fence: fence, confinement: confinement})
	if err != nil {
		return nil, err
	}
	return g, nil
}
func (g *NativeGate) recordFault(fault releasehealth.Fault) error {
	dep := g.dependency.Load()
	if dep == nil {
		return fmt.Errorf("native health dependency custody absent")
	}
	reason := fmt.Sprintf("native health source %s failed (%s), boot=%s, boot_ns=%d", fault.Source, fault.Code, g.cfg.BootID, fault.BootNS)
	_, err := g.store.OpenHold(nativecontrol.Scope{Kind: "host"}, "native.health", reason, "native.health:"+fault.ID)
	if err != nil {
		_ = dep.MarkUnclean("native health restriction could not be durably recorded")
	}
	return err
}
func (g *NativeGate) Start(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("native gate start context required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started || g.stopped {
		return fmt.Errorf("native gate is single-use")
	}
	g.started = true
	dep, err := g.store.RegisterDependency("native.release.health")
	if err != nil {
		_ = g.fence.Close(context.Background())
		g.doneOnce.Do(func() { close(g.done) })
		return err
	}
	g.dependency.Store(dep)
	combined, cancel := intersectAdmission(ctx, dep.Context())
	err = g.fence.Start(combined)
	if !g.fence.Status().Started {
		cancel()
		_ = dep.Close()
		g.doneOnce.Do(func() { close(g.done) })
		return err
	}
	go func() {
		<-g.fence.Done()
		status := g.fence.Status()
		if status.Fault != nil && !status.FaultRecorded {
			_ = dep.MarkUnclean("native health fault persistence did not complete successfully")
		}
		cancel()
		_ = dep.Close()
		g.doneOnce.Do(func() { close(g.done) })
	}()
	return err
}
func (g *NativeGate) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, grant Grant, action func(context.Context) error) error {
	if g == nil || g.authority == nil || action == nil {
		return fmt.Errorf("native gate unavailable")
	}
	return g.authority.WithAllowedRelease(ctx, id, grant, func(admitted context.Context) error {
		if grant.Version == 2 {
			if g.cfg.MeasuredConfinement == nil {
				return fmt.Errorf("measured confinement unavailable at final native admission")
			}
			if audit := nativeAuditFrom(admitted); audit != nil {
				audit.stage("measured_admission_marker")
			}
			if err := g.cfg.MeasuredConfinement.takeMeasuredAdmission(admitted, id, grant); err != nil {
				return err
			}
		}
		return action(admitted)
	})
}
func (g *NativeGate) Status() releasehealth.Status { return g.fence.Status() }
func (g *NativeGate) Done() <-chan struct{}        { return g.done }

// ShutdownJoined reports completion of both fence work and the gate's owned
// native-control dependency. A terminal persistence error can coexist with a
// completed join; Status().Closed alone does not prove dependency release.
// This projection grants no release/recovery authority and never waits.
func (g *NativeGate) ShutdownJoined() bool {
	if g == nil || g.done == nil {
		return false
	}
	select {
	case <-g.done:
		return true
	default:
		return false
	}
}

func (g *NativeGate) Close(ctx context.Context) error {
	if g == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("native gate close context required")
	}
	if g.fence == nil {
		return nil
	}
	g.mu.Lock()
	g.stopped = true
	notStarted := !g.started
	g.mu.Unlock()
	err := g.fence.Close(ctx)
	if notStarted {
		g.doneOnce.Do(func() { close(g.done) })
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-g.done:
		return err
	}
}
