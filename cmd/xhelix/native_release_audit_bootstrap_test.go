//go:build linux

package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type bootstrapAuditedSocket struct {
	*bootstrapSocket
	fault atomic.Bool
	check func(context.Context) error
}

func (s *bootstrapAuditedSocket) CheckAudit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.fault.Load() {
		return errors.New("fixture terminal journal unavailable")
	}
	return nil
}

func (s *bootstrapAuditedSocket) Start(ctx context.Context) error {
	// The real checker must already be published when listening starts.
	s.fault.Store(true)
	if s.check(ctx) == nil {
		return errors.New("listener started before terminal evidence health publication")
	}
	s.fault.Store(false)
	return s.bootstrapSocket.Start(ctx)
}

func TestNativeBootstrapPublishesTerminalHealthBeforeListening(t *testing.T) {
	f := newBootstrapFixture(t)
	socket := &bootstrapAuditedSocket{bootstrapSocket: f.socket}
	oldGate := f.factory.gate
	var checks sync.WaitGroup
	f.factory.gate = func(cfg secretrelease.NativeGateConfig, store *nativecontrol.Store, registry *workloadidentity.Registry, observer *secretrelease.PeerObserver, probe taskprobe.Source, confinement secretrelease.Gate) (nativeReleaseGate, error) {
		for _, source := range cfg.ExtraSources {
			if source.Name == "native_terminal_evidence" {
				socket.check = source.Check
			}
		}
		if socket.check == nil {
			t.Fatal("terminal audit source absent from actual gate assembly")
		}
		return oldGate(cfg, store, registry, observer, probe, confinement)
	}
	emitted := 0
	f.deps.Emit = func(model.Alert) { emitted++ }
	f.factory.socket = func(cfg secretrelease.SocketConfig, _ *secretrelease.Engine, _ *secretrelease.PeerObserver, _ *secretrelease.Catalog) (nativeReleaseSocket, error) {
		if cfg.Emit == nil {
			t.Fatal("terminal audit emitter not passed to socket")
		}
		cfg.Emit(model.Alert{})
		// Source polling may overlap publication without racing r.socket.
		checks.Add(1)
		go func() {
			defer checks.Done()
			for i := 0; i < 1000; i++ {
				_ = socket.check(context.Background())
			}
		}()
		return socket, nil
	}
	runtime, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	checks.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	if emitted != 1 {
		t.Fatal("socket did not receive the daemon emitter")
	}
	socket.fault.Store(true)
	if socket.check(context.Background()) == nil {
		t.Fatal("terminal persistence failure was hidden from native health")
	}
	socket.fault.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(socket.check(ctx), context.Canceled) {
		t.Fatal("terminal health ignored source cancellation")
	}
}

func TestNativeBootstrapAuditFaultKeepsUncleanSessionWithoutHealthPoll(t *testing.T) {
	f := newBootstrapFixture(t)
	socket := &bootstrapAuditedSocket{bootstrapSocket: f.socket, check: func(context.Context) error { return errors.New("fixture start publication check") }}
	f.factory.socket = func(secretrelease.SocketConfig, *secretrelease.Engine, *secretrelease.PeerObserver, *secretrelease.Catalog) (nativeReleaseSocket, error) {
		return socket, nil
	}
	runtime, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	// The fixture gate never polls after startup. A shutdown immediately after
	// evidence failure must still preserve the store's unclean-session marker.
	socket.fault.Store(true)
	if err = runtime.Close(context.Background()); err == nil {
		t.Fatal("audit failure disappeared during clean shutdown")
	}
	if !runtime.Status().Closed || !runtime.Status().Authority.Closed || !socket.Stats().Stopped {
		t.Fatal("audit fault prevented joined dependency teardown")
	}
	if err = runtime.Close(context.Background()); err == nil {
		t.Fatal("repeated close forgot the evidence failure")
	}
	reopened, err := nativecontrol.Open(f.policy.Authority)
	if err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("lost evidence allowed a clean same-boot authority restart")
	}
}

func TestNativeBootstrapJoinedGateEvidenceErrorStillJoinsLowerDependencies(t *testing.T) {
	f := newBootstrapFixture(t)
	runtime, err := openNativeReleaseRuntimeWithFactory(context.Background(), f.policy, f.deps, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	terminal := errors.New("fixture health hold persistence failed after join")
	f.gate.mu.Lock()
	f.gate.closeError, f.gate.joinedCloseError = terminal, true
	f.gate.mu.Unlock()
	if err = runtime.Close(context.Background()); !errors.Is(err, terminal) {
		t.Fatalf("joined gate evidence error disappeared: %v", err)
	}
	if !runtime.Status().Closed || !runtime.Status().Authority.Closed {
		t.Fatal("terminal gate error retained already-joined runtime custody")
	}
	reopened, err := nativecontrol.Open(f.policy.Authority)
	if err == nil {
		_ = reopened.Close(context.Background())
		t.Fatal("terminal gate evidence failure allowed a clean authority restart")
	}
}
