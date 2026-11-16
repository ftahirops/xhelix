//go:build linux

package secretrelease

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/releasehealth"
)

func TestNativeGateShutdownJoinedDistinguishesTerminalPersistenceError(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	if f.gate.ShutdownJoined() {
		t.Fatal("unstarted gate claimed completed shutdown")
	}
	// Replace only the test fence's source/sink to deterministically reproduce
	// the shutdown race: a health fault exists, then terminal audit handling
	// marks the real authority store unclean before its fault sink runs. The
	// actual NativeGate still owns/joins its real native-control dependency.
	if err := f.gate.fence.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	health := f.cfg.Health
	health.NodeID, health.BootID = f.cfg.NodeID, f.cfg.BootID
	fence, err := releasehealth.New(health, []releasehealth.Source{{Name: "fixture_terminal_audit", Check: func(context.Context) error { return errors.New("fixture terminal audit failed") }}}, func(fault releasehealth.Fault) error {
		dep := f.gate.dependency.Load()
		if dep == nil {
			return errors.New("missing actual dependency")
		}
		_ = dep.MarkUnclean("fixture terminal audit failure before health persistence")
		return f.gate.recordFault(fault)
	})
	if err != nil {
		t.Fatal(err)
	}
	f.gate.fence = fence
	if err = f.gate.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	nativeWait(t, func() bool { return f.gate.ShutdownJoined() })
	status := f.gate.Status()
	if !status.Closed || status.Fault == nil || status.PersistenceError == "" || status.FaultRecorded {
		t.Fatalf("fixture did not reach joined terminal persistence error: %+v", status)
	}
	if f.store.Status().Dependencies != 0 {
		t.Fatal("join projection preceded health dependency release")
	}
	for i := 0; i < 2; i++ {
		if err = f.gate.Close(context.Background()); err == nil || !strings.Contains(err.Error(), "persistence failed") {
			t.Fatalf("terminal persistence error disappeared: %v", err)
		}
		if !f.gate.ShutdownJoined() {
			t.Fatal("terminal error erased completed join")
		}
	}
}

func TestNativeGateShutdownJoinedDeniesTimedOutActiveCallback(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	startNative(t, f.gate)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	result := make(chan error, 1)
	go func() {
		result <- f.gate.WithAllowedRelease(context.Background(), f.id, f.signed.Grant, func(ctx context.Context) error { close(entered); <-release; return ctx.Err() })
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("actual guarded callback never entered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := f.gate.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("active callback did not retain timed-out gate: %v", err)
	}
	if f.gate.ShutdownJoined() {
		t.Fatal("timed-out active callback claimed joined shutdown")
	}
	if f.store.Status().Dependencies != 1 {
		t.Fatal("unjoined gate discarded actual dependency custody")
	}
	once.Do(func() { close(release) })
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("callback missed shutdown cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("released callback did not join")
	}
	if err := f.gate.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.gate.ShutdownJoined() || f.store.Status().Dependencies != 0 {
		t.Fatal("actual completion was not published after callback/dependency joined")
	}
	var absent *NativeGate
	if absent.ShutdownJoined() {
		t.Fatal("nil gate claimed completion")
	}
	if (&NativeGate{}).ShutdownJoined() {
		t.Fatal("uninitialized gate claimed completion")
	}
}
