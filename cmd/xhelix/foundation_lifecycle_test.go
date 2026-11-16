package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
	"github.com/xhelix/xhelix/pkg/incidentgraph"
	"github.com/xhelix/xhelix/pkg/longwindow"
	"github.com/xhelix/xhelix/pkg/source"
)

func TestFoundationStopJoinsBeforeClosingStores(t *testing.T) {
	st, err := source.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lw, err := longwindow.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lw.Close() })
	is, err := incidentgraph.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = is.Close() })
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	ctx, cancel := context.WithCancel(parent)
	fc := &foundationContext{
		background: lifecycle.NewGroup(ctx), cancel: cancel,
		SourceStore: st, LongWindow: lw, IncidentStore: is,
	}
	workerResult := make(chan error, 1)
	fc.background.Go("final-store-write", func(ctx context.Context) {
		<-ctx.Done()
		// A cancellation handler still owns its dependencies until it exits.
		if _, err := st.Count(context.Background()); err != nil {
			workerResult <- err
			return
		}
		workerResult <- lw.Record(time.Now(), "group", "tag", "value")
	})
	var callers sync.WaitGroup
	for i := 0; i < 8; i++ {
		callers.Add(1)
		go func() { defer callers.Done(); fc.Stop() }()
	}
	callers.Wait()
	if err := <-workerResult; err != nil {
		t.Fatalf("worker used a closed store: %v", err)
	}
	if parent.Err() != nil {
		t.Fatal("foundation Stop canceled parent")
	}
	if _, err := st.Count(context.Background()); err == nil {
		t.Fatal("source store remains open")
	}
	if err := lw.Record(time.Now(), "group", "tag", "value"); err == nil {
		t.Fatal("long-window store remains open")
	}
	if _, err := is.LoadOpen(); err == nil {
		t.Fatal("incident store remains open")
	}
	if fc.background.Go("late", func(context.Context) {}) {
		t.Fatal("foundation still accepts work")
	}
}

func TestFoundationStopPartialInitialization(t *testing.T) {
	var nilFoundation *foundationContext
	nilFoundation.Stop()
	fc := &foundationContext{}
	fc.Stop()
	fc.Stop()
}

func TestFoundationConstructorUnavailableStores(t *testing.T) {
	// A regular file cannot contain databases or keys. Best-effort failures
	// must still produce a stoppable foundation with its in-memory workers.
	stateDir := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(stateDir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	fc, err := newFoundationContext(parent, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Stop()
	if fc.SourceStore != nil || fc.ColdStore != nil || fc.LongWindow != nil {
		t.Fatal("unexpected persistent stores")
	}
	fc.Stop()
	if parent.Err() != nil {
		t.Fatal("Stop canceled constructor parent")
	}
	if fc.background.Go("late", func(context.Context) {}) {
		t.Fatal("constructor workers were not stopped")
	}
}
