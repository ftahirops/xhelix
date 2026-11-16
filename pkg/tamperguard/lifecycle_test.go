package tamperguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLifecycleShutdownJoinsCallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-binary")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	g := New(Config{BinaryPath: path, Interval: time.Millisecond, OnAnomaly: func(string, map[string]string) { close(entered); <-release }})
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	modified := st.ModTime().Add(time.Hour)
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback not entered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := g.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	var wg sync.WaitGroup
	returned := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); g.Stop(); returned <- struct{}{} }()
	}
	select {
	case <-returned:
		t.Fatal("Stop returned during callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	before := g.Stats()
	if err := g.Start(context.Background()); err == nil {
		t.Fatal("Start reopened guard")
	}
	if err := g.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if after := g.Stats(); after != before {
		t.Fatalf("work after shutdown: before=%+v after=%+v", before, after)
	}
}

func TestLifecycleConcurrentStartStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-binary")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	for iteration := 0; iteration < 20; iteration++ {
		g := New(Config{BinaryPath: path, Interval: time.Millisecond})
		var wg sync.WaitGroup
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = g.Start(context.Background()); g.Stop() }()
		}
		wg.Wait()
		if g.running.Load() {
			t.Fatal("guard still running")
		}
		if err := g.Start(context.Background()); err == nil {
			t.Fatal("Start after Stop succeeded")
		}
	}
}

func TestLifecycleFailedStartAndStopBeforeStart(t *testing.T) {
	g := New(Config{BinaryPath: filepath.Join(t.TempDir(), "missing")})
	if err := g.Start(context.Background()); err == nil {
		t.Fatal("missing baseline succeeded")
	}
	if err := g.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	other := New(Config{})
	other.Stop()
	if err := other.Start(context.Background()); err == nil {
		t.Fatal("Start after Stop succeeded")
	}
}

func TestLifecycleShutdownJoinsStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-binary")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	g := New(Config{BinaryPath: path, Interval: time.Hour})
	// Baseline publication needs mu. Holding it keeps startup in progress while
	// Shutdown uses the independent lifecycle mutex to cancel and bound its wait.
	g.mu.Lock()
	started := make(chan error, 1)
	go func() { started <- g.Start(context.Background()) }()
	deadline := time.Now().Add(time.Second)
	for {
		g.lifeMu.Lock()
		starting := g.started
		g.lifeMu.Unlock()
		if starting {
			break
		}
		if time.Now().After(deadline) {
			g.mu.Unlock()
			t.Fatal("Start did not begin")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := g.Shutdown(ctx)
	g.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	g.Stop()
	if g.running.Load() {
		t.Fatal("startup survived Stop")
	}
}
