package kintegrity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLifecycleShutdownJoinsCallback(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c := New(Config{Interval: time.Millisecond, OnAlert: func(string, map[string]string) { once.Do(func() { close(entered) }); <-release }})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Replace the baseline pointer, without mutating one a tick may be reading.
	c.mu.Lock()
	base := *c.base
	base.kallsymsHash = strings.Repeat("0", 64)
	c.base = &base
	c.mu.Unlock()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("callback not entered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	var wg sync.WaitGroup
	returned := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.Stop(); returned <- struct{}{} }()
	}
	select {
	case <-returned:
		t.Fatal("Stop returned during callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	before := c.Stats()
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start reopened checker")
	}
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if after := c.Stats(); after != before {
		t.Fatalf("work after shutdown: before=%+v after=%+v", before, after)
	}
}

func TestLifecycleConcurrentStartStop(t *testing.T) {
	c := New(Config{Interval: time.Hour})
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _ = c.Start(context.Background()); c.Stop() }()
	}
	close(start)
	wg.Wait()
	if c.running.Load() {
		t.Fatal("checker still running")
	}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start after Stop succeeded")
	}
}

func TestLifecycleParentCancelAndStopBeforeStart(t *testing.T) {
	c := New(Config{Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("checker did not exit")
	}
	c.Stop()
	other := New(Config{})
	other.Stop()
	if err := other.Start(context.Background()); err == nil {
		t.Fatal("Start after Stop succeeded")
	}
}

func TestLifecycleShutdownJoinsStartup(t *testing.T) {
	c := New(Config{Interval: time.Hour})
	c.mu.Lock()
	started := make(chan error, 1)
	go func() { started <- c.Start(context.Background()) }()
	deadline := time.Now().Add(time.Second)
	for {
		c.lifeMu.Lock()
		starting := c.started
		c.lifeMu.Unlock()
		if starting {
			break
		}
		if time.Now().After(deadline) {
			c.mu.Unlock()
			t.Fatal("Start did not begin")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := c.Shutdown(ctx)
	c.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	c.Stop()
	if c.running.Load() {
		t.Fatal("startup survived Stop")
	}
}
