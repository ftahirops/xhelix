package pcap

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// TestCaptureHelperProcess is a test-owned subprocess, never tcpdump. It writes
// only a fixture in the test directory, and has no packet-capture capabilities.
func TestCaptureHelperProcess(t *testing.T) {
	mode := os.Getenv("XHELIX_PCAP_TEST_HELPER")
	if mode == "" {
		return
	}
	if path := os.Getenv("XHELIX_PCAP_TEST_PATH"); path != "" {
		if err := os.WriteFile(path, []byte("fake pcap"), 0600); err != nil {
			os.Exit(2)
		}
	}
	if mode == "exit" {
		os.Exit(0)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func fakeManager(t *testing.T, mode string) *Manager {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: t.TempDir(), tcpdump: "test-owned-helper", captures: make(map[string]*captureRun)}
	m.commandContext = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestCaptureHelperProcess$")
		cmd.Env = append(os.Environ(), "XHELIX_PCAP_TEST_HELPER="+mode)
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-w" {
				cmd.Env = append(cmd.Env, "XHELIX_PCAP_TEST_PATH="+args[i+1])
				break
			}
		}
		return cmd
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.Shutdown(ctx); err != nil {
			t.Errorf("helper shutdown: %v", err)
		}
	})
	return m
}

func TestLifecycleShutdownJoinsOnlyOwnedProcesses(t *testing.T) {
	m := fakeManager(t, "wait")
	other := fakeManager(t, "wait")
	rec, err := m.Start(context.Background(), "", "", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	external, err := other.Start(context.Background(), "", "", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	// A historical/imported record is not a manager-owned process. Shutdown
	// must neither cancel nor wait on it.
	foreignCanceled := false
	m.mu.Lock()
	m.captures["historical"] = &captureRun{rec: Capture{ID: "historical", Status: "stopped"}, cancel: func() { foreignCanceled = true }, doneCh: make(chan struct{})}
	run := m.captures[rec.ID]
	m.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.Shutdown(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if foreignCanceled {
		t.Fatal("shutdown canceled unowned record")
	}
	if run.cmd.ProcessState == nil {
		t.Fatal("owned process was not reaped")
	}
	select {
	case <-run.doneCh:
	default:
		t.Fatal("waiter not joined")
	}
	final, ok := m.Get(rec.ID)
	if !ok || final.Status != "stopped" || final.StoppedAt.IsZero() {
		t.Fatalf("final record: %+v %v", final, ok)
	}
	if _, err := m.Start(context.Background(), "", "", time.Minute, 1); err == nil {
		t.Fatal("Start accepted after shutdown")
	}
	if got, _ := other.Get(external.ID); got.Status != "running" {
		t.Fatalf("other manager affected: %+v", got)
	}
}

func TestLifecycleConcurrentStartShutdown(t *testing.T) {
	for iteration := 0; iteration < 10; iteration++ {
		m := fakeManager(t, "wait")
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = m.Start(context.Background(), "", "", time.Minute, 1)
				if err := m.Shutdown(context.Background()); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		for _, rec := range m.List() {
			if rec.Status == "running" {
				t.Fatalf("stranded capture: %+v", rec)
			}
		}
		m.mu.RLock()
		owned := len(m.owned)
		m.mu.RUnlock()
		if owned != 0 {
			t.Fatalf("owned processes remain: %d", owned)
		}
	}
}

func TestLifecycleShutdownTimeoutKeepsJoining(t *testing.T) {
	m := fakeManager(t, "wait")
	rec, err := m.Start(context.Background(), "", "", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministically delay the manager's completion after its process exits.
	m.workers.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := m.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, err := m.Start(context.Background(), "", "", time.Minute, 1); err == nil {
		t.Fatal("Start accepted after timed-out shutdown")
	}
	m.workers.Done()
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Get(rec.ID); got.Status != "stopped" {
		t.Fatalf("process did not finish after timeout: %+v", got)
	}
}

func TestLifecycleConcurrentDeleteShutdown(t *testing.T) {
	m := fakeManager(t, "wait")
	rec, err := m.Start(context.Background(), "", "", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := m.Delete(rec.ID); err != nil {
			t.Error(err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := m.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	if _, ok := m.Get(rec.ID); ok {
		t.Fatal("deleted capture remains")
	}
}

func TestLifecycleCanceledStartDoesNotSpawn(t *testing.T) {
	m := fakeManager(t, "wait")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Start(ctx, "", "", time.Minute, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start: %v", err)
	}
	if len(m.List()) != 0 {
		t.Fatal("canceled Start published a capture")
	}
}
