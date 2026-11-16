//go:build linux

package fim

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	baseline "github.com/xhelix/xhelix/pkg/fim"
	"github.com/xhelix/xhelix/pkg/model"
	"golang.org/x/sys/unix"
)

func TestInotifyLossAndKernelOverflowAreCounted(t *testing.T) {
	var callbackDrops uint64
	w := &inotifyWatcher{
		out:           make(chan model.Event),
		host:          "test",
		watches:       map[int]string{1: t.TempDir()},
		dirWatchedFor: map[string]map[string]bool{},
		onDrop:        func() { callbackDrops++ },
	}
	w.handle(1, unix.IN_CREATE, "new-file") // full event channel
	if w.DropCount() != 1 || callbackDrops != 1 {
		t.Fatalf("channel loss not counted: drops=%d callback=%d", w.DropCount(), callbackDrops)
	}
	overflow := make([]byte, inotifyHeaderLen)
	binary.NativeEndian.PutUint32(overflow[0:4], ^uint32(0))
	binary.NativeEndian.PutUint32(overflow[4:8], unix.IN_Q_OVERFLOW)
	w.decode(overflow)
	if w.DropCount() != 2 || callbackDrops != 2 {
		t.Fatalf("kernel queue overflow not counted: drops=%d callback=%d", w.DropCount(), callbackDrops)
	}
}

func awaitFIM(t *testing.T, out <-chan model.Event, path, reason string) model.Event {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-out:
			if ev.Tags["path"] == path && ev.Tags["reason"] == reason {
				if ev.Host != "integration" || ev.Tags["realtime"] != "true" {
					t.Fatalf("missing real-time metadata: %+v", ev)
				}
				return ev
			}
		case <-timer.C:
			t.Fatalf("no %s event for %s", reason, path)
		}
	}
}

func writeFIM(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("test content"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestInotifyIntegrationOperations(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "existing", "nested")
	if err := os.MkdirAll(oldDir, 0700); err != nil {
		t.Fatal(err)
	}
	out := make(chan model.Event, 256)
	w, watched, err := newInotify([]string{root}, out, "integration")
	if err != nil {
		t.Fatal(err)
	}
	if len(watched) != 3 {
		t.Fatalf("watched %v; want root and two subdirectories", watched)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	path := filepath.Join(oldDir, "file")
	writeFIM(t, path)
	if ev := awaitFIM(t, out, path, "create"); ev.Tags["create"] != "true" {
		t.Fatal("create tag missing")
	}
	awaitFIM(t, out, path, "write")
	writeFIM(t, path)
	if ev := awaitFIM(t, out, path, "write"); ev.Tags["write"] != "true" {
		t.Fatal("write tag missing")
	}
	renamed := filepath.Join(oldDir, "renamed")
	if err := os.Rename(path, renamed); err != nil {
		t.Fatal(err)
	}
	if ev := awaitFIM(t, out, path, "moved_from"); ev.Tags["delete"] != "true" {
		t.Fatal("rename source tag missing")
	}
	if ev := awaitFIM(t, out, renamed, "moved_to"); ev.Tags["create"] != "true" {
		t.Fatal("rename destination tag missing")
	}
	if err := os.Remove(renamed); err != nil {
		t.Fatal(err)
	}
	if ev := awaitFIM(t, out, renamed, "delete"); ev.Tags["delete"] != "true" {
		t.Fatal("delete tag missing")
	}

	// Waiting for mkdir's event also waits for recursive watch installation.
	fresh := filepath.Join(root, "fresh")
	if err := os.Mkdir(fresh, 0700); err != nil {
		t.Fatal(err)
	}
	awaitFIM(t, out, fresh, "create")
	writeFIM(t, filepath.Join(fresh, "child"))
	awaitFIM(t, out, filepath.Join(fresh, "child"), "write")

	// A populated directory moved into scope needs recursive watches too.
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	imported := filepath.Join(root, "imported")
	if err := os.Rename(outside, imported); err != nil {
		t.Fatal(err)
	}
	awaitFIM(t, out, imported, "moved_to")
	writeFIM(t, filepath.Join(imported, "nested", "file"))
	awaitFIM(t, out, filepath.Join(imported, "nested", "file"), "write")

	// Existing watch descriptors survive a directory rename; their paths
	// must follow the rename rather than reporting the old directory.
	moved := filepath.Join(root, "moved")
	if err := os.Rename(imported, moved); err != nil {
		t.Fatal(err)
	}
	awaitFIM(t, out, moved, "moved_to")
	writeFIM(t, filepath.Join(moved, "nested", "file"))
	awaitFIM(t, out, filepath.Join(moved, "nested", "file"), "write")
}

func TestInotifyIntegrationLeafReplacement(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "watched")
	writeFIM(t, path)
	out := make(chan model.Event, 64)
	w, _, err := newInotify([]string{path}, out, "integration")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	replacement := filepath.Join(root, "replacement")
	writeFIM(t, replacement)
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	awaitFIM(t, out, path, "moved_to")
	writeFIM(t, path)
	awaitFIM(t, out, path, "write")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	awaitFIM(t, out, path, "delete")
	writeFIM(t, path)
	awaitFIM(t, out, path, "create")
	awaitFIM(t, out, path, "write")
	select {
	case ev := <-out:
		t.Fatalf("unexpected event (leaf filtering): %+v", ev)
	default:
	}
}

func TestSensorIntegrationConcurrentStop(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 64; i++ {
		writeFIM(t, filepath.Join(root, strings.Repeat("x", i+1)))
	}
	s := NewSensor(filepath.Join(t.TempDir(), "baseline.db"), []string{root}, "integration", time.Millisecond)
	for cycle := 0; cycle < 5; cycle++ {
		ctx, cancel := context.WithCancel(context.Background())
		// An unconsumed channel exercises cancellation of pending sends.
		if err := s.Start(ctx, make(chan model.Event)); err != nil {
			t.Fatal(err)
		}
		if err := s.Start(ctx, nil); err == nil {
			t.Fatal("duplicate Start succeeded")
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					_ = s.Health()
				}
				stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer stopCancel()
				if err := s.Stop(stopCtx); err != nil {
					t.Error(err)
				}
			}()
		}
		cancel()
		wg.Wait()
		select {
		case <-s.shutdown.done:
		default:
			t.Fatal("Stop returned before all workers joined")
		}
		if h := s.Health(); h.Healthy || !strings.HasPrefix(h.Reason, "stopped") {
			t.Fatalf("health after stop: %+v", h)
		}
		if _, err := s.baseline.Verify(context.Background(), nil); err == nil {
			t.Fatal("database still open after Stop")
		}
	}
}

func TestSensorIntegrationPeriodicRemoval(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file")
	writeFIM(t, path)
	b, err := baseline.Open(filepath.Join(t.TempDir(), "baseline.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Build(context.Background(), []string{root}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	out := make(chan model.Event, 8)
	s := NewSensor("", []string{root}, "integration", time.Hour)
	s.baseline, s.out = b, out
	s.verify(context.Background())
	select {
	case ev := <-out:
		if ev.Tags["reason"] != "removed" || ev.Tags["delete"] != "true" || ev.Tags["write"] != "" {
			t.Fatalf("incorrect deletion tags: %+v", ev.Tags)
		}
	default:
		t.Fatal("no periodic deletion event")
	}
}

func waitFIMHealth(t *testing.T, s *Sensor, prefix string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.HasPrefix(s.Health().Reason, prefix) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("health never reached %q: %+v", prefix, s.Health())
}

func TestSensorIntegrationStopBlockedVerify(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file")
	writeFIM(t, path)
	s := NewSensor(filepath.Join(t.TempDir(), "baseline.db"), []string{root}, "integration", time.Millisecond)
	if err := s.Start(context.Background(), make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	waitFIMHealth(t, s, "verify ok, 0 drifts")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	waitFIMHealth(t, s, "verify ok, 1 drifts")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSensorIntegrationStopDeadlineKeepsDatabaseOpen(t *testing.T) {
	s := NewSensor(filepath.Join(t.TempDir(), "baseline.db"), []string{t.TempDir()}, "integration", time.Hour)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Start(parent, make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	waitFIMHealth(t, s, "baseline 0 entries")
	// Hold a worker at its final cleanup step to deterministically verify
	// the database lifetime and Stop deadline without relying on disk speed.
	release := make(chan struct{})
	s.workers.Add(1)
	go func() { defer s.workers.Done(); <-release }()
	t.Cleanup(func() { close(release); _ = s.Stop(context.Background()) })
	ctx, stopCancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stopCancel()
	if err := s.Stop(ctx); err != context.DeadlineExceeded {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := s.baseline.Verify(context.Background(), nil); err != nil {
		t.Fatalf("database closed before worker exit: %v", err)
	}
	if err := s.Start(context.Background(), nil); err == nil {
		t.Fatal("restart allowed during shutdown")
	}
}

func TestSensorIntegrationParentCancellation(t *testing.T) {
	s := NewSensor(filepath.Join(t.TempDir(), "baseline.db"), []string{t.TempDir()}, "integration", time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx, make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-s.shutdown.done:
	case <-time.After(3 * time.Second):
		t.Fatal("parent cancellation did not join sensor")
	}
	if _, err := s.baseline.Verify(context.Background(), nil); err == nil {
		t.Fatal("database left open")
	}
}
