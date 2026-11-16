package baseline

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStoreStopDrainsAndJoins(t *testing.T) {
	s, err := NewStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	w := newWindow("test", time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC))
	windows := make([]*Window, 100)
	for i := range windows {
		windows[i] = w
	}
	s.Push(windows)
	s.Start(context.Background())
	s.Start(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.Stop() }()
	}
	wg.Wait()
	st := s.Stats()
	if st.Written != 100 || st.Dropped != 0 || st.WriteErr != 0 || st.OpenFile != "" || len(s.in) != 0 {
		t.Fatalf("Stop did not drain and close: %+v, queued %d", st, len(s.in))
	}
	select {
	case <-s.done:
	default:
		t.Fatal("Stop did not join worker")
	}
	s.Push([]*Window{w})
	s.Start(context.Background())
	if st := s.Stats(); st.Dropped != 1 || st.Written != 100 {
		t.Fatalf("stopped store accepted asynchronous work: %+v", st)
	}
	// Existing shutdown paths may write synchronously after context cancellation.
	s.WriteSync([]*Window{w})
	s.Stop()
	if st := s.Stats(); st.Written != 101 || st.OpenFile != "" {
		t.Fatalf("post-stop synchronous compatibility: %+v", st)
	}
}

func TestStoreCancelSealsAdmission(t *testing.T) {
	s, err := NewStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx)
	w := newWindow("test", time.Now().UTC())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.Push([]*Window{w})
			}
		}()
	}
	cancel()
	wg.Wait()
	s.Wait()
	s.Stop()
	st := s.Stats()
	if st.Written+st.Dropped != 800 || st.WriteErr != 0 || st.OpenFile != "" || len(s.in) != 0 {
		t.Fatalf("cancel lost accepted work: %+v", st)
	}
}

func TestStoreStopBeforeStartDrains(t *testing.T) {
	s, err := NewStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	s.Push([]*Window{newWindow("test", time.Now().UTC())})
	s.Stop()
	s.Stop()
	s.Start(context.Background())
	if st := s.Stats(); st.Written != 1 || st.OpenFile != "" {
		t.Fatalf("unstarted Stop: %+v", st)
	}
}

func TestStoreRootCancelThenStopWriteSyncStop(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Queue before Start so cancellation must drain accepted work regardless of
	// whether the loop ever selects the input channel before noticing ctx.Done.
	w := newWindow("accepted", time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC))
	s.Push([]*Window{w})
	cancel()
	s.Start(ctx)
	s.Stop()
	s.Push([]*Window{newWindow("dropped", w.Hour)})
	s.WriteSync([]*Window{newWindow("final", w.Hour)})
	s.Stop()
	if st := s.Stats(); st.Written != 2 || st.Dropped != 1 || st.WriteErr != 0 || st.OpenFile != "" {
		t.Fatalf("Stop/WriteSync/Stop: %+v", st)
	}
	body, err := os.ReadFile(filepath.Join(dir, "2026-05-04.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want exactly accepted and final records: %s", body)
	}
	for i, want := range []string{"accepted", "final"} {
		var got Window
		if err := json.Unmarshal([]byte(lines[i]), &got); err != nil || got.Binary != want {
			t.Fatalf("record %d: %+v, %v", i, got, err)
		}
	}
}
