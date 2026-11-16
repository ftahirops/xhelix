package identity

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/boundedline"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestReadSSHLogRecordRetainsPartialAndDrainsOversized(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", maxSSHLogRecordBytes+100)+"\nnext\n"), sshLogReaderBytes)
	line, complete, discarding, oversized, err := boundedline.Read(reader, nil, false, maxSSHLogRecordBytes)
	if err != nil || !complete || discarding || !oversized || line != nil {
		t.Fatalf("oversized result line=%q complete=%v discarding=%v oversized=%v err=%v", line, complete, discarding, oversized, err)
	}
	line, complete, discarding, oversized, err = boundedline.Read(reader, nil, false, maxSSHLogRecordBytes)
	if err != nil || !complete || discarding || oversized || string(line) != "next\n" {
		t.Fatalf("following result line=%q complete=%v discarding=%v oversized=%v err=%v", line, complete, discarding, oversized, err)
	}
}

func TestSSHTailerReadsAppendedRecordsAfterEOF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewSSHTailer(path, "test")
	out := make(chan model.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = s.Stop(context.Background())
	}()
	time.Sleep(100 * time.Millisecond)
	line := "Apr 30 16:02:00 host sshd[1234]: Accepted publickey for alice from 198.51.100.5 port 54321 ssh2\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-out:
		if event.Tags["user"] != "alice" || event.Tags["outcome"] != "success" {
			t.Fatalf("unexpected appended auth event: %+v", event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tailer did not read appended line after reaching EOF")
	}
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("owned work did not finish")
	}
}

func TestSSHTailerJoinsBlockedReaderAndRestarts(t *testing.T) {
	s := NewSSHTailer(filepath.Join(t.TempDir(), "source"), "test")
	for generation := 0; generation < 3; generation++ {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		opened := make(chan struct{})
		s.open = func(string) (*os.File, error) { close(opened); return r, nil }
		ctx, cancel := context.WithCancel(context.Background())
		out := make(chan model.Event)
		if err := s.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		waitDone(t, opened)
		if err := s.Start(ctx, out); err == nil {
			t.Fatal("overlapping Start succeeded")
		}
		if generation%2 == 0 {
			cancel()
			waitDone(t, s.life.done) // cancellation alone closes the blocked source
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
				defer stopCancel()
				if err := s.Stop(stopCtx); err != nil {
					t.Errorf("Stop: %v", err)
				}
			}()
		}
		wg.Wait()
		cancel()
		close(out) // successful Stop must prevent any future delivery
		if s.Health().Healthy {
			t.Fatal("stopped reader reports healthy")
		}
		if _, err := r.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("source not closed: %v", err)
		}
		_ = w.Close()
	}
}

func TestSSHTailerRejectsCancelledStart(t *testing.T) {
	s := NewSSHTailer(filepath.Join(t.TempDir(), "source"), "test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Start(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
