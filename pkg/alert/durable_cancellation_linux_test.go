//go:build linux

package alert

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestDurableJournalWaitersCancelWithoutReplacingBlockedOwner(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }); _ = j.Close() })
	originalSync := j.syncDir
	j.syncDir = func(path string) error {
		close(entered)
		<-release
		return originalSync(path)
	}
	id, a := durableAlert("blocked-owned-directory-sync")
	done := make(chan error, 1)
	go func() {
		accepted, err := j.Accept(context.Background(), id, a)
		if err == nil && !accepted {
			err = errors.New("owned first write was not accepted")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("journal did not reach owned directory sync")
	}
	secondID, b := durableAlert("canceled-queued-write")
	for _, operation := range []string{"accept", "recent", "check"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "accept":
					_, err = j.Accept(ctx, secondID, b)
				case "recent":
					_, err = j.Recent(ctx, 10)
				case "check":
					err = j.Check(ctx)
				}
				result <- err
			}()
			select {
			case err := <-result:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("queued operation ignored its deadline: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("journal mutex wait outlived canceled caller")
			}
		})
	}
	select {
	case <-done:
		t.Fatal("timed-out waiters abandoned the blocked filesystem owner")
	default:
	}
	once.Do(func() { close(release) })
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("released filesystem owner did not join")
	}
	rows, err := j.Recent(context.Background(), 10)
	if err != nil || len(rows) != 1 || rows[0].ID != id {
		t.Fatalf("canceled waiter changed durable evidence: %+v, %v", rows, err)
	}
	if err := j.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDurableJournalRejectsCanceledAndMissingContexts(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	id, a := durableAlert("already-canceled")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := j.Accept(ctx, id, a); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := j.Recent(ctx, 10); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := j.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := j.Accept(nil, id, a); err == nil {
		t.Fatal("nil accept context allowed")
	}
	if _, err := j.Recent(nil, 10); err == nil {
		t.Fatal("nil recent context allowed")
	}
	if err := j.Check(nil); err == nil {
		t.Fatal("nil health context allowed")
	}
	if j.Stats().Records != 0 {
		t.Fatal("canceled operation wrote evidence")
	}
}
