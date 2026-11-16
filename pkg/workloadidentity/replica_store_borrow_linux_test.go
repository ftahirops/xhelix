//go:build linux

package workloadidentity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func borrowReplicaFixture(t *testing.T) (*replicaStoreFixture, SignedLifetimeBindingV2, context.Context, func()) {
	t.Helper()
	f := newReplicaStoreFixture(t)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	f.store.mu.Lock()
	child, release, e := f.store.borrowReplicaIntentLocked(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
	f.store.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	return f, binding, child, release
}
func assertReplicaCloseRetained(t *testing.T, f *replicaStoreFixture, pid uint32) {
	t.Helper()
	if !f.store.stopping || f.store.closed || f.store.disk.closed {
		t.Fatal("timed-out close released or reopened custody")
	}
	var st unix.Stat_t
	if e := unix.Fstat(f.store.disk.dir, &st); e != nil {
		t.Fatal("timed-out close released directory", e)
	}
	if e := unix.Fstat(f.store.disk.lock, &st); e != nil {
		t.Fatal("timed-out close released writer lock", e)
	}
	if _, e := os.Stat(filepath.Join(f.cfg.Directory, ".replica-v2.active")); e != nil {
		t.Fatal("timed-out close removed active marker", e)
	}
	if state := f.store.replicaObservationSnapshot(); state.Available || state.OwnedPIDs != 1 || !f.store.observesReplicaPID(pid) {
		t.Fatal("stopping projection lost withdrawal or lifetime observation index", state)
	}
	if owner, e := OpenReplicaStore(f.cfg); e == nil {
		_ = owner.Close(context.Background())
		t.Fatal("new writer acquired custody before callback joined")
	}
}
func TestReplicaBorrowRetirementCancellationIsNotUseJoin(t *testing.T) {
	f, binding, child, release := borrowReplicaFixture(t)
	defer release()
	revoke := f.revoke(binding)
	if _, e := f.store.ApplyBinding(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	intentCanceled(t, child)
	if len(f.store.active) != 0 || len(f.store.borrowed) != 1 {
		t.Fatal("retirement conflated context cancellation with callback completion")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	e := f.store.Close(ctx)
	cancel()
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("close of unjoined retired use=%v", e)
	}
	assertReplicaCloseRetained(t, f, binding.Payload.Process.PID)
	release()
	if e = f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatal("joined close did not release actual custody", e)
	}
	f.store = reopened
	if !reopened.observesReplicaPID(binding.Payload.Process.PID) {
		t.Fatal("retired process observation tombstone lost on clean restart")
	}
}
func TestReplicaBorrowCloseCancelsAndConcurrentRetryJoins(t *testing.T) {
	f, binding, child, release := borrowReplicaFixture(t)
	returned := make(chan struct{})
	allowReturn := make(chan struct{})
	var allowOnce sync.Once
	unblock := func() { allowOnce.Do(func() { close(allowReturn) }) }
	defer func() {
		unblock()
		select {
		case <-returned:
		case <-time.After(2 * time.Second):
			t.Error("owned callback did not return after fixture unblocked")
		}
	}()
	go func() { <-allowReturn; release(); close(returned) }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	e := f.store.Close(ctx)
	cancel()
	if !errors.Is(e, context.DeadlineExceeded) {
		unblock()
		<-returned
		t.Fatalf("blocked callback close=%v", e)
	}
	intentCanceled(t, child)
	assertReplicaCloseRetained(t, f, binding.Payload.Process.PID)
	f.store.mu.Lock()
	_, _, e = f.store.borrowReplicaIntentLocked(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
	f.store.mu.Unlock()
	if e == nil {
		unblock()
		<-returned
		t.Fatal("stopping ledger accepted new joined use")
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			results <- f.store.Close(ctx)
		}()
	}
	unblock()
	<-returned
	for range 2 {
		if e := <-results; e != nil {
			t.Fatal("concurrent close retry did not join", e)
		}
	}
	if !f.store.closed || len(f.store.borrowed) != 0 || f.store.replicaObservationSnapshot().Available {
		t.Fatal("joined close status inconsistent")
	}
}
func TestReplicaBorrowFaultedCloseStillRetainsUntilJoined(t *testing.T) {
	f, binding, child, release := borrowReplicaFixture(t)
	defer release()
	fd, e := unix.Open(filepath.Join(f.cfg.Directory, replicaStoreFile), unix.O_WRONLY|unix.O_APPEND, 0)
	if e != nil {
		t.Fatal(e)
	}
	_, e = unix.Write(fd, []byte(" "))
	unix.Close(fd)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Snapshot(context.Background()); e == nil {
		t.Fatal("external custody mutation not faulted")
	}
	intentCanceled(t, child)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	e = f.store.Close(ctx)
	cancel()
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("faulted unjoined close=%v", e)
	}
	assertReplicaCloseRetained(t, f, binding.Payload.Process.PID)
	release()
	if e = f.store.Close(context.Background()); e == nil {
		t.Fatal("faulted joined close claimed clean")
	}
	if !f.store.closed || !f.store.disk.closed {
		t.Fatal("joined failure retained closed handles")
	}
	if opened, e := OpenReplicaStore(f.cfg); e == nil {
		_ = opened.Close(context.Background())
		t.Fatal("faulted close erased unclean custody")
	}
}
func TestReplicaBorrowBoundAndReleaseOnce(t *testing.T) {
	f := newReplicaStoreFixture(t)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	var releases []func()
	f.store.mu.Lock()
	for range maxReplicaBorrowedUses {
		_, release, e := f.store.borrowReplicaIntentLocked(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
		if e != nil {
			f.store.mu.Unlock()
			t.Fatal(e)
		}
		releases = append(releases, release)
	}
	_, _, e := f.store.borrowReplicaIntentLocked(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
	if e == nil || len(f.store.borrowed) != maxReplicaBorrowedUses || len(f.store.active) != maxReplicaBorrowedUses {
		f.store.mu.Unlock()
		t.Fatal("joined use ceiling did not bound both indexes")
	}
	f.store.mu.Unlock()
	var joined sync.WaitGroup
	for _, release := range releases {
		for range 2 {
			joined.Add(1)
			go func(release func()) { defer joined.Done(); release() }(release)
		}
	}
	joined.Wait()
	if len(f.store.borrowed) != 0 || len(f.store.active) != 0 {
		t.Fatal("duplicate release underflowed or retained callback accounting")
	}
}
