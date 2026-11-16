package taskprobe

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type memoryBackend struct {
	mu                                                   sync.Mutex
	targets                                              map[uint32]target
	results                                              map[token]Snapshot
	loss                                                 uint64
	putErr, lookupErr, deleteErr, sweepErr, errorReadErr error
	closed                                               bool
}

func (b *memoryBackend) Put(pid uint32, t target) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.putErr != nil {
		return b.putErr
	}
	b.targets[pid] = t
	return nil
}
func (b *memoryBackend) DeleteTarget(pid uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deleteErr != nil {
		return b.deleteErr
	}
	delete(b.targets, pid)
	return nil
}
func (b *memoryBackend) DeleteResult(id token) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deleteErr != nil {
		return b.deleteErr
	}
	delete(b.results, id)
	return nil
}
func (b *memoryBackend) Lookup(id token) (Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lookupErr != nil {
		return Snapshot{}, b.lookupErr
	}
	s, ok := b.results[id]
	if !ok {
		return Snapshot{}, ErrPending
	}
	return s, nil
}
func (b *memoryBackend) Sweep(live map[token]bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sweepErr != nil {
		return b.sweepErr
	}
	for id := range b.results {
		if !live[id] {
			delete(b.results, id)
		}
	}
	return nil
}
func (b *memoryBackend) Errors() (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.loss, b.errorReadErr
}
func (b *memoryBackend) Close() error { b.mu.Lock(); defer b.mu.Unlock(); b.closed = true; return nil }
func (b *memoryBackend) emit(pid uint32, at uint64) Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.targets[pid]
	if !ok {
		panic("unarmed test PID")
	}
	s := Snapshot{PID: pid, UID: 1000, CgroupID: 99, StartBootNS: 1, EventBootNS: at}
	if _, exists := b.results[t.Token]; !exists {
		b.results[t.Token] = s
	}
	return s
}
func fixture(t *testing.T) (*Driver, *memoryBackend, *uint64) {
	t.Helper()
	b := &memoryBackend{targets: map[uint32]target{}, results: map[token]Snapshot{}}
	now := uint64(100 * time.Second)
	d := newDriver(Config{BootID: "fixture-boot"}, b, func() (uint64, error) { return now, nil })
	t.Cleanup(func() { d.Close() })
	return d, b, &now
}
func arm(t *testing.T, d *Driver, pid uint32, at uint64) *lease {
	t.Helper()
	w, err := d.Arm(context.Background(), pid, at)
	if err != nil {
		t.Fatal(err)
	}
	return w.(*lease)
}
func TestImmutableMeasurementsRequirePostPinEvidence(t *testing.T) {
	d, b, now := fixture(t)
	w := arm(t, d, 1234, *now)
	if _, err := w.read(); !errors.Is(err, ErrPending) {
		t.Fatal("missing kernel evidence admitted", err)
	}
	b.emit(1234, *now)
	if _, err := w.read(); !errors.Is(err, ErrPending) {
		t.Fatal("pre-pin kernel evidence admitted", err)
	}
	// Kernel inserts do not mutate an existing epoch result. A new arm is needed.
	b.emit(1234, *now+1)
	if _, err := w.read(); !errors.Is(err, ErrPending) {
		t.Fatal("result overwritten in place", err)
	}
	*now++
	next := arm(t, d, 1234, *now)
	*now++
	expected := b.emit(1234, *now)
	if s, err := w.Sample(context.Background()); err != nil || s != expected {
		t.Fatal("older concurrent watcher lost fresh identity", s, err)
	}
	if s, err := next.Sample(context.Background()); err != nil || s != expected {
		t.Fatal("new watcher did not get fresh identity", s, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if len(b.targets) != 1 {
		t.Fatal("one watcher removed another watcher target")
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if len(b.targets) != 0 || len(b.results) != 0 {
		t.Fatal("last watcher retained target/result")
	}
	if _, err := next.Sample(context.Background()); err == nil {
		t.Fatal("closed lease sampled")
	}
}
func TestLeaseBudgetExpiryAndGarbageReclamation(t *testing.T) {
	d, b, now := fixture(t)
	watches := []Watch{}
	for i := 0; i < MaxLeases; i++ {
		w, err := d.Arm(context.Background(), uint32(i+1000), *now)
		if err != nil {
			t.Fatal(err)
		}
		watches = append(watches, w)
	}
	if _, err := d.Arm(context.Background(), 9999, *now); err == nil {
		t.Fatal("unbounded leases admitted")
	}
	if err := watches[0].Close(); err != nil {
		t.Fatal(err)
	}
	replacement := arm(t, d, 9999, *now)
	if d.Status().Leases != MaxLeases {
		t.Fatal("lease capacity not released")
	}
	*now += uint64(maxLifetime)
	if _, err := replacement.read(); err == nil {
		t.Fatal("expired lease remained valid")
	}
	for _, w := range watches {
		w.Close()
	}
	replacement.Close()
	var orphan token
	orphan[0] = 1
	b.results[orphan] = Snapshot{PID: 1000}
	d.arms = 64
	w := arm(t, d, 1000, *now)
	if len(b.results) != 0 {
		t.Fatal("old epoch orphan retained")
	}
	w.Close()
}
func TestPendingSampleCancelsAndJoinsClose(t *testing.T) {
	d, _, now := fixture(t)
	w := arm(t, d, 1234, *now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := w.Sample(ctx); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending measurement ignored cancellation")
	}
	done = make(chan error, 1)
	go func() { _, err := w.Sample(context.Background()); done <- err }()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("close allowed missing evidence")
		}
	case <-time.After(time.Second):
		t.Fatal("source close left a waiter")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if d.Status().Ready || d.Status().Leases != 0 {
		t.Fatal("closed source reported ready")
	}
}
func TestKernelAndMapFailuresAreStickyAndFailClosed(t *testing.T) {
	for _, mode := range []string{"loss", "health-read", "put", "lookup", "cleanup", "sweep", "bad-pid", "future", "missing-birth"} {
		t.Run(mode, func(t *testing.T) {
			d, b, now := fixture(t)
			w := arm(t, d, 1234, *now)
			*now++
			s := b.emit(1234, *now)
			switch mode {
			case "loss":
				b.loss = 1
			case "health-read":
				b.errorReadErr = fmt.Errorf("health unavailable")
			case "put":
				b.putErr = fmt.Errorf("update ambiguous")
				if _, err := d.Arm(context.Background(), 2222, *now); err == nil {
					t.Fatal("failed arm accepted")
				}
			case "lookup":
				b.lookupErr = fmt.Errorf("lookup failed")
			case "cleanup":
				b.deleteErr = fmt.Errorf("delete failed")
				if err := w.Close(); err == nil {
					t.Fatal("failed cleanup accepted")
				}
			case "sweep":
				b.sweepErr = fmt.Errorf("sweep failed")
				d.arms = 64
				if _, err := d.Arm(context.Background(), 2222, *now); err == nil {
					t.Fatal("failed sweep accepted")
				}
			case "bad-pid":
				s.PID++
			case "future":
				s.EventBootNS = *now + 1
			case "missing-birth":
				s.StartBootNS = 0
			}
			if mode == "bad-pid" || mode == "future" || mode == "missing-birth" {
				b.results[b.targets[1234].Token] = s
			}
			if _, err := w.read(); err == nil {
				t.Fatal("failed evidence produced a sample")
			}
			b.loss = 0
			b.errorReadErr = nil
			b.putErr = nil
			b.lookupErr = nil
			b.deleteErr = nil
			b.sweepErr = nil
			if d.Check() == nil || d.Status().Ready {
				t.Fatal("fresh status erased sticky failure")
			}
		})
	}
}
func TestConcurrentArmsRemainBounded(t *testing.T) {
	d, _, now := fixture(t)
	at := *now
	var wg sync.WaitGroup
	accepted := make(chan Watch, MaxLeases*2)
	for i := 0; i < MaxLeases*2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w, err := d.Arm(context.Background(), 1234, at)
			if err == nil {
				accepted <- w
			}
		}()
	}
	wg.Wait()
	close(accepted)
	if d.Status().Leases != MaxLeases {
		t.Fatal("concurrent admission escaped lease budget")
	}
	for w := range accepted {
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if d.Status().Leases != 0 || d.Status().ActivePIDs != 0 {
		t.Fatal("concurrent lease accounting did not drain")
	}
}

func TestProbeClockRegressionDoesNotReuseMeasurement(t *testing.T) {
	d, b, now := fixture(t)
	w := arm(t, d, 1234, *now)
	*now++
	b.emit(1234, *now)
	if _, err := w.read(); err != nil {
		t.Fatal(err)
	}
	*now = w.after - 1
	if _, err := w.read(); err == nil {
		t.Fatal("regressed task clock reused identity")
	}
	*now += uint64(time.Second)
	if d.Check() == nil {
		t.Fatal("clock failure lost its admission restriction")
	}
}

func TestShortConcurrentLeaseDoesNotShortenAnotherMeasurementWindow(t *testing.T) {
	d, b, now := fixture(t)
	long := arm(t, d, 1234, *now)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := d.Arm(ctx, 1234, *now)
	if err != nil {
		t.Fatal(err)
	}
	short := raw.(*lease)
	if b.targets[1234].UntilNS < long.until {
		t.Fatal("short caller disabled an existing task watch")
	}
	*now = short.until + 1
	b.emit(1234, *now)
	if _, err := short.read(); err == nil {
		t.Fatal("short lease inherited a longer caller's permission window")
	}
	if _, err := long.read(); err != nil {
		t.Fatal("long lease lost a valid measurement", err)
	}
	short.Close()
	long.Close()
}
