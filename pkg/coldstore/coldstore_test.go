package coldstore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/xhelix/xhelix/pkg/model"
)

func tmpStore(t *testing.T, opts Options) *Store {
	t.Helper()
	if opts.Path == "" {
		opts.Path = filepath.Join(t.TempDir(), "cold.db")
	}
	if opts.FlushInterval == 0 {
		opts.FlushInterval = 50 * time.Millisecond
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func makeEvent(t time.Time, sensor string, sev model.Severity) *model.Event {
	return &model.Event{
		ID:       ulid.MustNew(ulid.Timestamp(t), nil),
		Time:     t,
		Sensor:   sensor,
		Severity: sev,
		PID:      1234,
		Comm:     "tester",
		Tags:     map[string]string{"hello": "world"},
	}
}

// TestStore_Submit_SnapshotsTags reproduces the 2026-06-12 soak crash:
// the flusher json.Marshals e.Tags while the caller keeps mutating the
// same map, racing marshal-iterate against map-write. Submit must copy
// Tags so the cold store owns an immutable snapshot. Run with -race;
// before the fix this fatals with "concurrent map iteration and map
// write" (an unrecoverable runtime fatal, not a -race report).
func TestStore_Submit_SnapshotsTags(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Bound the stress backlog: Close now drains every accepted item, so this
	// map-race test should not enqueue hundreds of thousands of duplicate rows.
	s := tmpStore(t, Options{QueueSize: 128, BatchSize: 1, FlushInterval: time.Millisecond})
	s.Start(ctx)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		// One long-lived event, reused every iteration, so it is
		// perpetually both in the flush pipeline AND being mutated by
		// this goroutine — the only writer, exactly as the real
		// dispatch loop is the sole writer of an event's Tags. The
		// flusher is the concurrent reader. Old code shares the live
		// map → fatal; the snapshot in Submit decouples them.
		e := makeEvent(time.Now().UTC(), "race.sensor", model.SeverityNotice)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			s.Submit(e)
			e.Tags["app_id"] = "app"
			e.Tags["dest_class"] = "x"
			delete(e.Tags, "dest_class")
		}
	}()

	time.Sleep(300 * time.Millisecond)
	close(stop)
	<-done
	if s.Stats().Written == 0 {
		t.Fatal("expected some events written during the race window")
	}
}

func TestStore_SubmitFlushQuery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := tmpStore(t, Options{BatchSize: 10})
	s.Start(ctx)

	now := time.Now().UTC().Truncate(time.Millisecond)
	for i := 0; i < 5; i++ {
		s.Submit(makeEvent(now.Add(time.Duration(i)*time.Millisecond), "test.sensor", model.SeverityNotice))
	}

	// Wait for flush.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stats().Written >= 5 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Stats().Written < 5 {
		t.Fatalf("expected 5 written, got %d", s.Stats().Written)
	}

	got, err := s.Query(EventFilter{
		SinceUnixNS: now.Add(-time.Second).UnixNano(),
		UntilUnixNS: now.Add(time.Second).UnixNano(),
		Severity:    -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Errorf("query returned %d, want 5", len(got))
	}
	for _, e := range got {
		if e.Sensor != "test.sensor" {
			t.Errorf("unexpected sensor: %s", e.Sensor)
		}
		if e.Tags["hello"] != "world" {
			t.Errorf("tags not round-tripped: %v", e.Tags)
		}
	}
}

func TestStore_DropOldestOnOverflow(t *testing.T) {
	s := tmpStore(t, Options{QueueSize: 3, BatchSize: 100})
	// Don't Start — we want to inspect the queue without it draining.

	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		s.Submit(makeEvent(now.Add(time.Duration(i)*time.Millisecond), "t", model.SeverityNotice))
	}
	st := s.Stats()
	if st.QueueSize != 3 {
		t.Errorf("QueueSize = %d, want 3 (bounded)", st.QueueSize)
	}
	if st.Submitted != 10 {
		t.Errorf("Submitted = %d, want 10", st.Submitted)
	}
	if st.Dropped != 7 {
		t.Errorf("Dropped = %d, want 7", st.Dropped)
	}
}

func TestStore_QueryFiltersBySensorAndSeverity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := tmpStore(t, Options{BatchSize: 20})
	s.Start(ctx)

	now := time.Now().UTC()
	s.Submit(makeEvent(now, "fim", model.SeverityCritical))
	s.Submit(makeEvent(now.Add(time.Millisecond), "fim", model.SeverityNotice))
	s.Submit(makeEvent(now.Add(2*time.Millisecond), "exec", model.SeverityCritical))

	// Wait for flush.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stats().Written >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Filter to fim sensor only.
	got, err := s.Query(EventFilter{
		SinceUnixNS: now.Add(-time.Second).UnixNano(),
		UntilUnixNS: now.Add(time.Second).UnixNano(),
		Sensor:      "fim",
		Severity:    -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("fim filter returned %d, want 2", len(got))
	}

	// Filter to critical only.
	got, err = s.Query(EventFilter{
		SinceUnixNS: now.Add(-time.Second).UnixNano(),
		UntilUnixNS: now.Add(time.Second).UnixNano(),
		Severity:    int(model.SeverityCritical),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("critical filter returned %d, want 2", len(got))
	}
}

func TestStore_DayRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := tmpStore(t, Options{BatchSize: 5})
	s.Start(ctx)

	// Submit events on two distinct UTC days.
	day1 := time.Date(2026, 5, 19, 23, 50, 0, 0, time.UTC)
	day2 := time.Date(2026, 5, 20, 0, 10, 0, 0, time.UTC)
	s.Submit(makeEvent(day1, "x", model.SeverityNotice))
	s.Submit(makeEvent(day2, "x", model.SeverityNotice))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stats().Written >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Stats().Written != 2 {
		t.Fatalf("written = %d, want 2", s.Stats().Written)
	}
	if s.Stats().DayRotations == 0 {
		t.Errorf("expected at least one day rotation")
	}

	// Both events queryable when range covers both days.
	got, err := s.Query(EventFilter{
		SinceUnixNS: day1.Add(-time.Hour).UnixNano(),
		UntilUnixNS: day2.Add(time.Hour).UnixNano(),
		Severity:    -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("cross-day query returned %d, want 2", len(got))
	}
}

func TestStore_FlushOnClose(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 100})
	// Don't Start — we want Close to do the final flush.

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		s.Submit(makeEvent(now.Add(time.Duration(i)*time.Millisecond), "t", model.SeverityNotice))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open and confirm rows were durably written.
	s2, err := New(Options{Path: s.path, BatchSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, err := s2.Query(EventFilter{
		SinceUnixNS: now.Add(-time.Second).UnixNano(),
		UntilUnixNS: now.Add(time.Second).UnixNano(),
		Severity:    -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Errorf("after reopen got %d rows, want 5", len(got))
	}
}

func TestStore_Submit_AfterClose_IsNoOp(t *testing.T) {
	s := tmpStore(t, Options{})
	_ = s.Close()
	s.Submit(makeEvent(time.Now().UTC(), "x", model.SeverityNotice))
	// Rejected work must contribute to the monotonic loss counters.
	if st := s.Stats(); st.Submitted != 1 || st.Dropped != 1 || st.QueueSize != 0 {
		t.Errorf("post-close submit counters: %+v", st)
	}
}

// seedSegments writes one sealed segment per given event time, oldest first.
func seedSegments(t *testing.T, s *Store, times ...time.Time) {
	t.Helper()
	for _, at := range times {
		s.segMu.Lock()
		for i := range s.segs {
			s.segs[i].open = false // force a new segment for each batch
		}
		s.segMu.Unlock()
		if err := s.writeBatch([]*model.Event{makeEvent(at, "x", model.SeverityNotice)}); err != nil {
			t.Fatal(err)
		}
	}
}

func segmentCount(s *Store) int {
	s.segMu.Lock()
	defer s.segMu.Unlock()
	return len(s.segs)
}

func TestDropOldDays_RemovesSegmentsPastRetention(t *testing.T) {
	s := tmpStore(t, Options{RetentionDays: 3, MinFreeBytes: -1})
	now := time.Now().UTC()
	old, mid, recent := now.AddDate(0, 0, -10), now.AddDate(0, 0, -5), now.Add(-time.Hour)
	seedSegments(t, s, old, mid, recent, now)
	if n := segmentCount(s); n != 4 {
		t.Fatalf("seeded %d segments, want 4", n)
	}
	dropped, err := s.DropOldDays(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 2 || segmentCount(s) != 2 {
		t.Fatalf("dropped %v, %d segments left; want the two old ones gone", dropped, segmentCount(s))
	}
	for _, name := range dropped {
		if _, err := os.Stat(filepath.Join(s.dir, name)); !os.IsNotExist(err) {
			t.Errorf("dropped segment %s is still on disk", name)
		}
	}
	got, err := s.Query(EventFilter{SinceUnixNS: old.Add(-time.Hour).UnixNano(), UntilUnixNS: now.Add(time.Hour).UnixNano(), Severity: -1})
	if err != nil || len(got) != 2 {
		t.Fatalf("after retention: %d events, err=%v; want the 2 recent ones", len(got), err)
	}
}

func TestDropOldDays_NegativeRetentionIsNoOp(t *testing.T) {
	s := tmpStore(t, Options{RetentionDays: -1, MinFreeBytes: -1})
	now := time.Now().UTC()
	seedSegments(t, s, now.AddDate(-1, 0, 0), now)
	dropped, err := s.DropOldDays(now)
	if err != nil || len(dropped) != 0 || segmentCount(s) != 2 {
		t.Fatalf("negative retention dropped %v (err=%v)", dropped, err)
	}
}

func TestDropOldDays_NeverDropsActiveSegment(t *testing.T) {
	s := tmpStore(t, Options{RetentionDays: 1, MinFreeBytes: -1})
	now := time.Now().UTC()
	seedSegments(t, s, now.AddDate(0, 0, -30)) // the only (active) segment is ancient
	dropped, err := s.DropOldDays(now)
	if err != nil || len(dropped) != 0 || segmentCount(s) != 1 {
		t.Fatalf("dropped the only segment: %v err=%v", dropped, err)
	}
}

func TestRetentionDays_Default(t *testing.T) {
	tmp := t.TempDir()
	s, err := New(Options{Path: filepath.Join(tmp, "c.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.RetentionDays() != 14 {
		t.Errorf("default RetentionDays = %d, want 14", s.RetentionDays())
	}
}

func BenchmarkSubmit(b *testing.B) {
	s, err := New(Options{Path: filepath.Join(b.TempDir(), "bench.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })

	e := makeEvent(time.Now().UTC(), "bench", model.SeverityNotice)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Submit(e)
	}
}

func BenchmarkFlush_1000Batch(b *testing.B) {
	s, err := New(Options{
		Path:      filepath.Join(b.TempDir(), "bench.db"),
		QueueSize: 1_000_000,
		BatchSize: 1000,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })

	now := time.Now().UTC()
	events := make([]*model.Event, 1000)
	for i := range events {
		events[i] = makeEvent(now.Add(time.Duration(i)*time.Microsecond), "bench", model.SeverityNotice)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, e := range events {
			s.Submit(e)
		}
		_ = s.flushOnce()
	}
}

// A failing archive must say why. On vps1 52 loss alarms had no recorded cause.
func TestWriteFailureIsVisibleInStats(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 10, MinFreeBytes: -1})
	if st := s.Stats(); st.LastError != "" || !st.LastErrorAt.IsZero() {
		t.Fatalf("a fresh store reports an error: %+v", st)
	}
	s.Submit(makeEvent(time.Now(), "x", model.SeverityNotice))
	// Make the archive directory unusable, then flush: the write must fail.
	if err := os.RemoveAll(s.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	if err := s.flushOnce(); err == nil {
		t.Fatal("expected a write failure")
	}
	st := s.Stats()
	if st.LastError == "" || st.LastErrorAt.Before(before) || st.Dropped != 1 || st.FlushErrs != 1 {
		t.Fatalf("the failure is not visible: %+v", st)
	}
	// The disk-low refusal names itself, and is counted separately.
	d := tmpStore(t, Options{MaxBytes: 1 << 20, MinFreeBytes: 1 << 60})
	d.Submit(makeEvent(time.Now(), "x", model.SeverityNotice))
	_ = d.flushOnce()
	if ds := d.Stats(); ds.DiskLowRefused != 1 || !strings.Contains(ds.LastError, "free-space floor") {
		t.Fatalf("a refusal because the disk is low must say so: %+v", ds)
	}
}
