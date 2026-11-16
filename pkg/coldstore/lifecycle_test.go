package coldstore

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func uniqueEvent() *model.Event {
	e := model.NewEvent("lifecycle", model.SeverityInfo)
	return &e
}

func TestConcurrentStartSubmitClose(t *testing.T) {
	for iteration := 0; iteration < 10; iteration++ {
		s := tmpStore(t, Options{QueueSize: 1024, BatchSize: 7, FlushInterval: time.Hour})
		start := make(chan struct{})
		var wg sync.WaitGroup
		for worker := 0; worker < 12; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s.Start(context.Background())
				for i := 0; i < 50; i++ {
					s.Submit(uniqueEvent())
				}
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		st := s.Stats()
		if st.Submitted != 600 || st.Submitted != st.Written+st.Dropped || st.QueueSize != 0 || st.FlushErrs != 0 {
			t.Fatalf("stats: %+v", st)
		}
		reopened, err := New(Options{Path: s.path})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := reopened.Query(EventFilter{Severity: -1, Limit: 1000})
		_ = reopened.Close()
		if err != nil || uint64(len(rows)) != st.Written {
			t.Fatalf("persisted=%d written=%d err=%v", len(rows), st.Written, err)
		}
	}
}

func TestCanceledFlusherDrainsAllBatches(t *testing.T) {
	s := tmpStore(t, Options{QueueSize: 1024, BatchSize: 3, FlushInterval: time.Hour})
	for i := 0; i < 101; i++ {
		s.Submit(uniqueEvent())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Start(ctx)
	select {
	case <-s.flusherDone:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled writer did not drain")
	}
	s.Submit(uniqueEvent())
	s.Start(context.Background())
	st := s.Stats()
	if st.Submitted != 102 || st.Written != 101 || st.Dropped != 1 || st.QueueSize != 0 {
		t.Fatalf("stats: %+v", st)
	}
	rows, err := s.Query(EventFilter{Severity: -1, Limit: 200})
	if err != nil || len(rows) != 101 {
		t.Fatalf("persisted=%d err=%v", len(rows), err)
	}
}

func TestCloseWithoutStartDrainsAllBatchesAndSnapshots(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 2, FlushInterval: time.Hour})
	for i := 0; i < 11; i++ {
		e := uniqueEvent()
		e.Tags["snapshot"] = "original"
		s.Submit(e)
		e.Sensor = "mutated"
		e.Tags["snapshot"] = "mutated"
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background()) // no restart after close
	reopened, err := New(Options{Path: s.path})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rows, err := reopened.Query(EventFilter{Severity: -1})
	if err != nil || len(rows) != 11 {
		t.Fatalf("persisted=%d err=%v", len(rows), err)
	}
	for _, e := range rows {
		if e.Sensor != "lifecycle" || e.Tags["snapshot"] != "original" {
			t.Fatalf("snapshot mutated: %+v", e)
		}
	}
}

func TestShutdownTimeoutContinuesDrain(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 2})
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	for i := 0; i < 7; i++ {
		s.Submit(uniqueEvent())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	s.Submit(uniqueEvent())
	_ = conn.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.Submitted != 8 || st.Written != 7 || st.Dropped != 1 || st.QueueSize != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestCancellationSealsWhileFlusherBlocked(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 1, FlushInterval: time.Hour})
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	for i := 0; i < 7; i++ {
		s.Submit(uniqueEvent())
	}
	cancel()
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("cancel did not seal blocked flusher")
	}
	s.Submit(uniqueEvent())
	if st := s.Stats(); st.Dropped != 1 {
		t.Fatalf("post-cancel counters: %+v", st)
	}
	_ = conn.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Written != 7 || st.Dropped != 1 || st.QueueSize != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestFailedDayGroupCountsUncommittedRemainder(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 10})
	now := time.Now().UTC()
	good := uniqueEvent()
	good.Time = now.AddDate(0, 0, -2)
	bad := uniqueEvent()
	bad.Time = now.AddDate(0, 0, -1)
	s.Submit(good)
	s.Submit(bad)
	s.Submit(bad) // this group rolls back; later groups in the batch are lost
	s.Submit(uniqueEvent())
	if err := s.flushOnce(); err == nil {
		t.Fatal("expected duplicate ID failure")
	}
	st := s.Stats()
	if st.Submitted != 4 || st.Written != 1 || st.Dropped != 3 || st.FlushErrs != 1 || st.QueueSize != 0 {
		t.Fatalf("stats: %+v", st)
	}
	// Later batches must still drain despite an earlier persistence error.
	s.Submit(uniqueEvent())
	if err := s.Close(); err == nil {
		t.Fatal("Close lost persistence error")
	}
	if err := s.Close(); err == nil {
		t.Fatal("repeat Close lost persistence error")
	}
	st = s.Stats()
	if st.Written != 2 || st.Dropped != 3 || st.FlushErrs != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestTableCreationFailureCountsBatch(t *testing.T) {
	s := tmpStore(t, Options{BatchSize: 10})
	for i := 0; i < 3; i++ {
		e := uniqueEvent()
		e.Time = e.Time.AddDate(0, 0, -1)
		s.Submit(e)
	}
	if _, err := s.db.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err == nil {
		t.Fatal("expected table creation failure")
	}
	st := s.Stats()
	if st.Dropped != 3 || st.FlushErrs != 1 || st.Written != 0 {
		t.Fatalf("stats: %+v", st)
	}
}
