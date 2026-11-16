package writebehind

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// gatedWriter holds the first write until released and rejects canceled write
// contexts, making shutdown ordering and cancellation behavior observable.
type gatedWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	recordingWriter[int]
}

func (w *gatedWriter) WriteBatch(ctx context.Context, items []int) error {
	w.once.Do(func() { close(w.entered); <-w.release })
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.recordingWriter.WriteBatch(ctx, items)
}

func TestConcurrentSubmitStopAllPolicies(t *testing.T) {
	for _, policy := range []DropPolicy{DropNewest, DropOldest, Block} {
		t.Run(map[DropPolicy]string{DropNewest: "newest", DropOldest: "oldest", Block: "block"}[policy], func(t *testing.T) {
			for iteration := 0; iteration < 20; iteration++ {
				w := &recordingWriter[int]{}
				r, err := NewRing(context.Background(), Config[int]{Writer: w, BufferSize: 8, MaxBatch: 3, DropPolicy: policy})
				if err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				start := make(chan struct{})
				for worker := 0; worker < 12; worker++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						for i := 0; i < 50; i++ {
							_, _ = r.Submit(context.Background(), i)
						}
						r.Stop()
					}()
				}
				close(start)
				wg.Wait()
				st := r.Stats()
				if st.Inserted != 600 || st.Inserted != st.Written+st.Dropped || st.QueueLen != 0 || st.Written != uint64(w.Count()) {
					t.Fatalf("stats: %+v persisted=%d", st, w.Count())
				}
			}
		})
	}
}

func TestCancellationSealsAndDrainsWithUncanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := &gatedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	r, err := NewRing(ctx, Config[int]{Writer: w, MaxBatch: 1, BufferSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Submit(context.Background(), 0)
	<-w.entered
	for i := 1; i < 11; i++ {
		_, _ = r.Submit(context.Background(), i)
	}
	cancel()
	select {
	case <-r.stop:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not seal admission")
	}
	if ok, err := r.Submit(context.Background(), 12); ok || err == nil {
		t.Fatalf("post-cancel Submit: %v %v", ok, err)
	}
	close(w.release)
	r.Stop()
	st := r.Stats()
	if st.Written != 11 || st.Dropped != 1 || st.Errors != 0 || st.QueueLen != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestShutdownUnblocksSubmitAndConcurrentCallersWait(t *testing.T) {
	w := &gatedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	r, err := NewRing(context.Background(), Config[int]{Writer: w, MaxBatch: 1, BufferSize: 1, DropPolicy: Block})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Submit(context.Background(), 1)
	<-w.entered
	_, _ = r.Submit(context.Background(), 2)
	submitDone := make(chan struct{})
	go func() { defer close(submitDone); _, _ = r.Submit(context.Background(), 3) }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case <-submitDone:
	case <-time.After(time.Second):
		t.Fatal("blocked Submit stranded by shutdown")
	}
	var wg sync.WaitGroup
	returned := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.Stop(); returned <- struct{}{} }()
	}
	select {
	case <-returned:
		t.Fatal("Stop returned before writer completed")
	case <-time.After(20 * time.Millisecond):
	}
	close(w.release)
	wg.Wait()
	if st := r.Stats(); st.Written != 2 || st.Dropped != 1 || st.QueueLen != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestFailedBatchCountsAllItems(t *testing.T) {
	w := &recordingWriter[int]{err: errors.New("failed")}
	r, err := NewRing(context.Background(), Config[int]{Writer: w, MaxBatch: 3, BatchInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		_, _ = r.Submit(context.Background(), i)
	}
	r.Stop()
	if st := r.Stats(); st.Inserted != 8 || st.Dropped != 8 || st.Written != 0 || st.Errors != 3 {
		t.Fatalf("stats: %+v", st)
	}
}
