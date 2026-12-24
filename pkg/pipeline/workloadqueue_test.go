package pipeline

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func fqEvent(w string, i int) model.Event {
	return model.Event{Sensor: "ebpf.proc", Comm: w, PID: uint32(i + 1), Tags: map[string]string{"w": w, "seq": fmt.Sprint(i)}}
}

func fqKey(ev model.Event) string { return ev.Tags["w"] }

func fqWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func fqStat(q *FairQueue, w string) WorkloadAdmission {
	for _, s := range q.Stats() {
		if s.Workload == w {
			return s
		}
	}
	return WorkloadAdmission{}
}

// A flooding workload has a huge backlog queued; a quiet workload's events
// arrive after it. The consumer is held until both are queued, so the quiet
// events' position in the dispatch order is exactly the service bound.
func TestFairQueueQuietWorkloadNotDelayedByFlood(t *testing.T) {
	q := NewFairQueue(FairQueueConfig{Key: fqKey, TotalCap: 100000, MinShare: 10, OutCap: 8})
	in := make(chan model.Event, 16)
	out := make(chan model.Event, q.OutCap())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx, in, out)

	const flood, quiet = 20000, 5
	for i := 0; i < flood; i++ {
		in <- fqEvent("noisy", i)
	}
	fqWait(t, "flood admitted", func() bool { return fqStat(q, "noisy").Admitted == flood })
	for i := 0; i < quiet; i++ {
		in <- fqEvent("quiet", i)
	}
	fqWait(t, "quiet admitted", func() bool { return fqStat(q, "quiet").Admitted == quiet })

	var order []string
	for len(order) < flood+quiet {
		ev := <-out
		order = append(order, fqKey(ev))
	}
	last := -1
	for i, w := range order {
		if w == "quiet" {
			last = i
		}
	}
	// Documented bound: OutCap + 1 in-flight, then the quiet workload's own
	// events alternate one-for-one with the flooder's.
	bound := q.OutCap() + 1 + 2*quiet
	if last > bound {
		t.Fatalf("last quiet event dispatched at position %d, bound %d (a FIFO would put it at %d)", last, bound, flood+quiet-1)
	}
	if mw := fqStat(q, "quiet").MaxWaitNs; mw > int64(time.Second) {
		t.Fatalf("quiet MaxWait %v", time.Duration(mw))
	}
}

// Nothing is dropped, per-workload order holds, and the over-share workload
// is the one that is throttled.
func TestFairQueueThrottlesFloodNeverDrops(t *testing.T) {
	q := NewFairQueue(FairQueueConfig{Key: fqKey, TotalCap: 100, MinShare: 10, OutCap: 4})
	in := make(chan model.Event)
	out := make(chan model.Event, q.OutCap())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx, in, out)

	const flood = 2000
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < flood; i++ {
			in <- fqEvent("noisy", i)
		}
	}()
	// consumer stalled: the flooder must hit its limit and be throttled
	fqWait(t, "throttled", func() bool { return fqStat(q, "noisy").Throttled > 0 })
	if got := fqStat(q, "noisy").Queued; got > 100 {
		t.Fatalf("queue grew past TotalCap: %d", got)
	}
	for seq := 0; seq < flood; seq++ {
		ev := <-out
		if ev.Tags["seq"] != fmt.Sprint(seq) {
			t.Fatalf("order broken: got seq %s want %d", ev.Tags["seq"], seq)
		}
	}
	wg.Wait()
	s := fqStat(q, "noisy")
	if s.Admitted != flood || s.Dispatched != flood {
		t.Fatalf("admitted %d dispatched %d, want %d", s.Admitted, s.Dispatched, flood)
	}
	if s.ThrottledNs <= 0 {
		t.Fatalf("throttle wait not recorded: %+v", s)
	}
}

// While the queue is full of the flooder, a quiet workload under its share is
// still admitted at once.
func TestFairQueueUnderShareAdmittedWhenFull(t *testing.T) {
	q := NewFairQueue(FairQueueConfig{Key: fqKey, TotalCap: 100, MinShare: 10, OutCap: 2})
	in := make(chan model.Event, 4)
	out := make(chan model.Event, q.OutCap())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx, in, out)
	for i := 0; i < 100; i++ {
		in <- fqEvent("noisy", i)
	}
	fqWait(t, "full", func() bool { return fqStat(q, "noisy").Admitted == 100 })
	in <- fqEvent("quiet", 0)
	fqWait(t, "quiet admitted while full", func() bool { return fqStat(q, "quiet").Admitted == 1 })
	if fqStat(q, "quiet").Throttled != 0 {
		t.Fatal("quiet workload was throttled")
	}
}

func TestFairQueueUnresolvedKey(t *testing.T) {
	q := NewFairQueue(FairQueueConfig{Key: func(model.Event) string { return "" }})
	in := make(chan model.Event, 1)
	out := make(chan model.Event, q.OutCap())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx, in, out)
	in <- fqEvent("x", 0)
	<-out
	if fqStat(q, FairUnresolved).Dispatched != 1 {
		t.Fatalf("stats %+v", q.Stats())
	}
}

func TestFairQueueStopsOnContext(t *testing.T) {
	q := NewFairQueue(FairQueueConfig{Key: fqKey})
	in := make(chan model.Event)
	out := make(chan model.Event, q.OutCap())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx, in, out); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
