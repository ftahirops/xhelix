package pipeline

// Per-workload fair admission.
//
// One channel carries every sensor's events to the single dispatch goroutine.
// In scoped mode (sensors.ebpf.scope: workloads) the sensor applies
// back-pressure (nothing is shed), so a workload that floods the channel
// delays every other workload's events by the flood's backlog.
//
// FairQueue sits between that channel and dispatch. It reads the channel as
// fast as possible into one bounded FIFO PER WORKLOAD and hands events to
// dispatch round-robin, one event per non-empty workload per turn.
//
// What this guarantees (and what it does not):
//
//   - Nothing is dropped here. When the total queued reaches TotalCap, an
//     event of a workload that is over its share makes the intake WAIT
//     (counted as Throttled, with the wait time), which backs up the sensor
//     channel and from there the kernel ring, where loss is counted exactly
//     per workload. An event of a workload that is UNDER its share is always
//     admitted, so the total can briefly exceed TotalCap, but never by more
//     than the sum of the shares (< 2 x TotalCap).
//   - ORDER within one workload is preserved. Order across workloads is not.
//   - SERVICE BOUND: once an event is admitted, at most
//     (OutCap + 1 + number of other non-empty workloads) events of OTHER
//     workloads are dispatched before it, however large another workload's
//     backlog is. MaxWait (admission to hand-off) reports the real figure.
//   - NOT guaranteed: the intake is one reader of one FIFO channel, so an
//     event that is still BEHIND a throttled over-share event in that channel
//     is not admitted until the flooder's event is. Isolation before the
//     channel would need per-workload kernel rings. The Throttled counters
//     show when that is happening.

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const (
	defaultFairTotalCap = 65536
	defaultFairMinShare = 256
	defaultFairOutCap   = 64
	// FairUnresolved is the key of events that cannot be attributed to a
	// workload (non-kernel sensors, a process gone before its cgroup could be
	// read). They share one queue and one share.
	FairUnresolved = "(unattributed)"
)

// FairQueueConfig configures a FairQueue.
type FairQueueConfig struct {
	// Key maps an event to its workload. "" is treated as FairUnresolved.
	Key func(model.Event) string
	// TotalCap bounds the events held across all workloads (default 65536).
	TotalCap int
	// MinShare is the smallest per-workload share (default 256).
	MinShare int
	// OutCap is the capacity of the hand-off channel; it is part of the
	// service bound, so keep it small (default 64).
	OutCap int
}

// WorkloadAdmission is one workload's admission counters since start.
type WorkloadAdmission struct {
	Workload   string `json:"workload"`
	Admitted   uint64 `json:"admitted"`
	Dispatched uint64 `json:"dispatched"`
	// Throttled counts events that had to wait at admission because the
	// workload was over its share while the queue was full; none was dropped.
	Throttled   uint64 `json:"throttled"`
	ThrottledNs int64  `json:"throttled_wait_ns"`
	Queued      int    `json:"queued"`
	MaxQueued   int    `json:"max_queued"`
	MaxWaitNs   int64  `json:"max_wait_ns"`
	TotalWaitNs int64  `json:"total_wait_ns"`
}

type fairItem struct {
	ev model.Event
	at time.Time
}

type fairLane struct {
	items []fairItem
	head  int
	st    WorkloadAdmission
}

func (l *fairLane) len() int { return len(l.items) - l.head }

func (l *fairLane) push(it fairItem) { l.items = append(l.items, it) }

func (l *fairLane) pop() fairItem {
	it := l.items[l.head]
	l.items[l.head] = fairItem{}
	l.head++
	if l.head > 1024 && l.head*2 >= len(l.items) {
		l.items = append([]fairItem(nil), l.items[l.head:]...)
		l.head = 0
	}
	return it
}

// FairQueue is the per-workload admission stage. Create with NewFairQueue and
// call Run once.
type FairQueue struct {
	key      func(model.Event) string
	totalCap int
	minShare int
	outCap   int

	mu     sync.Mutex
	cond   *sync.Cond
	lanes  map[string]*fairLane
	order  []string // lane names in turn order
	cursor int
	total  int
	active int // lanes with queued events
	done   bool
}

// NewFairQueue applies defaults and returns a queue.
func NewFairQueue(cfg FairQueueConfig) *FairQueue {
	q := &FairQueue{key: cfg.Key, totalCap: cfg.TotalCap, minShare: cfg.MinShare, outCap: cfg.OutCap,
		lanes: map[string]*fairLane{}}
	if q.key == nil {
		q.key = func(model.Event) string { return FairUnresolved }
	}
	if q.totalCap <= 0 {
		q.totalCap = defaultFairTotalCap
	}
	if q.minShare <= 0 {
		q.minShare = defaultFairMinShare
	}
	if q.outCap <= 0 {
		q.outCap = defaultFairOutCap
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// OutCap is the hand-off channel capacity callers must create.
func (q *FairQueue) OutCap() int { return q.outCap }

// shareLocked is the number of events a workload may hold while the queue is
// full: an equal split of TotalCap among the workloads that are queued now
// (counting the caller's), never below MinShare.
func (q *FairQueue) shareLocked(l *fairLane) int {
	n := q.active
	if l.len() == 0 {
		n++
	}
	if n < 1 {
		n = 1
	}
	s := q.totalCap / n
	if s < q.minShare {
		s = q.minShare
	}
	return s
}

func (q *FairQueue) laneLocked(name string) *fairLane {
	l := q.lanes[name]
	if l == nil {
		l = &fairLane{}
		l.st.Workload = name
		q.lanes[name] = l
		q.order = append(q.order, name)
	}
	return l
}

// admit enqueues ev, waiting (never dropping) while its workload is over its
// share and the queue is full. It reports false when the queue is stopping.
func (q *FairQueue) admit(ev model.Event) bool {
	name := q.key(ev)
	if name == "" {
		name = FairUnresolved
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	l := q.laneLocked(name)
	var waitStart time.Time
	for !q.done && q.total >= q.totalCap && l.len() >= q.shareLocked(l) {
		if waitStart.IsZero() {
			waitStart = time.Now()
			l.st.Throttled++
		}
		q.cond.Wait()
	}
	if q.done {
		return false
	}
	if !waitStart.IsZero() {
		l.st.ThrottledNs += int64(time.Since(waitStart))
	}
	if l.len() == 0 {
		q.active++
	}
	l.push(fairItem{ev: ev, at: time.Now()})
	q.total++
	l.st.Admitted++
	if n := l.len(); n > l.st.MaxQueued {
		l.st.MaxQueued = n
	}
	q.cond.Broadcast()
	return true
}

// next blocks until an event is queued and returns the next one in turn.
func (q *FairQueue) next() (model.Event, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.total == 0 && !q.done {
		q.cond.Wait()
	}
	if q.total == 0 {
		return model.Event{}, false
	}
	for i := 0; i < len(q.order); i++ {
		idx := (q.cursor + i) % len(q.order)
		l := q.lanes[q.order[idx]]
		if l.len() == 0 {
			continue
		}
		q.cursor = (idx + 1) % len(q.order)
		it := l.pop()
		q.total--
		if l.len() == 0 {
			q.active--
		}
		w := int64(time.Since(it.at))
		l.st.Dispatched++
		l.st.TotalWaitNs += w
		if w > l.st.MaxWaitNs {
			l.st.MaxWaitNs = w
		}
		q.cond.Broadcast()
		return it.ev, true
	}
	return model.Event{}, false // unreachable: total > 0 means some lane is non-empty
}

// Run reads in, applies fair admission and writes to out until ctx is done or
// in is closed and drained. out must have capacity OutCap().
func (q *FairQueue) Run(ctx context.Context, in <-chan model.Event, out chan<- model.Event) {
	stop := func() {
		q.mu.Lock()
		q.done = true
		q.cond.Broadcast()
		q.mu.Unlock()
	}
	runDone := make(chan struct{})
	defer close(runDone)
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-runDone:
		}
	}()
	intakeDone := make(chan struct{})
	go func() {
		defer close(intakeDone)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-in:
				if !ok {
					return
				}
				if !q.admit(ev) {
					return
				}
			}
		}
	}()
	go func() {
		// in closed: let the queue drain, then finish.
		<-intakeDone
		if ctx.Err() == nil {
			q.mu.Lock()
			for q.total > 0 && !q.done {
				q.cond.Wait()
			}
			q.mu.Unlock()
		}
		stop()
	}()
	for {
		ev, ok := q.next()
		if !ok {
			return
		}
		select {
		case out <- ev:
		case <-ctx.Done():
			return
		}
	}
}

// Stats returns per-workload counters, sorted by workload name.
func (q *FairQueue) Stats() []WorkloadAdmission {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]WorkloadAdmission, 0, len(q.lanes))
	for _, l := range q.lanes {
		s := l.st
		s.Queued = l.len()
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Workload < out[j].Workload })
	return out
}
