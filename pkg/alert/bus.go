package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Bus is a bounded fan-out channel into one or more sinks.
//
// Send is non-blocking: when the queue is full the alert is dropped
// and the drop counter is incremented. Sensors must never block on
// alert delivery.
type Bus struct {
	sinks          []model.Sink
	queue          chan model.Alert
	dropped        atomic.Uint64
	submitted      atomic.Uint64
	accepted       atomic.Uint64
	sinkAttempts   atomic.Uint64
	sinkSucceeded  atomic.Uint64
	suppressed     atomic.Uint64
	sinkDropped    atomic.Uint64
	sinkFailed     atomic.Uint64
	gate           func(model.Alert) bool
	router         func(model.Alert) (emit bool, synth *model.Alert)
	routingMu      sync.RWMutex
	acceptMu       sync.RWMutex
	senders        sync.WaitGroup
	sealed         bool
	stopping       atomic.Bool
	runOnce        sync.Once
	done           chan struct{}
	deliveryCtx    context.Context
	cancelDelivery context.CancelFunc
	closeMu        sync.Mutex
	closeErr       error
	log            *slog.Logger
}

// NewBus creates a bus with the given sinks and a queue capacity.
//
// A capacity of 0 selects the default (4096).
func NewBus(sinks []model.Sink, capacity int, log *slog.Logger) *Bus {
	if capacity <= 0 {
		capacity = 4096
	}
	if log == nil {
		log = slog.Default()
	}
	deliveryCtx, cancelDelivery := context.WithCancel(context.Background())
	return &Bus{
		sinks:          sinks,
		queue:          make(chan model.Alert, capacity),
		log:            log,
		done:           make(chan struct{}),
		deliveryCtx:    deliveryCtx,
		cancelDelivery: cancelDelivery,
	}
}

// SetGate installs an emission predicate. When set, Send drops any
// alert for which gate returns false, incrementing the suppressed
// counter instead of enqueuing. A nil gate (the default) emits
// everything. Safe to call once during startup before Run.
func (b *Bus) SetGate(gate func(model.Alert) bool) {
	b.routingMu.Lock()
	defer b.routingMu.Unlock()
	b.gate = gate
}

// SetRouter installs a routing function richer than SetGate: it returns
// whether to emit the original alert AND an optional synthesized alert
// to ALSO enqueue (e.g. a verdict.incident produced by correlating
// several signals). The synthesized alert is enqueued directly, NOT
// re-routed (no recursion). A router takes precedence over a gate.
func (b *Bus) SetRouter(r func(model.Alert) (bool, *model.Alert)) {
	b.routingMu.Lock()
	defer b.routingMu.Unlock()
	b.router = r
}

// Send enqueues an alert. Returns true if accepted, false if dropped.
//
// CRITICAL: callers continue to mutate event.Tags after this returns
// (downstream pipeline enrichment runs in the same goroutine). The
// bus must take a SNAPSHOT of the tags map here, otherwise sinks
// JSON-marshalling the event will race with pipeline writes —
// observed crashes "fatal error: concurrent map iteration and map
// write" during attack-sim runs on prod (2026-05-23).
func (b *Bus) Send(a model.Alert) bool {
	b.acceptMu.RLock()
	if b.sealed {
		b.acceptMu.RUnlock()
		b.submitted.Add(1)
		b.dropped.Add(1)
		return false
	}
	// Register before releasing the acceptance lock so shutdown can join all
	// in-flight routing callbacks before their backing stores are closed.
	b.senders.Add(1)
	b.acceptMu.RUnlock()
	defer b.senders.Done()
	b.routingMu.RLock()
	router, gate := b.router, b.gate
	b.routingMu.RUnlock()
	if router != nil {
		emit, synth := router(a)
		if synth != nil {
			b.enqueue(*synth) // direct; never re-routed
		}
		if !emit {
			b.suppressed.Add(1)
			return false
		}
		return b.enqueue(a)
	}
	if gate != nil && !gate(a) {
		b.suppressed.Add(1)
		return false
	}
	return b.enqueue(a)
}

// enqueue snapshots tags and does the non-blocking channel send. Returns
// true if accepted, false if dropped (queue full).
func (b *Bus) enqueue(a model.Alert) bool {
	b.submitted.Add(1)
	b.acceptMu.RLock()
	defer b.acceptMu.RUnlock()
	if b.sealed {
		b.dropped.Add(1)
		return false
	}
	if a.Event.Tags != nil {
		snap := make(map[string]string, len(a.Event.Tags))
		for k, v := range a.Event.Tags {
			snap[k] = v
		}
		a.Event.Tags = snap
	}
	select {
	case b.queue <- a:
		b.accepted.Add(1)
		return true
	default:
		b.dropped.Add(1)
		return false
	}
}

// Dropped returns the running count of dropped alerts.
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }

// Suppressed returns the running count of alerts dropped by the gate
// (distinct from Dropped, which counts queue-full drops).
func (b *Bus) Suppressed() uint64 { return b.suppressed.Load() }

// Run pumps the queue into every sink until ctx is cancelled.
//
// Each sink gets its own worker goroutine and bounded buffer, so a slow
// sink (e.g. a webhook POST blocking on a 5s timeout) backs up only its
// own buffer and cannot stall the pump or the other sinks. When a sink's
// buffer is full its alert is dropped and sinkDropped is incremented —
// the bus does not block, by design; sinks that need durability layer it
// themselves.
//
// Sink errors are logged at warn level; the bus does not retry.
func (b *Bus) Run(ctx context.Context) {
	b.Start(ctx)
	<-b.done
}

// Start launches the pump once, synchronously claiming ownership before it
// returns. Run remains the blocking compatibility entrypoint.
func (b *Bus) Start(ctx context.Context) {
	b.runOnce.Do(func() { go b.run(ctx) })
}

func (b *Bus) seal() {
	b.acceptMu.Lock()
	defer b.acceptMu.Unlock()
	if !b.sealed {
		b.sealed = true
		b.stopping.Store(true)
		close(b.queue)
	}
}

func (b *Bus) run(ctx context.Context) {
	defer close(b.done)
	defer b.cancelDelivery()
	// Parent cancellation initiates a bounded drain rather than canceling
	// deliveries immediately and losing the accepted tail of the queue.
	stopWatch := context.AfterFunc(ctx, func() {
		b.seal()
		timer := time.AfterFunc(10*time.Second, b.cancelDelivery)
		defer timer.Stop()
		<-b.done
	})
	defer stopWatch()

	// Per-sink buffered queue + worker. Buffer matches the main queue so a
	// transient sink stall is absorbed rather than immediately lossy.
	sinkChans := make([]chan model.Alert, len(b.sinks))
	var workers sync.WaitGroup
	for i, s := range b.sinks {
		ch := make(chan model.Alert, cap(b.queue))
		sinkChans[i] = ch
		workers.Add(1)
		go func(s model.Sink, ch chan model.Alert) {
			defer workers.Done()
			defer func() {
				if err := s.Close(); err != nil {
					b.closeMu.Lock()
					b.closeErr = errors.Join(b.closeErr, fmt.Errorf("close sink %s: %w", s.Name(), err))
					b.closeMu.Unlock()
				}
			}()
			for a := range ch {
				if b.deliveryCtx.Err() != nil {
					b.sinkDropped.Add(1)
					continue
				}
				if err := s.Send(b.deliveryCtx, a); err != nil {
					b.sinkFailed.Add(1)
					b.log.Warn("sink send failed", "sink", s.Name(), "err", err)
				} else {
					b.sinkSucceeded.Add(1)
				}
			}
		}(s, ch)
	}

	for a := range b.queue {
		for _, ch := range sinkChans {
			b.sinkAttempts.Add(1)
			if b.stopping.Load() {
				// On shutdown allow queued deliveries to finish without
				// overflowing each sink's bounded queue.
				select {
				case ch <- a:
				case <-b.deliveryCtx.Done():
					b.sinkDropped.Add(1)
				}
			} else {
				select {
				case ch <- a:
				default:
					b.sinkDropped.Add(1)
				}
			}
		}
	}
	b.senders.Wait()
	for _, ch := range sinkChans {
		close(ch)
	}
	workers.Wait()
}

// SinkDropped returns the running count of alerts dropped because a
// sink's own buffer was full (a slow/stalled sink), distinct from the
// queue-full Dropped and gate Suppressed counters.
func (b *Bus) SinkDropped() uint64 { return b.sinkDropped.Load() }

// SinkFailed counts attempted deliveries that returned an error, including
// canceled deliveries. These are separate from queue-capacity drops.
func (b *Bus) SinkFailed() uint64 { return b.sinkFailed.Load() }

// Stats exposes queue pressure and distinct loss causes without scanning logs.
type Stats struct {
	Submitted     uint64 `json:"submitted"`
	Accepted      uint64 `json:"accepted"`
	Dropped       uint64 `json:"dropped"`
	Suppressed    uint64 `json:"suppressed"`
	SinkAttempts  uint64 `json:"sink_attempts"`
	SinkSucceeded uint64 `json:"sink_succeeded"`
	SinkDropped   uint64 `json:"sink_dropped"`
	SinkFailed    uint64 `json:"sink_failed"`
	QueueDepth    int    `json:"queue_depth"`
	QueueCapacity int    `json:"queue_capacity"`
}

func (b *Bus) Stats() Stats {
	return Stats{
		Submitted: b.submitted.Load(), Accepted: b.accepted.Load(),
		Dropped: b.Dropped(), Suppressed: b.Suppressed(),
		SinkAttempts: b.sinkAttempts.Load(), SinkSucceeded: b.sinkSucceeded.Load(), SinkDropped: b.SinkDropped(),
		SinkFailed: b.SinkFailed(), QueueDepth: len(b.queue), QueueCapacity: cap(b.queue),
	}
}

// Wait blocks until Run returns. Useful in tests.
func (b *Bus) Wait() { <-b.done }

// Shutdown rejects new alerts, drains accepted work, and waits for sink
// workers to close their own sinks. A deadline cancels cooperative deliveries;
// a sink that ignores cancellation is never closed underneath an active Send.
func (b *Bus) Shutdown(ctx context.Context) error {
	b.seal()
	b.Start(context.Background())
	select {
	case <-b.done:
		b.closeMu.Lock()
		defer b.closeMu.Unlock()
		return b.closeErr
	case <-ctx.Done():
		b.cancelDelivery()
		return ctx.Err()
	}
}

// Close is the compatibility entrypoint with a ten-second drain budget.
func (b *Bus) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Shutdown(ctx); err != nil {
		b.log.Warn("alert bus shutdown incomplete", "err", err)
	}
}
