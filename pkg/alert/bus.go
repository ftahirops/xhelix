package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
)

type queuedAlert struct {
	alert model.Alert
	bytes int64
}

// Bus is a bounded fan-out channel into one or more sinks.
//
// Send is non-blocking: when the queue is full the alert is dropped
// and the drop counter is incremented. Sensors must never block on
// alert delivery.
type Bus struct {
	sinks             []model.Sink
	queue             chan queuedAlert
	dropped           atomic.Uint64
	submitted         atomic.Uint64
	accepted          atomic.Uint64
	sinkAttempts      atomic.Uint64
	sinkSucceeded     atomic.Uint64
	suppressed        atomic.Uint64
	sinkDropped       atomic.Uint64
	sinkFailed        atomic.Uint64
	gate              func(model.Alert) bool
	router            func(model.Alert) (emit bool, synth *model.Alert)
	routingMu         sync.RWMutex
	acceptMu          sync.RWMutex
	senders           sync.WaitGroup
	sealed            bool
	stopping          atomic.Bool
	runOnce           sync.Once
	done              chan struct{}
	deliveryCtx       context.Context
	cancelDelivery    context.CancelFunc
	closeMu           sync.Mutex
	closeErr          error
	log               *slog.Logger
	inventory         *budget.Inventory
	inventoryMu       sync.Mutex
	inventoryBytes    int64
	inventoryItems    uint64
	inventoryErr      error
	inventoryRejected uint64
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
		queue:          make(chan queuedAlert, capacity),
		log:            log,
		done:           make(chan struct{}),
		deliveryCtx:    deliveryCtx,
		cancelDelivery: cancelDelivery,
	}
}

// NewBusWithInventory creates a bus that reserves alert payload bytes for the
// main and per-sink queues. Budget pressure is reported as explicit alert
// loss; it never blocks the sensor's Send path.
func NewBusWithInventory(sinks []model.Sink, capacity int, log *slog.Logger, inventory *budget.Inventory) (*Bus, error) {
	if inventory == nil {
		return nil, errors.New("alert bus inventory unavailable")
	}
	if capacity <= 0 {
		capacity = 4096
	}
	if capacity > maxInventoryQueueCap || len(sinks) > maxInventorySinks {
		return nil, errors.New("alert bus inventory queue bounds exceeded")
	}
	if err := registerAlertInventoryCeiling(inventory, budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return nil, err
	}
	itemsLimit := uint64(capacity)*(uint64(len(sinks))+1) + uint64(len(sinks))
	if err := registerAlertInventoryCeiling(inventory, busQueueItemsResource, "alerts", itemsLimit); err != nil {
		return nil, err
	}
	b := NewBus(sinks, capacity, log)
	b.inventory = inventory
	return b, nil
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

// EmitDirect enqueues an already-synthesized alert without routing it (the
// same path as the router's synthesized alert). It is safe to call from inside
// the router: Send does not hold the acceptance lock while routing. Returns
// false when the alert was dropped (queue full or bus sealed).
func (b *Bus) EmitDirect(a model.Alert) bool { return b.enqueue(a) }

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
	var payloadBytes int64
	if b.inventory != nil {
		var err error
		payloadBytes, err = estimateAlertPayloadBytes(a)
		if err != nil {
			b.inventoryMu.Lock()
			b.inventoryRejected++
			b.inventoryMu.Unlock()
			b.dropped.Add(1)
			return false
		}
		if !b.adjustQueuedInventory(payloadBytes, 1) {
			b.dropped.Add(1)
			return false
		}
		snapshot, snapshotErr := snapshotAlert(a)
		if snapshotErr != nil {
			b.adjustQueuedInventory(-payloadBytes, -1)
			b.inventoryMu.Lock()
			b.inventoryRejected++
			b.inventoryMu.Unlock()
			b.dropped.Add(1)
			return false
		}
		a = snapshot
	} else {
		a = snapshotAlertTags(a)
	}
	select {
	case b.queue <- queuedAlert{alert: a, bytes: payloadBytes}:
		b.accepted.Add(1)
		return true
	default:
		if b.inventory != nil {
			b.adjustQueuedInventory(-payloadBytes, -1)
		}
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
	sinkChans := make([]chan queuedAlert, len(b.sinks))
	var workers sync.WaitGroup
	for i, s := range b.sinks {
		ch := make(chan queuedAlert, cap(b.queue))
		sinkChans[i] = ch
		workers.Add(1)
		go func(s model.Sink, ch chan queuedAlert) {
			defer workers.Done()
			defer func() {
				if err := s.Close(); err != nil {
					b.closeMu.Lock()
					b.closeErr = errors.Join(b.closeErr, fmt.Errorf("close sink %s: %w", s.Name(), err))
					b.closeMu.Unlock()
				}
			}()
			for queued := range ch {
				if b.deliveryCtx.Err() != nil {
					b.sinkDropped.Add(1)
					if b.inventory != nil {
						b.adjustQueuedInventory(-queued.bytes, -1)
					}
					continue
				}
				if err := s.Send(b.deliveryCtx, queued.alert); err != nil {
					b.sinkFailed.Add(1)
					b.log.Warn("sink send failed", "sink", s.Name(), "err", err)
				} else {
					b.sinkSucceeded.Add(1)
				}
				if b.inventory != nil {
					b.adjustQueuedInventory(-queued.bytes, -1)
				}
			}
		}(s, ch)
	}

	for queued := range b.queue {
		for _, ch := range sinkChans {
			b.sinkAttempts.Add(1)
			if b.inventory != nil && !b.adjustQueuedInventory(queued.bytes, 1) {
				b.sinkDropped.Add(1)
				continue
			}
			delivered := false
			item := queued
			if b.stopping.Load() {
				// On shutdown allow queued deliveries to finish without
				// overflowing each sink's bounded queue.
				select {
				case ch <- item:
					delivered = true
				case <-b.deliveryCtx.Done():
					b.sinkDropped.Add(1)
				}
			} else {
				select {
				case ch <- item:
					delivered = true
				default:
					b.sinkDropped.Add(1)
				}
			}
			if b.inventory != nil && !delivered {
				b.adjustQueuedInventory(-queued.bytes, -1)
			}
		}
		if b.inventory != nil {
			b.adjustQueuedInventory(-queued.bytes, -1)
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
	Submitted         uint64 `json:"submitted"`
	Accepted          uint64 `json:"accepted"`
	Dropped           uint64 `json:"dropped"`
	Suppressed        uint64 `json:"suppressed"`
	SinkAttempts      uint64 `json:"sink_attempts"`
	SinkSucceeded     uint64 `json:"sink_succeeded"`
	SinkDropped       uint64 `json:"sink_dropped"`
	SinkFailed        uint64 `json:"sink_failed"`
	QueueDepth        int    `json:"queue_depth"`
	QueueCapacity     int    `json:"queue_capacity"`
	InventoryBlocked  bool   `json:"inventory_blocked"`
	InventoryRejected uint64 `json:"inventory_rejected"`
	InventoryDegraded bool   `json:"inventory_degraded"`
}

func (b *Bus) Stats() Stats {
	b.inventoryMu.Lock()
	blocked, rejected := b.inventoryErr != nil, b.inventoryRejected
	b.inventoryMu.Unlock()
	return Stats{
		Submitted: b.submitted.Load(), Accepted: b.accepted.Load(),
		Dropped: b.Dropped(), Suppressed: b.Suppressed(),
		SinkAttempts: b.sinkAttempts.Load(), SinkSucceeded: b.sinkSucceeded.Load(), SinkDropped: b.SinkDropped(),
		SinkFailed: b.SinkFailed(), QueueDepth: len(b.queue), QueueCapacity: cap(b.queue), InventoryBlocked: blocked, InventoryRejected: rejected, InventoryDegraded: blocked || rejected > 0,
	}
}

func (b *Bus) adjustQueuedInventory(byteDelta int64, itemDelta int64) bool {
	if b.inventory == nil {
		return true
	}
	b.inventoryMu.Lock()
	defer b.inventoryMu.Unlock()
	if b.inventoryErr != nil {
		return false
	}
	nextBytes := b.inventoryBytes + byteDelta
	nextItems := int64(b.inventoryItems) + itemDelta
	if nextBytes < 0 || nextItems < 0 {
		b.inventoryErr = errors.New("alert bus inventory accounting underflow")
		return false
	}
	if err := adjustAlertInventory(b.inventory, b.inventoryBytes, b.inventoryItems, nextBytes, uint64(nextItems), busQueueItemsResource); err != nil {
		if errors.Is(err, budget.ErrCapacityExceeded) {
			b.inventoryRejected++
			return false
		}
		b.inventoryErr = fmt.Errorf("alert bus inventory accounting failed: %w", err)
		return false
	}
	b.inventoryBytes, b.inventoryItems = nextBytes, uint64(nextItems)
	return true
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
