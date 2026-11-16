package alert

import (
	"context"
	"errors"
	"sync"

	"github.com/xhelix/xhelix/pkg/budget"

	"github.com/xhelix/xhelix/pkg/model"
)

// RingSink is an in-memory ring buffer of recent alerts. Used by the
// TUI Alerts view to render a live timeline without re-reading the
// daily JSONL file. Independent of file/stdout/webhook sinks; safe
// to enable always.
//
// Capacity defaults to 1024. Newer alerts evict the oldest.
type RingSink struct {
	mu                sync.RWMutex
	buf               []ringEntry
	cap               int
	inventory         *budget.Inventory
	inventoryBytes    int64
	inventoryErr      error
	inventoryRejected uint64
}

type ringEntry struct {
	alert model.Alert
	bytes int64
}

// NewRingSink returns a sink with the given capacity (≤0 → 1024).
func NewRingSink(capacity int) *RingSink {
	if capacity <= 0 {
		capacity = 1024
	}
	return &RingSink{cap: capacity, buf: make([]ringEntry, 0, capacity)}
}

// NewRingSinkWithInventory accounts each retained alert payload and reserves
// before insertion or replacement. A rejected sink entry returns an error so
// Bus health exposes the loss while other sinks continue receiving the alert.
func NewRingSinkWithInventory(capacity int, inventory *budget.Inventory) (*RingSink, error) {
	if inventory == nil {
		return nil, errors.New("alert ring inventory unavailable")
	}
	if capacity <= 0 {
		capacity = 1024
	}
	if capacity > maxInventoryQueueCap {
		return nil, errors.New("alert ring inventory capacity exceeded")
	}
	if err := registerAlertInventoryCeiling(inventory, budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return nil, err
	}
	if err := registerAlertInventoryCeiling(inventory, ringEntriesResource, "alerts", uint64(capacity)); err != nil {
		return nil, err
	}
	return &RingSink{cap: capacity, buf: make([]ringEntry, 0, capacity), inventory: inventory}, nil
}

// Name implements model.Sink.
func (r *RingSink) Name() string { return "ring" }

// Close releases retained inventory reservations for inventory-backed rings.
func (r *RingSink) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inventory == nil || len(r.buf) == 0 {
		return nil
	}
	if r.inventoryErr != nil {
		return r.inventoryErr
	}
	if err := adjustAlertInventory(r.inventory, r.inventoryBytes, uint64(len(r.buf)), 0, 0, ringEntriesResource); err != nil {
		r.inventoryErr = err
		return err
	}
	r.buf = r.buf[:0]
	r.inventoryBytes = 0
	return nil
}

// Send pushes onto the ring, evicting the oldest when full.
func (r *RingSink) Send(_ context.Context, a model.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var payloadBytes int64
	if r.inventory != nil {
		if r.inventoryErr != nil {
			return r.inventoryErr
		}
		var err error
		payloadBytes, err = estimateAlertPayloadBytes(a)
		if err != nil {
			r.inventoryRejected++
			return err
		}
	}
	if len(r.buf) < r.cap {
		if r.inventory != nil {
			if err := r.adjustInventory(payloadBytes, 1); err != nil {
				return err
			}
			snapshot, err := snapshotAlert(a)
			if err != nil {
				r.inventoryRejected++
				return errors.Join(err, r.adjustInventory(-payloadBytes, -1))
			}
			a = snapshot
		}
		r.buf = append(r.buf, ringEntry{alert: a, bytes: payloadBytes})
		return nil
	}
	if r.inventory != nil {
		old := r.buf[0].bytes
		if err := r.adjustInventory(payloadBytes-old, 0); err != nil {
			return err
		}
		snapshot, err := snapshotAlert(a)
		if err != nil {
			r.inventoryRejected++
			return errors.Join(err, r.adjustInventory(old-payloadBytes, 0))
		}
		a = snapshot
	}
	// Slide left by one, append new.
	copy(r.buf, r.buf[1:])
	r.buf[len(r.buf)-1] = ringEntry{alert: a, bytes: payloadBytes}
	return nil
}

// Snapshot returns a copy of the ring, newest last. Caller-owned.
func (r *RingSink) Snapshot() []model.Alert {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]model.Alert, len(r.buf))
	for i := range r.buf {
		out[i] = r.buf[i].alert
	}
	return out
}

func (r *RingSink) adjustInventory(byteDelta int64, itemDelta int64) error {
	if r.inventory == nil {
		return nil
	}
	nextBytes := r.inventoryBytes + byteDelta
	nextItems := int64(len(r.buf)) + itemDelta
	if nextBytes < 0 || nextItems < 0 {
		r.inventoryErr = errors.New("alert ring inventory accounting underflow")
		return r.inventoryErr
	}
	if err := adjustAlertInventory(r.inventory, r.inventoryBytes, uint64(len(r.buf)), nextBytes, uint64(nextItems), ringEntriesResource); err != nil {
		if errors.Is(err, budget.ErrCapacityExceeded) {
			r.inventoryRejected++
			return err
		}
		r.inventoryErr = err
		return err
	}
	r.inventoryBytes = nextBytes
	return nil
}

// Count returns the number of alerts currently held.
func (r *RingSink) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.buf)
}

type RingStats struct {
	Retained          int
	Capacity          int
	InventoryBlocked  bool
	InventoryRejected uint64
	Degraded          bool
}

func (r *RingSink) Stats() RingStats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return RingStats{Retained: len(r.buf), Capacity: r.cap, InventoryBlocked: r.inventoryErr != nil, InventoryRejected: r.inventoryRejected, Degraded: r.inventoryErr != nil || r.inventoryRejected > 0}
}
