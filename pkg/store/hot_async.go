package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Default async-writer tuning. The hot store is a recent-events cache, so the
// queue is smaller than the coldstore's; batching keeps SQLite transaction
// overhead off the per-event path.
const (
	hotWriteCapDefault    = 65536
	hotWriteBatchDefault  = 512
	hotWriteFlushInterval = 250 * time.Millisecond
)

// StartWriter enables the async write-behind path and launches the writer
// goroutine. Callers then use Submit instead of Insert. Safe to call once;
// subsequent calls are no-ops. The writer runs until ctx is cancelled or Close
// is called, whichever comes first. Cancellation seals Submit and drains all
// accepted events; the owner must still call Close/Shutdown to release the DB.
//
// bufCap is the in-memory queue capacity; <= 0 selects the default.
func (h *HotStore) StartWriter(ctx context.Context, bufCap int) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if h.writerOn.Load() || h.stopping {
		return
	}
	if bufCap <= 0 {
		bufCap = hotWriteCapDefault
	}
	h.writeCap = bufCap
	h.wake = make(chan struct{}, 1)
	h.writeDone = make(chan struct{})
	h.writeQ = make([]model.Event, 0, bufCap)
	h.writerOn.Store(true) // publish only after all writer state is initialized
	stopCancel := context.AfterFunc(ctx, func() {
		h.writeMu.Lock()
		h.stopping = true
		h.nudge()
		h.writeMu.Unlock()
	})
	go func() {
		defer stopCancel()
		h.runWriter(ctx)
	}()
}

// Submit enqueues an event for asynchronous persistence. It never blocks: if
// the queue is full it drops the OLDEST queued event and bumps the drop
// counter. When the writer is not running, Submit falls back to a synchronous
// Insert so behaviour is correct even if StartWriter was never called.
// After cancellation/shutdown, submissions are rejected and counted as dropped.
// The caller must not mutate the event's Tags during the call; mutations after
// return cannot affect the persisted snapshot.
func (h *HotStore) Submit(e model.Event) {
	h.submitted.Add(1)
	h.writeMu.Lock()
	if h.stopping {
		h.dropped.Add(1)
		h.writeMu.Unlock()
		return
	}
	if !h.writerOn.Load() {
		h.syncWrites.Add(1)
		h.writeMu.Unlock()
		defer h.syncWrites.Done()
		if err := h.Insert(context.Background(), e); err != nil {
			h.dropped.Add(1)
		} else {
			h.written.Add(1)
		}
		return
	}
	// Snapshot the Tags map. Submit takes the Event by value, but Event.Tags
	// is a map — the copy shares the same underlying map, and the pipeline
	// dispatch goroutine keeps stamping tags onto it after Submit returns while
	// the writer goroutine json.Marshals it in writeBatch. Without an owned
	// copy the two race → fatal "concurrent map iteration and map write"
	// (observed live on vps-4, 2026-07-02). Mirrors coldstore.Submit.
	if e.Tags != nil {
		tags := make(map[string]string, len(e.Tags))
		for k, v := range e.Tags {
			tags[k] = v
		}
		e.Tags = tags
	}
	// These fields are not persisted by this store. Do not retain caller-owned
	// mutable payloads in the asynchronous snapshot.
	e.Raw, e.ProcTree = nil, nil
	if len(h.writeQ) >= h.writeCap {
		h.writeQ[0] = model.Event{}
		h.writeQ = h.writeQ[1:] // drop oldest
		h.dropped.Add(1)
	}
	h.writeQ = append(h.writeQ, e)
	full := len(h.writeQ) >= hotWriteBatchDefault
	if full {
		h.nudge()
	}
	h.writeMu.Unlock()
}

// nudge wakes the writer without blocking (buffered-1 channel, coalesced).
func (h *HotStore) nudge() {
	if h.wake == nil {
		return
	}
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// WriteStats counts Submit attempts, committed rows, and lost rows (overflow,
// rejected submissions, and persistence failures), including synchronous Submit.
// Direct Insert calls are excluded. Counters are monotonic, independently read;
// after shutdown and producers finish, submitted == written + dropped.
func (h *HotStore) WriteStats() (submitted, written, dropped uint64) {
	return h.submitted.Load(), h.written.Load(), h.dropped.Load()
}

// QueueStats returns pending queue depth (excluding the active batch) and
// capacity. Both are zero before StartWriter.
func (h *HotStore) QueueStats() (depth, capacity int) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	return len(h.writeQ), h.writeCap
}

func (h *HotStore) runWriter(ctx context.Context) {
	defer close(h.writeDone)
	t := time.NewTicker(hotWriteFlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			h.writeMu.Lock()
			h.stopping = true
			h.writeMu.Unlock()
			h.drainAll()
			return
		case <-h.wake:
		case <-t.C:
		}
		h.flushOnce()
		h.writeMu.Lock()
		stopping := h.stopping
		if len(h.writeQ) > 0 {
			h.nudge()
		}
		h.writeMu.Unlock()
		if stopping {
			h.drainAll()
			return
		}
	}
}

// drainAll flushes the entire queue in batches until it is empty.
func (h *HotStore) drainAll() {
	for h.flushOnce() > 0 {
	}
}

// flushOnce pulls up to one batch off the queue and writes it in a single
// transaction. Returns the number of rows removed, including failed rows.
func (h *HotStore) flushOnce() int {
	h.writeMu.Lock()
	if len(h.writeQ) == 0 {
		h.writeMu.Unlock()
		return 0
	}
	n := hotWriteBatchDefault
	if n > len(h.writeQ) {
		n = len(h.writeQ)
	}
	batch := make([]model.Event, n)
	copy(batch, h.writeQ[:n])
	clear(h.writeQ[:n])
	h.writeQ = h.writeQ[n:]
	h.writeMu.Unlock()

	if err := h.writeBatch(batch); err != nil {
		if h.writerErr == nil {
			h.writerErr = err
		}
		// Persistence is best-effort here: the cold store and forensic chain
		// hold the durable copy. Count the loss rather than blocking or
		// crashing the writer goroutine.
		h.dropped.Add(uint64(len(batch)))
		return len(batch) // still made progress on the queue
	}
	h.written.Add(uint64(len(batch)))
	return len(batch)
}

// writeBatch inserts all rows in a single transaction.
func (h *HotStore) writeBatch(rows []model.Event) error {
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
		INSERT INTO events (id, ts, sensor, severity, host, pid, comm, image, rule, tags, chain_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, e := range rows {
		tagJSON, _ := json.Marshal(e.Tags)
		if _, err := stmt.Exec(
			e.ID.String(), e.Time.UnixNano(), e.Sensor, e.Severity.String(),
			e.Host, e.PID, e.Comm, e.Image, e.Rule, string(tagJSON), chainIDColumn(e),
		); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}
	_ = stmt.Close()
	return tx.Commit()
}
