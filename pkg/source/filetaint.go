package source

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/lineage"
)

// FileProvenance is the bounded per-path provenance record. Stored in
// the in-memory tracker for active sessions; the v2 source-lineage
// architecture says we must NOT permanently tag every file with full
// graph detail. RecordedAt drives TTL eviction.
type FileProvenance struct {
	// LastWriterPrimary is the writer's PrimarySource at write time.
	// Used as the canonical "who last touched this" hint for operator
	// display and quick scoring.
	LastWriterPrimary lineage.LineageID

	// Set is the writer's full CausalSet at write time, bounded to
	// CausalSetCap. A reader that picks up this file MergeCausalSet's
	// this into its own provenance.
	Set CausalSet

	// SetHash is the order-independent fingerprint of Set. Used as
	// the writer_source_set_hash provenance tag for file-mediated
	// causality without copying the full set everywhere.
	SetHash uint64

	// RecordedAt is the wall-clock time of the recorded write. Drives
	// TTL eviction in SweepOlderThan.
	RecordedAt time.Time
}

// FileTaint is the bounded in-memory tracker of per-path provenance.
//
// Operations:
//
//   - RecordWrite(path, primary, set, t)  — called on FIM write events
//     for tracked high-value paths. Overwrites any prior record (writes
//     are append-style: the last writer is the relevant one).
//   - Lookup(path) — called on file-read events to fetch the writer's
//     CausalSet for taint inheritance.
//
// The tracker is bounded by Cap (FIFO eviction of oldest path on
// overflow) and TTL (entries older than the configured horizon are
// dropped on the next SweepOlderThan tick). Both bounds matter — the
// tracker must NEVER grow without limit on a busy server.
//
// Safe for concurrent use.
type FileTaint struct {
	mu              sync.RWMutex
	paths           map[string]*FileProvenance
	order           []string // FIFO insertion order, oldest first
	cap             int
	ttl             time.Duration
	budget          *budget.Inventory
	evictions       uint64
	rejectedWrites  uint64
	accountingFault bool
	loss            atomic.Bool
	writeAttempts   atomic.Uint64
}

const (
	MaxFileTaintCap          = 8192
	MaxFileTaintPathBytes    = 4096
	fileTaintEntryOverhead   = 256 // conservative allowance, not a measured heap size
	fileTaintResourceEntries = "source.filetaint.entries"
	fileTaintResourceBytes   = "source.filetaint.accounted_bytes"
)

// FileTaintStats exposes admitted state, estimated memory charge and any
// provenance coverage loss. The byte charge is a conservative accounting
// estimate, not a direct Go heap measurement.
type FileTaintStats struct {
	WriteAttempts  uint64                    `json:"write_attempts"`
	TrackedPaths   int                       `json:"tracked_paths"`
	MaxPaths       int                       `json:"max_paths"`
	Evictions      uint64                    `json:"evictions"`
	RejectedWrites uint64                    `json:"rejected_writes"`
	Inventory      []budget.ResourceSnapshot `json:"inventory"`
	Health         budget.InventoryHealth    `json:"health"`
}

// DefaultFileTaintCap is the default per-tracker path budget. Tuned for
// "track ~50 high-value paths plus headroom for legitimate operator
// activity". Operators with huge custom watch sets can override via
// NewFileTaint.
const DefaultFileTaintCap = 4096

// DefaultFileTaintTTL is the default TTL for recorded provenance. After
// this horizon a write is considered too old to attribute reads to —
// the writer's session has almost certainly ended and the file has
// likely been touched by other processes since.
const DefaultFileTaintTTL = 24 * time.Hour

// NewFileTaint returns a FileTaint tracker. cap <= 0 selects
// DefaultFileTaintCap; ttl <= 0 selects DefaultFileTaintTTL.
func NewFileTaint(cap int, ttl time.Duration) *FileTaint {
	inv := budget.NewInventory(4)
	_ = inv.RegisterCeiling(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes)
	return NewFileTaintWithInventory(cap, ttl, inv)
}

// NewFileTaintWithInventory places file-taint state under the daemon's shared
// estimated-state budget. The shared inventory can also account for other
// explicitly integrated components; this does not claim to meter all heap use.
func NewFileTaintWithInventory(cap int, ttl time.Duration, inv *budget.Inventory) *FileTaint {
	if cap <= 0 {
		cap = DefaultFileTaintCap
	}
	if cap > MaxFileTaintCap {
		cap = MaxFileTaintCap
	}
	if ttl <= 0 {
		ttl = DefaultFileTaintTTL
	}
	if inv == nil {
		inv = budget.NewInventory(4)
	}
	_ = inv.RegisterCeiling(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes)
	perEntry := uint64(MaxFileTaintPathBytes + CausalSetCap*8 + fileTaintEntryOverhead)
	_ = inv.Register(fileTaintResourceEntries, "entries", uint64(cap))
	_ = inv.Register(fileTaintResourceBytes, "estimated_bytes", uint64(cap)*perEntry)
	return &FileTaint{
		paths:  make(map[string]*FileProvenance, 256),
		order:  make([]string, 0, 256),
		cap:    cap,
		ttl:    ttl,
		budget: inv,
	}
}

// RecordWrite records that path was written by primary+set at t. If
// path already has a record, it is replaced (writes are append-style).
// A primary of 0 with an empty set is treated as "no useful provenance"
// and the call is a no-op.
func (f *FileTaint) RecordWrite(path string, primary lineage.LineageID, set CausalSet, t time.Time) {
	_ = f.RecordWriteChecked(path, primary, set, t)
}

// RecordWriteChecked admits a bounded file provenance entry. Callers can
// distinguish resource exhaustion from a successful update; unknown lookups
// after a rejection must be treated as incomplete attribution.
func (f *FileTaint) RecordWriteChecked(path string, primary lineage.LineageID, set CausalSet, t time.Time) error {
	if path == "" {
		return nil
	}
	if primary == 0 && set.IsEmpty() {
		return nil
	}
	f.writeAttempts.Add(1)
	if len(path) > MaxFileTaintPathBytes {
		f.mu.Lock()
		f.rejectedWrites++
		f.loss.Store(true)
		f.mu.Unlock()
		return fmt.Errorf("file taint path exceeds %d bytes", MaxFileTaintPathBytes)
	}
	if t.IsZero() {
		t = time.Now().UTC()
	}
	rec := &FileProvenance{
		LastWriterPrimary: primary,
		Set:               NewCausalSet(set.Slice()...),
		SetHash:           set.Hash(),
		RecordedAt:        t,
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Replace-in-place if known: keep ordering position the same so
	// FIFO eviction reflects first-seen, not last-seen.
	newCharge := fileTaintCharge(path, rec.Set)
	if old, ok := f.paths[path]; ok {
		oldCharge := fileTaintCharge(path, old.Set)
		if err := f.budget.Adjust(map[string]uint64{fileTaintResourceBytes: oldCharge, budget.EngineEstimatedBytesResource: oldCharge}, map[string]uint64{fileTaintResourceBytes: newCharge, budget.EngineEstimatedBytesResource: newCharge}); err != nil {
			f.rejectedWrites++
			f.accountingFault = true
			f.loss.Store(true)
			return err
		}
		f.paths[path] = rec
		return nil
	}
	// New entry: evict from head if at cap.
	for len(f.paths) >= f.cap && len(f.order) > 0 {
		head := f.order[0]
		if old := f.paths[head]; old != nil {
			if err := f.budget.Adjust(map[string]uint64{
				fileTaintResourceEntries:            1,
				fileTaintResourceBytes:              fileTaintCharge(head, old.Set),
				budget.EngineEstimatedBytesResource: fileTaintCharge(head, old.Set),
			}, nil); err != nil {
				f.rejectedWrites++
				f.accountingFault = true
				f.loss.Store(true)
				return err
			}
		}
		f.order = f.order[1:]
		delete(f.paths, head)
		f.evictions++
		f.loss.Store(true)
	}
	if err := f.budget.Acquire(map[string]uint64{fileTaintResourceEntries: 1, fileTaintResourceBytes: newCharge, budget.EngineEstimatedBytesResource: newCharge}); err != nil {
		f.rejectedWrites++
		f.loss.Store(true)
		return err
	}
	f.paths[path] = rec
	f.order = append(f.order, path)
	return nil
}

func fileTaintCharge(path string, set CausalSet) uint64 {
	return uint64(fileTaintEntryOverhead + len(path) + set.Len()*8)
}

// Lookup returns the provenance for path. Returns (zero, false) if path
// is unknown or its record has expired (TTL). TTL is enforced lazily —
// the entry is left in the map until SweepOlderThan runs, but a stale
// lookup still returns false.
func (f *FileTaint) Lookup(path string) (FileProvenance, bool) {
	if path == "" {
		return FileProvenance{}, false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, ok := f.paths[path]
	if !ok {
		return FileProvenance{}, false
	}
	if time.Since(rec.RecordedAt) > f.ttl {
		return FileProvenance{}, false
	}
	return *rec, true
}

// Size returns the current number of tracked paths.
func (f *FileTaint) Size() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.paths)
}

// Stats returns current accounting and makes FIFO/size loss visible as
// degraded attribution health.
func (f *FileTaint) Stats() FileTaintStats {
	f.mu.RLock()
	tracked, maxPaths := len(f.paths), f.cap
	evictions, rejected, fault := f.evictions, f.rejectedWrites, f.accountingFault
	f.mu.RUnlock()
	inventory, h := f.budget.SnapshotWithHealth()
	if evictions > 0 || rejected > 0 || fault {
		h.Healthy = false
	}
	return FileTaintStats{WriteAttempts: f.writeAttempts.Load(), TrackedPaths: tracked, MaxPaths: maxPaths, Evictions: evictions, RejectedWrites: rejected, Inventory: inventory, Health: h}
}

// HasLoss reports whether this tracker has ever evicted or rejected lineage
// evidence, or encountered an accounting fault. It is a cheap sticky signal
// for the event pipeline to prevent incomplete history from looking complete.
func (f *FileTaint) HasLoss() bool {
	return f == nil || f.loss.Load() || f.budget == nil || !f.budget.Healthy()
}

// SweepOlderThan removes entries with RecordedAt < cutoff. Returns the
// number removed. Caller drives the cadence (typically once per hour).
func (f *FileTaint) SweepOlderThan(cutoff time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	removed := 0
	kept := f.order[:0]
	for _, p := range f.order {
		rec, ok := f.paths[p]
		if !ok {
			continue
		}
		if rec.RecordedAt.Before(cutoff) {
			if err := f.budget.Adjust(map[string]uint64{
				fileTaintResourceEntries:            1,
				fileTaintResourceBytes:              fileTaintCharge(p, rec.Set),
				budget.EngineEstimatedBytesResource: fileTaintCharge(p, rec.Set),
			}, nil); err != nil {
				f.accountingFault = true
				f.loss.Store(true)
				continue
			}
			delete(f.paths, p)
			removed++
			continue
		}
		kept = append(kept, p)
	}
	f.order = kept
	return removed
}
