// Package coldstore is the durable event archive.
//
// Storage format (2026-12-01 rewrite). Events are appended as gzip-compressed
// JSON lines to segment files in a directory, and the directory has a HARD
// byte budget:
//
//	<dir>/ev-<unixnano>.jsonl.gz     one segment, a sequence of gzip members
//
// Why not SQLite any more. The previous store wrote one row per event (full
// tag set as JSON, a random text primary key, three indexes) into one table
// per UTC day. Its size check ran hourly and could only drop WHOLE PAST days,
// never the current one, and a dropped table did not shrink the file. On a
// busy host one day alone was tens of GB: 21 GB in two days (2026-05-24),
// 18 GB in a day (2026-05-25), and 52 GB on vps1 (2026-12-01), which filled
// the disk and took PostgreSQL down. No retention setting could bound it.
//
// What bounds it now:
//   - MaxBytes is enforced after EVERY flush: the oldest segments are deleted
//     until the directory is within budget. Segments are small (at most
//     MaxBytes/8), so the newest data is never the thing that cannot be
//     removed. The directory never exceeds MaxBytes plus one flush.
//   - MinFreeBytes: if the filesystem has less free space than this, the
//     store first deletes its own oldest segments and, if that is not enough,
//     stops writing (events are counted as dropped). It never fills a disk.
//   - Deleting a file returns its space at once; there is nothing to vacuum.
//
// Size. Repetitive JSON compresses about tenfold, and the random event id
// (incompressible, and never returned by Query) is no longer stored.
//
// The write-behind queue is unchanged: Submit never blocks the caller, and
// on overflow the OLDEST queued event is dropped.
package coldstore

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const (
	// DefaultMaxBytes is the archive budget when Options.MaxBytes is 0.
	DefaultMaxBytes int64 = 1 << 30
	// DefaultMinFreeBytes is the free-space floor when Options.MinFreeBytes is 0.
	DefaultMinFreeBytes int64 = 2 << 30
	maxSegmentBytes     int64 = 16 << 20
	minSegmentBytes     int64 = 64 << 10
	segPrefix                 = "ev-"
	segSuffix                 = ".jsonl.gz"
)

// Options configures the Store.
type Options struct {
	// Path names the archive. For compatibility it may be the old database
	// file path (".../cold.db"): the archive directory is then ".../cold".
	// The old file is never opened, changed or deleted. Required.
	Path string

	// QueueSize is the in-memory write-behind queue capacity.
	// Submit drops the oldest entry when full. Default: 262144 (256k).
	QueueSize int

	// BatchSize is the maximum events per flush. Default: 1000.
	BatchSize int

	// FlushInterval forces a flush even if the batch is not full.
	// Default: 1 s.
	FlushInterval time.Duration

	// RetentionDays: segments older than this are deleted by DropOldDays.
	// 0 = default (14 days). Negative = no age pruning (the byte budget
	// still applies).
	RetentionDays int

	// MaxBytes is the hard budget for the archive directory.
	// 0 = DefaultMaxBytes. It cannot be disabled.
	MaxBytes int64

	// MinFreeBytes is the filesystem free-space floor below which the store
	// prunes itself and then stops writing. 0 = DefaultMinFreeBytes;
	// negative = no floor (tests).
	MinFreeBytes int64

	// Owner names the workload an event belongs to ("" = none). When set,
	// every owner gets its own segments and the byte budget is shared
	// fairly (budget.go): a noisy owner cannot evict the others' history.
	// It runs on the flusher goroutine and must be cheap and safe for
	// concurrent use.
	Owner func(*model.Event) string
}

type segment struct {
	owner string // "" = unowned; otherwise sanitised workload name (budget.go)
	open  bool   // created by this process and still appendable (one per owner)
	mod   int64  // file mtime (unix ns) for segments found at startup: an upper bound on their newest event
	name  string
	start int64 // unix nanoseconds at creation (from the name)
	size  int64
	// minT/maxT bound the event times in the segment once known. They are
	// tracked while the segment is written, and learned by the first full
	// scan for segments loaded from disk (sealed: never appended to again).
	minT, maxT int64
	known      bool
}

// Store is the cold-store handle. Construct with New, call Start to
// begin flushing, Submit per event, Close on shutdown.
type Store struct {
	dir  string
	path string

	queueSize     int
	batchSize     int
	flushInterval time.Duration
	retentionDays int
	maxBytes      int64
	segBytes      int64
	minFree       int64
	owner         func(*model.Event) string
	ownerStat     map[string]*ownerCounters // guarded by segMu

	queueMu   sync.Mutex
	queue     []*model.Event // ring buffer-ish — append, drop-oldest on overflow
	wake      chan struct{}
	errMu     sync.Mutex // guards lastErr/lastErrAt/lastLogAt
	lastErr   string
	lastErrAt time.Time
	lastLogAt time.Time
	flushMu   sync.Mutex // serialize batches, including final drain
	flushErr  error      // first persistence error, guarded by flushMu

	// Segment state. segs is sorted oldest first; the last one is active.
	segMu sync.Mutex
	segs  []segment
	total int64

	// Counters.
	submitted  atomic.Uint64
	dropped    atomic.Uint64
	written    atomic.Uint64
	batches    atomic.Uint64
	flushErrs  atomic.Uint64
	rotations  atomic.Uint64
	pruned     atomic.Uint64 // segments deleted for the byte budget / free floor / age
	diskRefuse atomic.Uint64 // events refused because the disk is below MinFreeBytes

	started     atomic.Bool
	closed      atomic.Bool
	done        chan struct{}
	flusherDone chan struct{}
	closeOnce   sync.Once
	closeDone   chan struct{}
	closeErr    error
}

// archiveDir maps Options.Path to the segment directory.
func archiveDir(path string) string {
	if strings.HasSuffix(path, ".db") {
		return strings.TrimSuffix(path, ".db")
	}
	return path
}

// New prepares the archive directory and loads the existing segments. It
// does not start the flusher — call Start.
func New(opts Options) (*Store, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("coldstore: Path is required")
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 256 * 1024
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 1000
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	if opts.RetentionDays == 0 {
		opts.RetentionDays = 14
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.MinFreeBytes == 0 {
		opts.MinFreeBytes = DefaultMinFreeBytes
	}
	seg := opts.MaxBytes / 8
	if seg > maxSegmentBytes {
		seg = maxSegmentBytes
	}
	if seg < minSegmentBytes {
		seg = minSegmentBytes
	}
	if seg > opts.MaxBytes {
		seg = opts.MaxBytes
	}
	dir := archiveDir(opts.Path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("coldstore: create %s: %w", dir, err)
	}
	s := &Store{
		dir:           dir,
		path:          opts.Path,
		queueSize:     opts.QueueSize,
		batchSize:     opts.BatchSize,
		flushInterval: opts.FlushInterval,
		retentionDays: opts.RetentionDays,
		maxBytes:      opts.MaxBytes,
		segBytes:      seg,
		minFree:       opts.MinFreeBytes,
		owner:         opts.Owner,
		ownerStat:     map[string]*ownerCounters{},
		queue:         make([]*model.Event, 0, opts.QueueSize),
		done:          make(chan struct{}),
		flusherDone:   make(chan struct{}),
		closeDone:     make(chan struct{}),
		wake:          make(chan struct{}, 1),
	}
	if err := s.loadSegments(); err != nil {
		return nil, err
	}
	s.segMu.Lock()
	s.enforceBudgetLocked()
	s.segMu.Unlock()
	return s, nil
}

// parseSegment reads "ev-<ns>.jsonl.gz" (unowned) or "ev-<ns>.<owner>.jsonl.gz".
func parseSegment(name string) (start int64, owner string, ok bool) {
	if !strings.HasPrefix(name, segPrefix) || !strings.HasSuffix(name, segSuffix) {
		return 0, "", false
	}
	mid := name[len(segPrefix) : len(name)-len(segSuffix)]
	num := mid
	if i := strings.IndexByte(mid, '.'); i >= 0 {
		num, owner = mid[:i], mid[i+1:]
		if owner == "" || sanitizeOwner(owner) != owner {
			return 0, "", false
		}
	}
	n, err := strconv.ParseInt(num, 10, 64)
	return n, owner, err == nil && n > 0
}

func (s *Store) loadSegments() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("coldstore: list %s: %w", s.dir, err)
	}
	for _, e := range entries {
		start, owner, ok := parseSegment(e.Name())
		if !ok || e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		s.segs = append(s.segs, segment{name: e.Name(), start: start, size: info.Size(), owner: owner, mod: info.ModTime().UnixNano()})
		s.total += info.Size()
	}
	sort.Slice(s.segs, func(i, j int) bool { return s.segs[i].start < s.segs[j].start })
	return nil
}

// Start launches the flusher goroutine. Safe to call once.
func (s *Store) Start(ctx context.Context) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if s.started.Load() || s.closed.Load() {
		return
	}
	s.started.Store(true)
	stopCancel := context.AfterFunc(ctx, func() {
		s.queueMu.Lock()
		s.sealLocked()
		s.queueMu.Unlock()
	})
	go func() {
		defer stopCancel()
		s.runFlusher(ctx)
	}()
}

// Close seals admission, drains every batch, and closes the DB. Concurrent
// callers wait for the same completion and receive the same result.
func (s *Store) Close() error {
	return s.Shutdown(context.Background())
}

// Shutdown seals admission, drains every accepted batch, then closes SQLite.
// ctx bounds only the caller's wait; draining continues after a timeout. All
// callers share completion and the first persistence error (if any). Stop other
// query/retention users before shutdown. Cancellation of Start's context seals
// and drains the queue too, but Close/Shutdown still owns DB release.
func (s *Store) Shutdown(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.queueMu.Lock()
		s.sealLocked()
		if !s.started.Load() {
			s.started.Store(true)
			go s.runFlusher(context.Background())
		}
		s.queueMu.Unlock()
		go func() {
			<-s.flusherDone
			s.flushMu.Lock()
			s.closeErr = s.flushErr
			s.flushMu.Unlock()
			close(s.closeDone)
		}()
	})
	select {
	case <-s.closeDone:
		return s.closeErr
	default:
	}
	select {
	case <-s.closeDone:
		return s.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// sealLocked establishes the admission boundary under queueMu.
func (s *Store) sealLocked() {
	if !s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

// Submit enqueues an event for durable write. Never blocks; if the
// queue is full, drops the oldest entry and bumps the dropped counter.
// Non-nil submissions after cancellation/shutdown count as submitted and dropped.
// Callers must not mutate the event during Submit; changes after return cannot
// affect the persisted snapshot. Nil submissions are ignored.
func (s *Store) Submit(e *model.Event) {
	if e == nil {
		return
	}
	s.submitted.Add(1)
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if s.closed.Load() {
		s.dropped.Add(1)
		return
	}
	// Snapshot the Tags map before enqueueing. The flusher goroutine
	// json.Marshals e.Tags (writeBatch) on its own schedule, while the
	// dispatch/pipeline goroutine keeps stamping the SAME map after
	// Submit returns (dest_class, app_id, egress_policy_action, …).
	// Sharing the live map races marshal-iterate against map-write →
	// Go runtime fatal "concurrent map iteration and map write" (found
	// in the 2026-06-12 soak, ~1h in). Copying here — on the caller's
	// goroutine, which is the map's writer, so this read is safe —
	// gives the cold store an owned snapshot that later mutation can't
	// reach. Tags is the only map field writeBatch touches; the other
	// fields it reads are scalars/strings.
	snap := *e
	if e.Tags != nil {
		tags := make(map[string]string, len(e.Tags))
		for k, v := range e.Tags {
			tags[k] = v
		}
		snap.Tags = tags
	}
	snap.Raw, snap.ProcTree = nil, nil // not persisted; avoid shared mutable data
	if len(s.queue) >= s.queueSize {
		// Drop oldest by reslicing — keep the tail.
		s.queue[0] = nil
		s.queue = s.queue[1:]
		s.dropped.Add(1)
	}
	s.queue = append(s.queue, &snap)
	// Signal if a flusher is waiting.
	if len(s.queue) >= s.batchSize {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// runFlusher loops until ctx or Close signals shutdown, flushing
// either when a full batch is available or on each ticker tick.
func (s *Store) runFlusher(ctx context.Context) {
	defer close(s.flusherDone)
	t := time.NewTicker(s.flushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.queueMu.Lock()
			s.sealLocked()
			s.queueMu.Unlock()
		case <-s.done:
		case <-s.wake:
		case <-t.C:
		}
		_ = s.flushOnce()
		s.queueMu.Lock()
		stopping := s.closed.Load()
		empty := len(s.queue) == 0
		if !empty {
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
		s.queueMu.Unlock()
		if stopping && empty {
			return
		}
	}
}

// flushOnce pulls up to batchSize events off the queue and writes
// them in one transaction. Returns nil if there was nothing to write.

// record is one archived event. Short keys and omitted zero values keep the
// uncompressed line small; gzip does the rest. The event id is not stored.
type record struct {
	T         int64             `json:"t"`
	Sensor    string            `json:"s"`
	Severity  int               `json:"v,omitempty"`
	Verdict   int               `json:"d,omitempty"`
	Host      string            `json:"h,omitempty"`
	PID       uint32            `json:"p,omitempty"`
	TID       uint32            `json:"i,omitempty"`
	Comm      string            `json:"c,omitempty"`
	UID       uint32            `json:"u,omitempty"`
	GID       uint32            `json:"g,omitempty"`
	CGroupID  uint64            `json:"cg,omitempty"`
	Container string            `json:"ct,omitempty"`
	Image     string            `json:"im,omitempty"`
	ParentPID uint32            `json:"pp,omitempty"`
	Rule      string            `json:"r,omitempty"`
	Tags      map[string]string `json:"tg,omitempty"`
}

func toRecord(e *model.Event) record {
	return record{T: e.Time.UnixNano(), Sensor: e.Sensor, Severity: int(e.Severity), Verdict: int(e.Verdict),
		Host: e.Host, PID: e.PID, TID: e.TID, Comm: e.Comm, UID: e.UID, GID: e.GID, CGroupID: e.CGroupID,
		Container: e.Container, Image: e.Image, ParentPID: e.ParentPID, Rule: e.Rule, Tags: e.Tags}
}

func (r record) event() model.Event {
	return model.Event{Time: time.Unix(0, r.T).UTC(), Sensor: r.Sensor, Severity: model.Severity(r.Severity),
		Verdict: model.Verdict(r.Verdict), Host: r.Host, PID: r.PID, TID: r.TID, Comm: r.Comm, UID: r.UID, GID: r.GID,
		CGroupID: r.CGroupID, Container: r.Container, Image: r.Image, ParentPID: r.ParentPID, Rule: r.Rule, Tags: r.Tags}
}

func (s *Store) flushOnce() (err error) {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.queueMu.Lock()
	if len(s.queue) == 0 {
		s.queueMu.Unlock()
		return nil
	}
	n := s.batchSize
	if n > len(s.queue) {
		n = len(s.queue)
	}
	batch := make([]*model.Event, n)
	copy(batch, s.queue[:n])
	clear(s.queue[:n])
	s.queue = s.queue[n:]
	s.queueMu.Unlock()
	if lost, err := s.writeBatchLost(batch); err != nil {
		s.flushErrs.Add(1)
		s.dropped.Add(uint64(lost))
		if s.flushErr == nil {
			s.flushErr = err
		}
		s.noteWriteError(err)
		return err
	}
	return nil
}

// noteWriteError records why a write failed. The first error used to be kept
// only in memory and returned at Close, so on vps1 52 "store:cold lost 100%
// of events" alarms (2026-12-16..19) left no trace of their cause. It is now
// in Stats (LastError, LastErrorAt, for xhelixctl health and the API) and in
// the log, at most once a minute so a failing disk cannot flood it.
func (s *Store) noteWriteError(err error) {
	now := time.Now()
	s.errMu.Lock()
	s.lastErr, s.lastErrAt = err.Error(), now
	log := now.Sub(s.lastLogAt) >= time.Minute
	if log {
		s.lastLogAt = now
	}
	s.errMu.Unlock()
	if log {
		slog.Warn("event archive write failed: events are being dropped", "err", err,
			"dropped_total", s.dropped.Load(), "disk_low_refused", s.diskRefuse.Load(), "dir", s.dir)
	}
}

// errDiskLow is returned when the filesystem is below the free-space floor
// even after the store deleted its own oldest segments.
var errDiskLow = errors.New("coldstore: filesystem below the free-space floor; not writing")

// writeBatch writes one batch; see writeBatchLost.
func (s *Store) writeBatch(batch []*model.Event) error {
	_, err := s.writeBatchLost(batch)
	return err
}

// writeBatchLost splits the batch by owner, compresses each part into one gzip
// member and appends it to that owner's active segment, then enforces the
// byte budget. It returns how many events could not be written and the first
// error; parts that were written are counted as written even when another
// part failed.
func (s *Store) writeBatchLost(batch []*model.Event) (lost int, err error) {
	for _, g := range s.groupByOwner(batch) {
		if gerr := s.writeGroup(g.owner, g.events); gerr != nil {
			lost += len(g.events)
			if err == nil {
				err = gerr
			}
		}
	}
	return lost, err
}

func (s *Store) writeGroup(owner string, batch []*model.Event) error {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	enc := json.NewEncoder(zw)
	for _, e := range batch {
		if err := enc.Encode(toRecord(e)); err != nil {
			return fmt.Errorf("coldstore encode: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("coldstore compress: %w", err)
	}

	s.segMu.Lock()
	defer s.segMu.Unlock()
	if !s.freeSpaceOKLocked(int64(buf.Len())) {
		s.diskRefuse.Add(uint64(len(batch)))
		return errDiskLow
	}
	ai := s.activeIndexLocked(owner)
	if ai < 0 || s.segs[ai].size+int64(buf.Len()) > s.segBytes && s.segs[ai].size > 0 {
		if ai >= 0 {
			s.segs[ai].open = false
		}
		start := time.Now().UnixNano()
		if n := len(s.segs); n > 0 && start <= s.segs[n-1].start {
			start = s.segs[n-1].start + 1
		}
		s.segs = append(s.segs, segment{name: segmentName(start, owner), start: start, known: true, owner: owner, open: true})
		ai = len(s.segs) - 1
		s.rotations.Add(1)
	}
	active := &s.segs[ai]
	f, err := os.OpenFile(filepath.Join(s.dir, active.name), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("coldstore open segment: %w", err)
	}
	wrote, werr := f.Write(buf.Bytes())
	cerr := f.Close()
	active.size += int64(wrote)
	s.total += int64(wrote)
	if werr != nil {
		return fmt.Errorf("coldstore write segment: %w", werr)
	}
	if cerr != nil {
		return fmt.Errorf("coldstore close segment: %w", cerr)
	}
	for _, e := range batch {
		t := e.Time.UnixNano()
		if active.minT == 0 || t < active.minT {
			active.minT = t
		}
		if t > active.maxT {
			active.maxT = t
		}
	}
	s.written.Add(uint64(len(batch)))
	s.batches.Add(1)
	s.ownerCountersLocked(owner).written += uint64(len(batch))
	s.enforceBudgetLocked()
	return nil
}

// removeAtLocked deletes segs[i] from disk and from the index.
func (s *Store) removeAtLocked(i int) bool {
	old := s.segs[i]
	if err := os.Remove(filepath.Join(s.dir, old.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	s.segs = append(s.segs[:i], s.segs[i+1:]...)
	s.total -= old.size
	s.pruned.Add(1)
	oc := s.ownerCountersLocked(old.owner)
	oc.evictedSegs++
	oc.evictedBytes += uint64(old.size)
	return true
}

// removeOldestLocked deletes the oldest segment of the owner that holds the
// most bytes (budget.go), so a noisy owner pays first. It never removes the
// only segment unless force is set.
func (s *Store) removeOldestLocked(force bool) bool {
	if len(s.segs) == 0 || len(s.segs) == 1 && !force {
		return false
	}
	return s.removeAtLocked(s.victimLocked())
}

// enforceBudgetLocked deletes segments, largest owner first, until the archive
// is within MaxBytes. Because a segment is at most MaxBytes/8, a single
// owner's active segment alone can never exceed the budget.
func (s *Store) enforceBudgetLocked() {
	for s.total > s.maxBytes {
		if !s.removeOldestLocked(false) {
			return
		}
	}
}

// freeSpaceOKLocked keeps the filesystem above the free-space floor: it
// deletes this store's own segments first (largest owner first), and reports
// false if the floor still cannot be met (the caller then drops the batch).
func (s *Store) freeSpaceOKLocked(need int64) bool {
	if s.minFree < 0 {
		return true
	}
	for {
		free, err := freeBytes(s.dir)
		if err != nil || free-need >= s.minFree {
			return true // unknown free space is not treated as low
		}
		if !s.removeOldestLocked(true) {
			return false
		}
	}
}

// Stats is the snapshot for health.snapshot and operator dashboards. Submitted
// counts non-nil Submit attempts; Dropped includes overflow, rejected attempts,
// and every removed event that failed persistence. Counters are monotonic and
// read independently; after shutdown and producers finish,
// Submitted=Written+Dropped.
type Stats struct {
	Path         string `json:"path"`
	QueueSize    int    `json:"queue_size"`
	QueueCap     int    `json:"queue_cap"`
	BatchSize    int    `json:"batch_size"`
	Submitted    uint64 `json:"submitted"`
	Written      uint64 `json:"written"`
	Dropped      uint64 `json:"dropped"`
	Batches      uint64 `json:"batches"`
	FlushErrs    uint64 `json:"flush_errs"`
	DayRotations uint64 `json:"day_rotations"` // segment rotations (name kept for compatibility)
	CurrentTable string `json:"current_table"` // active segment (name kept for compatibility)

	// LastError is the most recent write failure and when it happened; empty
	// when no write has failed since the store opened.
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitempty"`

	Bytes          int64  `json:"bytes"`
	MaxBytes       int64  `json:"max_bytes"`
	Segments       int    `json:"segments"`
	PrunedSegments uint64 `json:"pruned_segments"`
	DiskLowRefused uint64 `json:"disk_low_refused"`
	// LegacyDBBytes is the size of an old SQLite cold.db left next to the
	// archive. It is not read or deleted by this store; the operator removes it.
	LegacyDBBytes int64 `json:"legacy_db_bytes,omitempty"`
	// Owners is the per-workload view of the archive (empty when nothing is
	// owned).
	Owners []OwnerStat `json:"owners,omitempty"`
}

// Stats returns a counter snapshot.
func (s *Store) Stats() Stats {
	s.queueMu.Lock()
	qlen := len(s.queue)
	s.queueMu.Unlock()
	s.segMu.Lock()
	cur, total, nseg := "", s.total, len(s.segs)
	if nseg > 0 {
		cur = s.segs[nseg-1].name
	}
	owners := s.ownerStatsLocked()
	s.segMu.Unlock()
	st := Stats{
		Path:           s.dir,
		QueueSize:      qlen,
		QueueCap:       s.queueSize,
		BatchSize:      s.batchSize,
		Submitted:      s.submitted.Load(),
		Written:        s.written.Load(),
		Dropped:        s.dropped.Load(),
		Batches:        s.batches.Load(),
		FlushErrs:      s.flushErrs.Load(),
		DayRotations:   s.rotations.Load(),
		CurrentTable:   cur,
		Bytes:          total,
		MaxBytes:       s.maxBytes,
		Segments:       nseg,
		PrunedSegments: s.pruned.Load(),
		DiskLowRefused: s.diskRefuse.Load(),
	}
	st.Owners = owners
	st.LegacyDBBytes = s.LegacyDBBytes()
	s.errMu.Lock()
	st.LastError, st.LastErrorAt = s.lastErr, s.lastErrAt
	s.errMu.Unlock()
	return st
}

// statsNoSeg is Stats without the segment fields, for callers (tests) that
// hold segMu.
func (s *Store) statsNoSeg() Stats {
	s.queueMu.Lock()
	qlen := len(s.queue)
	s.queueMu.Unlock()
	return Stats{QueueSize: qlen, Submitted: s.submitted.Load(), Written: s.written.Load(), Dropped: s.dropped.Load(), FlushErrs: s.flushErrs.Load()}
}

// LegacyDBBytes reports the size of an old SQLite database (and its journal
// files) at Options.Path, 0 if there is none.
func (s *Store) LegacyDBBytes() int64 {
	if s.path == s.dir {
		return 0
	}
	var n int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(s.path + suffix); err == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
	}
	return n
}

// EventFilter is the simple query API; v1 supports time-range + sensor.
type EventFilter struct {
	SinceUnixNS int64
	UntilUnixNS int64 // 0 = no upper bound
	Sensor      string
	Severity    int // -1 = any
	Limit       int // 0 → 100
}

// Query returns events matching filter, most recent first, capped at
// filter.Limit. Segments whose event-time bounds cannot overlap the range are
// skipped; the rest are streamed newest first. Memory is bounded by Limit.
func (s *Store) Query(filter EventFilter) ([]model.Event, error) {
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.SinceUnixNS == 0 {
		filter.SinceUnixNS = time.Now().Add(-time.Hour).UnixNano()
	}
	if filter.UntilUnixNS == 0 {
		filter.UntilUnixNS = time.Now().UnixNano()
	}
	s.segMu.Lock()
	segs := append([]segment(nil), s.segs...)
	s.segMu.Unlock()

	var out []model.Event
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i].known && (segs[i].minT > filter.UntilUnixNS || segs[i].maxT < filter.SinceUnixNS) {
			continue
		}
		got, minT, maxT, err := s.scanSegment(segs[i].name, filter)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // pruned while we were scanning
			}
			return nil, fmt.Errorf("coldstore query %s: %w", segs[i].name, err)
		}
		if !segs[i].known {
			s.learnBounds(segs[i].name, minT, maxT)
		}
		out = append(out, got...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

// learnBounds records the event-time bounds of a sealed segment found at
// startup, so later queries can skip it.
func (s *Store) learnBounds(name string, minT, maxT int64) {
	s.segMu.Lock()
	defer s.segMu.Unlock()
	for i := range s.segs {
		if s.segs[i].name == name && !s.segs[i].known && !s.segs[i].open {
			s.segs[i].minT, s.segs[i].maxT, s.segs[i].known = minT, maxT, true
		}
	}
}

// scanSegment returns the newest filter.Limit matching events of one segment
// and the event-time bounds of everything in it. It keeps the matches with
// the largest timestamps in a bounded buffer.
func (s *Store) scanSegment(name string, filter EventFilter) (out []model.Event, minT, maxT int64, err error) {
	f, err := os.Open(filepath.Join(s.dir, name))
	if err != nil {
		return nil, 0, 0, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<16))
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, 0, 0, nil // empty segment
		}
		return nil, 0, 0, err
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		if minT == 0 || r.T < minT {
			minT = r.T
		}
		if r.T > maxT {
			maxT = r.T
		}
		if r.T < filter.SinceUnixNS || r.T > filter.UntilUnixNS {
			continue
		}
		if filter.Sensor != "" && r.Sensor != filter.Sensor {
			continue
		}
		if filter.Severity >= 0 && r.Severity != filter.Severity {
			continue
		}
		out = append(out, r.event())
		if len(out) >= 2*filter.Limit { // keep the newest Limit, amortised
			sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
			out = out[:filter.Limit]
		}
	}
	// A truncated final member (crash mid-append) ends the scan; what was
	// read before it is still valid.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, minT, maxT, nil
}

// RetentionDays returns the configured retention horizon.
func (s *Store) RetentionDays() int { return s.retentionDays }

// DropOldDays deletes segments older than RetentionDays. It returns the
// names of the deleted segments. An owner's active segment is never deleted
// here.
func (s *Store) DropOldDays(now time.Time) ([]string, error) {
	if s.retentionDays < 0 {
		return nil, nil
	}
	cutoff := now.Add(-time.Duration(s.retentionDays) * 24 * time.Hour).UnixNano()
	s.segMu.Lock()
	defer s.segMu.Unlock()
	var dropped []string
	for i := 0; i < len(s.segs); {
		name := s.segs[i].name
		if s.segs[i].open || !s.segmentEndsBeforeLocked(i, cutoff) || !s.removeAtLocked(i) {
			i++
			continue
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}

// DropDaysOverSize deletes the oldest segments until the archive is within
// maxBytes. The store's own budget is enforced on every flush; this remains
// for callers that want a tighter one-off limit.
func (s *Store) DropDaysOverSize(maxBytes int64) ([]string, error) {
	if maxBytes <= 0 {
		return nil, nil
	}
	s.segMu.Lock()
	defer s.segMu.Unlock()
	var dropped []string
	for s.total > maxBytes && len(s.segs) > 1 {
		name := s.segs[0].name
		if !s.removeOldestLocked(false) {
			break
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}

// AbsPath is the archive directory.
func (s *Store) AbsPath() string {
	abs, err := filepath.Abs(s.dir)
	if err != nil {
		return s.dir
	}
	return abs
}
