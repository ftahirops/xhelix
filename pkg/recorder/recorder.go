package recorder

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ErrClosed is returned by Tick after Recorder.Close has begun.
var ErrClosed = errors.New("recorder: closed")

// Recorder gates on SP-2's learnable flag, accumulates chains, and flushes
// them to the store on Tick. Nil-safe at the call site (pipeline guards nil).
type Recorder struct {
	acc      *Accumulator
	st       *Store
	mu       sync.Mutex // serializes admission, persistence, and store closure
	closed   bool
	closeErr error
}

func New(acc *Accumulator, st *Store) *Recorder { return &Recorder{acc: acc, st: st} }

// Observe records only learnable events (SP-2 flag encodes the full
// three-decision rule). Everything else is ignored.
func (r *Recorder) Observe(ev model.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if ev.Tags["learnable"] != "true" {
		if ev.Tags["learning_exclusion"] != "" || (ev.Execution != nil && ev.Execution.Authenticated) {
			r.acc.Discard(recordingApp(ev), ev.Tags["chain_id"])
		}
		return
	}
	r.acc.Observe(ev)
}

// Tick flushes idle chains into the store and prunes old shapes. Driven by a
// ticker in run.go.
//
// All chains returned by FlushIdle are attempted regardless of store errors:
// FlushIdle has already removed them from the accumulator, so an early return
// would silently drop the remaining chains. The first error encountered is
// returned after all chains have been attempted.
func (r *Recorder) Tick(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrClosed
	}
	var firstErr error
	for _, c := range r.acc.FlushIdle(now) {
		if err := r.st.RecordChain(c); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if _, err := r.st.DropOld(now); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Close rejects further observations and ticks, flushes legacy chains and clean completed runtime chains
// (discarding unfinished runtime executions), then closes the store. Every chain is
// attempted even after a write failure, and write and close errors are joined.
// Concurrent and repeated callers wait for the same result; failed writes are
// reported, not retried, because RecordChain can have partially persisted them.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.closeErr
	}
	r.closed = true
	var errs []error
	for _, c := range r.acc.FlushAll() {
		if err := r.st.RecordChain(c); err != nil {
			errs = append(errs, fmt.Errorf("recorder flush app %q chain %q: %w", c.AppID, c.ChainID, err))
		}
	}
	if err := r.st.Close(); err != nil {
		errs = append(errs, fmt.Errorf("recorder close store: %w", err))
	}
	r.closeErr = errors.Join(errs...)
	return r.closeErr
}

// Stats exposes known recorder evidence loss; it is not a sensor coverage proof.
func (r *Recorder) Stats() AccumulatorStats { return r.acc.Stats() }
