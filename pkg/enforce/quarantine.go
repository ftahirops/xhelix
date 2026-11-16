package enforce

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// SignalFn is the abstraction over signal delivery so tests can
// substitute a fake without touching real pids. Real enforcement uses
// NewSystemQuarantine and kernel process handles instead.
type SignalFn func(pid int, sig os.Signal) error

// Quarantine pauses pids on rule fire and tracks them so an operator
// can resume or kill via the CLI.
//
// Phase 7 implements the userspace half: SIGSTOP / SIGCONT / SIGKILL.
// Forensic snapshot capture (memory dump, /proc/<pid>/maps) is the
// caller's responsibility — the snapshot path should be set on the
// QuarantineRecord before Stop is called so the record links to the
// captured artefacts.
type Quarantine struct {
	send        SignalFn
	openProcess func(uint32) (processHandle, uint64, error)

	mu      sync.Mutex
	records map[uint32]*QuarantineRecord
}

// processHandle pins one kernel process identity until Close. Production
// implementations must never fall back to signaling a numeric PID.
type processHandle interface {
	Signal(os.Signal) error
	Close() error
}

var errIdentityUnknown = errors.New("enforce: cannot establish process identity")

// NewSystemQuarantine uses kernel process handles for real enforcement.
// Unsupported kernels or inaccessible process identity fail closed.
func NewSystemQuarantine() *Quarantine {
	q := NewQuarantine(nil)
	q.openProcess = openProcessHandle
	return q
}

// QuarantineRecord describes one stopped pid.
type QuarantineRecord struct {
	PID        uint32
	Comm       string
	Image      string
	StoppedAt  time.Time
	ResumedAt  time.Time
	KilledAt   time.Time
	RuleID     string
	SnapshotID string // populated by the caller after capture
	State      string // "stopped" | "resumed" | "killed"

	// StartTicks is the process start time (/proc/<pid>/stat field 22)
	// captured at Stop. Resume/Kill re-read it and refuse to signal if it
	// no longer matches — the pid was recycled onto a different process.
	StartTicks   uint64
	StartTicksOK bool
}

// NewQuarantine builds a tracker. send may be nil; in that case
// signal delivery is a no-op (useful for unit tests).
func NewQuarantine(send SignalFn) *Quarantine {
	return &Quarantine{send: send, records: map[uint32]*QuarantineRecord{}}
}

// Stop SIGSTOPs pid. It is idempotent — stopping an already-stopped
// pid returns the existing record without re-signalling.
func (q *Quarantine) Stop(pid uint32, comm, image, ruleID string) (*QuarantineRecord, error) {
	if pid == 0 || pid == 1 {
		return nil, errInvalidPID
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	if r, ok := q.records[pid]; ok && r.State == "stopped" {
		return r, nil
	}
	r := &QuarantineRecord{
		PID:       pid,
		Comm:      comm,
		Image:     image,
		StoppedAt: time.Now().UTC(),
		RuleID:    ruleID,
		State:     "stopped",
	}
	r.StartTicks, r.StartTicksOK = procStartTicks(pid)
	if err := q.signal(r, sigSTOP); err != nil {
		return nil, err
	}
	q.records[pid] = r
	return r, nil
}

// Resume sends SIGCONT to pid.
func (q *Quarantine) Resume(pid uint32) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.records[pid]
	if !ok {
		return errNotQuarantined
	}
	if err := q.signal(r, sigCONT); err != nil {
		return err
	}
	r.ResumedAt = time.Now().UTC()
	r.State = "resumed"
	return nil
}

// Kill terminates pid with SIGKILL.
func (q *Quarantine) Kill(pid uint32) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.records[pid]
	if !ok {
		return errNotQuarantined
	}
	if err := q.signal(r, sigKILL); err != nil {
		return err
	}
	r.KilledAt = time.Now().UTC()
	r.State = "killed"
	return nil
}

func (q *Quarantine) signal(r *QuarantineRecord, sig os.Signal) error {
	if q.openProcess != nil {
		if !r.StartTicksOK {
			return errIdentityUnknown
		}
		handle, ticks, err := q.openProcess(r.PID)
		if err != nil {
			return fmt.Errorf("enforce: open process %d: %w", r.PID, err)
		}
		defer handle.Close()
		if ticks != r.StartTicks {
			return errPIDRecycled
		}
		return handle.Signal(sig)
	}
	// Explicitly injected signal functions retain compatibility for tests and
	// simulations. The daemon always uses NewSystemQuarantine.
	if err := verifyIdentity(r); err != nil {
		return err
	}
	if q.send != nil {
		return q.send(int(r.PID), sig)
	}
	return nil
}

// verifyIdentity re-reads the process start time and refuses to signal if it
// no longer matches what was captured at Stop — the pid has been recycled onto
// a different process and signalling it would hit an unrelated (possibly
// critical) process. If we could not capture a baseline at Stop, or cannot read
// the live value now (process already gone), we allow the signal: SIGCONT/SIGKILL
// to a dead pid is harmless, and failing closed would let a recycled-pid check
// block legitimate kills whenever /proc is briefly unreadable.
func verifyIdentity(r *QuarantineRecord) error {
	if !r.StartTicksOK {
		return nil
	}
	live, ok := procStartTicks(r.PID)
	if !ok {
		return nil
	}
	if live != r.StartTicks {
		return errPIDRecycled
	}
	return nil
}

// Snapshot returns a copy of the active record set.
func (q *Quarantine) Snapshot() []QuarantineRecord {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]QuarantineRecord, 0, len(q.records))
	for _, r := range q.records {
		out = append(out, *r)
	}
	return out
}
