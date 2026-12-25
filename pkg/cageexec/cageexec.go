// Package cageexec enforces the exec allow-list of a caged workload: a process
// inside the workload's cage slice may exec only a binary whose path AND
// sha256 are listed in the workload's ACTIVE signed policy (exec_allow).
//
// Mechanism: fanotify FAN_OPEN_EXEC_PERM on every real filesystem (see
// fanotify_linux.go). BPF LSM is not available on the shipped kernels (their
// lsm= list has no "bpf"), so a bpf_lsm bprm hook is not an option.
//
// The decision logic in this file has no kernel dependency and is unit tested.
//
// HAZARD (suspected, not yet proven or fixed): Runner must NOT share a process
// with code that fork+execs. Go's vfork leaves the parent thread in a raw
// syscall that keeps its P; the child's exec then waits for this package's
// verdict, and a garbage-collection stop-the-world that cannot preempt that P
// stalls the goroutine that would deliver it: every exec on the host hangs.
// The first VM run of tests/vm/enfexec (guard and forking launcher in one
// process, 2 CPUs) wedged the guest. Run the Runner in its own helper process
// before wiring it into the daemon. It is therefore NOT wired (cage.exec_mode
// was reverted).
//
// FAILURE MODES (stated, not hidden):
//   - a caged exec whose binary cannot be hashed, or whose path cannot be
//     resolved, is DENIED (fail closed);
//   - an exec by a process whose cgroup cannot be read is ALLOWED and counted
//     (Stats.Unattributed): refusing it would deny host execs on a race;
//   - when the daemon dies the kernel releases pending permission events as
//     ALLOW and stops asking: caged processes already running are then
//     UNGUARDED (fail open) until the daemon is back. New starts are held by
//     the cage start gate, which needs the armed receipt.
package cageexec

import (
	"strings"
	"sync"
	"sync/atomic"
)

// Mode selects what a violation does.
type Mode int

const (
	// Detect records a violation and lets the exec run.
	Detect Mode = iota
	// Enforce refuses the exec (EPERM).
	Enforce
)

// Entry is one allowed binary: absolute path and lowercase sha256 hex.
type Entry struct {
	Path   string
	SHA256 string
}

// Event is one judged exec of a caged process. Allowed execs are only counted.
type Event struct {
	Workload string
	PID      int32
	Path     string
	SHA256   string
	Reason   string // not_in_allowlist | hash_mismatch | unhashable | unresolvable_path
	Denied   bool   // false in Detect mode
}

// Stats are cumulative counters.
type Stats struct {
	Seen         uint64 // every exec event the kernel asked about
	Caged        uint64 // of which by a process in an armed cage
	Allowed      uint64 // caged and permitted
	Violations   uint64 // caged and outside the allow-list (denied in Enforce mode)
	Unattributed uint64 // cgroup unreadable: allowed, see package doc
}

type workload struct {
	slice string // cgroup path, e.g. /xhelix.slice/xhelix-app.slice
	allow map[string]string
}

// Engine holds the allow-lists and judges execs. Safe for concurrent use.
type Engine struct {
	mode atomic.Int32

	mu        sync.RWMutex
	workloads map[string]*workload

	seen, caged, allowed, violations, unattributed atomic.Uint64
}

// New returns an Engine with no workloads (nothing is judged).
func New(m Mode) *Engine {
	e := &Engine{workloads: map[string]*workload{}}
	e.mode.Store(int32(m))
	return e
}

func (e *Engine) Mode() Mode { return Mode(e.mode.Load()) }

// Set installs or replaces one workload's allow-list. An EMPTY list is valid:
// the workload may exec nothing.
func (e *Engine) Set(name, slicePath string, entries []Entry) {
	w := &workload{slice: strings.TrimRight(slicePath, "/"), allow: make(map[string]string, len(entries))}
	for _, en := range entries {
		w.allow[en.Path] = en.SHA256
	}
	e.mu.Lock()
	e.workloads[name] = w
	e.mu.Unlock()
}

// Clear forgets a workload (its processes are no longer judged).
func (e *Engine) Clear(name string) {
	e.mu.Lock()
	delete(e.workloads, name)
	e.mu.Unlock()
}

// Loaded reports whether a workload has an allow-list.
func (e *Engine) Loaded(name string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.workloads[name]
	return ok
}

func (e *Engine) Stats() Stats {
	return Stats{Seen: e.seen.Load(), Caged: e.caged.Load(), Allowed: e.allowed.Load(),
		Violations: e.violations.Load(), Unattributed: e.unattributed.Load()}
}

// owner returns the workload whose slice contains cgroup (the cgroup of the
// process, "/..." relative to the cgroup root).
func (e *Engine) owner(cgroup string) (string, *workload) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for name, w := range e.workloads {
		if cgroup == w.slice || strings.HasPrefix(cgroup, w.slice+"/") {
			return name, w
		}
	}
	return "", nil
}

// Judge decides one exec. cgroup is the process cgroup ("" = unreadable).
// hash is called only for a caged exec whose path is listed; it returns the
// sha256 of the very file that will run. The returned Event is non-nil only
// for a violation. allow=false means the exec must be refused.
func (e *Engine) Judge(pid int32, cgroup, path string, hash func() (string, error)) (allow bool, ev *Event) {
	e.seen.Add(1)
	if cgroup == "" {
		e.unattributed.Add(1)
		return true, nil
	}
	name, w := e.owner(cgroup)
	if w == nil {
		return true, nil
	}
	e.caged.Add(1)
	deny := func(reason, sum string) (bool, *Event) {
		e.violations.Add(1)
		enforce := e.Mode() == Enforce
		return !enforce, &Event{Workload: name, PID: pid, Path: path, SHA256: sum, Reason: reason, Denied: enforce}
	}
	if path == "" {
		return deny("unresolvable_path", "")
	}
	want, listed := w.allow[path]
	if !listed {
		return deny("not_in_allowlist", "")
	}
	got, err := hash()
	if err != nil || got == "" {
		return deny("unhashable", "")
	}
	if got != want {
		return deny("hash_mismatch", got)
	}
	e.allowed.Add(1)
	return true, nil
}
