//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/xhelix/xhelix/sensors"
)

// Scoped collection (docs/SCOPED_LOSSLESS_TELEMETRY_PLAN_2026-12-01.md, M1).
// The kernel side is xh_in_scope() in all.bpf.c. This file keeps xh_scope in
// step with the cage slices that exist.

const (
	scopeModeHost      = "host"
	scopeModeWorkloads = "workloads"
	maxScopeSlices     = 1024 // xh_scope max_entries
)

type scopeState struct {
	mu  sync.Mutex
	ids map[uint64]string // slice cgroup id -> path, as loaded in xh_scope
	// retired keeps the final counters of slices that left scope (removed or
	// recreated), per path, so a workload's totals never go backwards.
	retired map[string]scopeAcct
}

// scopeAcct mirrors struct xh_scope_acct.
type scopeAcct struct {
	Emitted uint64
	Lost    uint64
}

// initScope arms scoped collection. It fails (and the sensor does not start)
// if scoping was requested but the object cannot enforce it: collecting
// host-wide by accident is the failure this mode exists to prevent.
func (b *linuxBackend) initScope(coll *ebpf.Collection) error {
	if b.cfg.ScopeSlices == nil {
		return nil
	}
	mode, scope := coll.Maps["xh_scope_mode"], coll.Maps["xh_scope"]
	if mode == nil || scope == nil || coll.Maps["xh_scope_stats"] == nil || coll.Maps["xh_scope_acct"] == nil {
		return errors.New("ebpf: scoped collection requested but the sensor object has no scope maps (stale xhelix-progs.o)")
	}
	b.scope.mu.Lock()
	b.scope.ids = map[uint64]string{}
	b.scope.retired = map[string]scopeAcct{}
	b.scope.mu.Unlock()
	if err := b.refreshScopeIn(coll); err != nil {
		return fmt.Errorf("ebpf: load scope: %w", err)
	}
	if err := mode.Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("ebpf: enable scoped collection: %w", err)
	}
	return nil
}

// refreshScope makes xh_scope equal to the set of slice directories that
// exist now. A slice that was removed and recreated has a new cgroup id; the
// old id is deleted and the new one added.
func (b *linuxBackend) refreshScope() error {
	b.mu.Lock()
	coll := b.coll
	b.mu.Unlock()
	return b.refreshScopeIn(coll)
}

// refreshScopeIn does not take b.mu (initScope runs during load).
func (b *linuxBackend) refreshScopeIn(coll *ebpf.Collection) error {
	if coll == nil || b.cfg.ScopeSlices == nil {
		return nil
	}
	scope, acct := coll.Maps["xh_scope"], coll.Maps["xh_scope_acct"]
	if scope == nil || acct == nil {
		return errors.New("scope maps missing")
	}
	want := map[uint64]string{}
	for _, path := range b.cfg.ScopeSlices() {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Ino == 0 {
			continue // the slice does not exist (yet): nothing of it is in scope
		}
		if len(want) >= maxScopeSlices {
			return fmt.Errorf("more than %d slices in scope", maxScopeSlices)
		}
		want[st.Ino] = path
	}
	b.scope.mu.Lock()
	defer b.scope.mu.Unlock()
	var firstErr error
	for id := range b.scope.ids {
		if _, keep := want[id]; !keep {
			if err := scope.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && firstErr == nil {
				firstErr = err
				continue
			}
			// Out of scope first, then fold its final counters into the
			// workload's retired totals.
			var last scopeAcct
			if err := acct.Lookup(id, &last); err == nil {
				r := b.scope.retired[b.scope.ids[id]]
				r.Emitted, r.Lost = r.Emitted+last.Emitted, r.Lost+last.Lost
				b.scope.retired[b.scope.ids[id]] = r
			}
			_ = acct.Delete(id)
			delete(b.scope.ids, id)
		}
	}
	index := uint32(len(b.scope.ids))
	for id, path := range want {
		if _, have := b.scope.ids[id]; have {
			continue
		}
		index++
		// The accounting entry must exist before the slice is in scope, or
		// its first events would not be counted.
		if err := acct.Update(id, scopeAcct{}, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := scope.Update(id, index, ebpf.UpdateAny); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		b.scope.ids[id] = path
	}
	return firstErr
}

func (b *linuxBackend) scopeRefreshLoop(ctx context.Context) {
	defer b.readers.Done()
	d := b.cfg.ScopeRefresh
	if d <= 0 {
		d = 2 * time.Second
	}
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = b.refreshScope()
		}
	}
}

// scopeHealth is called with b.mu held.
func (b *linuxBackend) scopeHealth() (mode string, slices int, scopedOut, inScope uint64, workloads []sensors.ScopeWorkload) {
	if b.cfg.ScopeSlices == nil {
		return scopeModeHost, 0, 0, 0, nil
	}
	for path, a := range b.scopeAccountingIn(b.coll) {
		workloads = append(workloads, sensors.ScopeWorkload{Slice: path, Emitted: a.Emitted, Lost: a.Lost})
	}
	sort.Slice(workloads, func(i, j int) bool { return workloads[i].Slice < workloads[j].Slice })
	b.scope.mu.Lock()
	slices = len(b.scope.ids)
	b.scope.mu.Unlock()
	if b.coll != nil {
		if m := b.coll.Maps["xh_scope_stats"]; m != nil {
			var per []uint64
			if err := m.Lookup(uint32(0), &per); err == nil {
				for _, v := range per {
					scopedOut += v
				}
			}
			per = nil
			if err := m.Lookup(uint32(1), &per); err == nil {
				for _, v := range per {
					inScope += v
				}
			}
		}
	}
	return scopeModeWorkloads, slices, scopedOut, inScope, workloads
}

// ScopeAccounting returns, per cage-slice directory, how many of that
// workload's events the kernel wrote to the ring and how many it could not
// (exact counters, cumulative since the sensor started). In scoped mode the
// consumer never drops, so Lost is the workload's total event loss.
func (b *linuxBackend) ScopeAccounting() map[string]scopeAcct {
	b.mu.Lock()
	coll := b.coll
	b.mu.Unlock()
	return b.scopeAccountingIn(coll)
}

func (b *linuxBackend) scopeAccountingIn(coll *ebpf.Collection) map[string]scopeAcct {
	out := map[string]scopeAcct{}
	if coll == nil || b.cfg.ScopeSlices == nil {
		return out
	}
	acct := coll.Maps["xh_scope_acct"]
	b.scope.mu.Lock()
	defer b.scope.mu.Unlock()
	for path, r := range b.scope.retired {
		out[path] = r
	}
	if acct == nil {
		return out
	}
	for id, path := range b.scope.ids {
		var cur scopeAcct
		if err := acct.Lookup(id, &cur); err == nil {
			r := out[path]
			r.Emitted, r.Lost = r.Emitted+cur.Emitted, r.Lost+cur.Lost
			out[path] = r
		}
	}
	return out
}
