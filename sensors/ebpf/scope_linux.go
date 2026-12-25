//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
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
	// names: FNV hash of a slice's cgroup path -> workload index, as loaded in
	// xh_scope_names. The kernel's cgroup_mkdir hook puts a slice in scope at
	// creation if its path hashes to a registered name. idxPath is the inverse
	// (index -> path) so ids the kernel registered can be adopted.
	names   map[uint64]uint32
	nameIdx map[string]uint32
	idxPath map[uint32]string
	// retired keeps the final counters of slices that left scope (removed or
	// recreated), per path, so a workload's totals never go backwards.
	retired map[string]scopeAcct
}

// scopeAcct mirrors struct xh_scope_acct.
type scopeAcct struct {
	Emitted      uint64
	Lost         uint64
	LostBytes    uint64 // flow bytes the kernel could not report
	FlowFallback uint64 // byte reports that bypassed aggregation
	Used         uint64 // fairness budget in use (not a total)
	Flows        uint32 // live flow-table entries
	_            uint32
}

func (a scopeAcct) add(o scopeAcct) scopeAcct {
	a.Emitted += o.Emitted
	a.Lost += o.Lost
	a.LostBytes += o.LostBytes
	a.FlowFallback += o.FlowFallback
	return a
}

// sliceNameHash is the key of xh_scope_names: FNV-1a 64 of the slice's cgroup
// path relative to the cgroup root ("/xhelix.slice/xhelix-NAME.slice"), exactly
// as tp_cgroup_mkdir computes it from the tracepoint's path. ok is false when
// the path has no such form or is too long for the kernel hook (96 bytes); such
// a slice is still put in scope by the refresh, just not at creation.
func sliceNameHash(path string) (uint64, bool) {
	rel, ok := sliceRel(path)
	if !ok {
		return 0, false
	}
	h := uint64(0xcbf29ce484222325)
	for j := 0; j < len(rel); j++ {
		h ^= uint64(rel[j])
		h *= 0x100000001b3
	}
	return h, true
}

// sliceRel is the part of a slice path the kernel hook sees.
func sliceRel(path string) (string, bool) {
	i := strings.LastIndex(path, "/xhelix.slice/")
	if i < 0 {
		return "", false
	}
	rel := path[i:]
	if len(rel) >= 96 {
		return "", false
	}
	return rel, true
}

// scopeNameVal mirrors struct xh_scope_name: the index AND the full registered
// path, which the cgroup_mkdir hook compares byte for byte (the FNV key alone
// is not collision resistant).
type scopeNameVal struct {
	Idx  uint32
	Len  uint32
	Path [96]byte
}

func newScopeNameVal(idx uint32, path string) (scopeNameVal, bool) {
	rel, ok := sliceRel(path)
	if !ok {
		return scopeNameVal{}, false
	}
	v := scopeNameVal{Idx: idx, Len: uint32(len(rel))}
	copy(v.Path[:], rel)
	return v, true
}

// adoptableKernelSlice: a cgroup id the kernel put in xh_scope (cgroup_mkdir)
// is adopted only when the registered path of its workload index resolves, NOW,
// to that very id (inoOf stats the path; 0 = absent). Anything else is
// evicted and never counted. A fresh stat, not the refresh's earlier one: a
// slice created while this refresh runs is legitimate and must stay.
func adoptableKernelSlice(id uint64, idx uint32, idxPath map[uint32]string, inoOf func(string) uint64) bool {
	p, ok := idxPath[idx]
	return ok && id != 0 && inoOf(p) == id
}

func statIno(path string) uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return 0
	}
	return st.Ino
}

// initScope arms scoped collection. It fails (and the sensor does not start)
// if scoping was requested but the object cannot enforce it: collecting
// host-wide by accident is the failure this mode exists to prevent.
func (b *linuxBackend) initScope(coll *ebpf.Collection) error {
	if b.cfg.ScopeSlices == nil {
		return nil
	}
	mode, scope := coll.Maps["xh_scope_mode"], coll.Maps["xh_scope"]
	if mode == nil || scope == nil || coll.Maps["xh_scope_stats"] == nil || coll.Maps["xh_scope_acct"] == nil || coll.Maps["xh_scope_names"] == nil {
		return errors.New("ebpf: scoped collection requested but the sensor object has no scope maps (stale xhelix-progs.o)")
	}
	b.scope.mu.Lock()
	b.scope.ids = map[uint64]string{}
	b.scope.retired = map[string]scopeAcct{}
	b.scope.names = map[uint64]uint32{}
	b.scope.nameIdx = map[string]uint32{}
	b.scope.idxPath = map[uint32]string{}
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
	paths := b.cfg.ScopeSlices()
	for _, path := range paths {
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
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Registered names first: the kernel's cgroup_mkdir hook consults this map,
	// so a slice created from now on is in scope at creation. Slices that do not
	// exist yet are registered too (that is the point).
	wantNames := map[uint64]uint32{}
	for _, path := range paths {
		h, ok := sliceNameHash(path)
		if !ok {
			continue
		}
		idx, have := b.scope.nameIdx[path]
		if !have {
			idx = uint32(len(b.scope.nameIdx)) + 1
			b.scope.nameIdx[path] = idx
			b.scope.idxPath[idx] = path
		}
		wantNames[h] = idx
	}
	if names := coll.Maps["xh_scope_names"]; names != nil {
		for h, idx := range wantNames {
			if cur, have := b.scope.names[h]; !have || cur != idx {
				val, ok := newScopeNameVal(idx, b.scope.idxPath[idx])
				if !ok {
					continue
				}
				if err := names.Update(h, val, ebpf.UpdateAny); err != nil {
					note(err)
					continue
				}
				b.scope.names[h] = idx
			}
		}
		for h := range b.scope.names {
			if _, keep := wantNames[h]; !keep {
				if err := names.Delete(h); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					note(err)
					continue
				}
				delete(b.scope.names, h)
			}
		}
	}
	if mode := coll.Maps["xh_scope_mode"]; mode != nil {
		// the kernel enforces per-workload ring fairness only with 2+ workloads
		note(mode.Update(uint32(1), uint32(len(paths)), ebpf.UpdateAny))
	}
	// Adopt the slices the kernel put in scope itself (cgroup_mkdir), so they are
	// retired like any other when their directory goes away.
	var kid uint64
	var kidx uint32
	for it := scope.Iterate(); it.Next(&kid, &kidx); {
		if _, known := b.scope.ids[kid]; known {
			continue
		}
		if adoptableKernelSlice(kid, kidx, b.scope.idxPath, statIno) {
			b.scope.ids[kid] = b.scope.idxPath[kidx]
			continue
		}
		// Not a slice this daemon resolved from a registered path (a hash
		// collision, or a registered name recreated under another id before
		// we looked): out of scope, its accounting dropped, never retired
		// into a workload's totals.
		if err := scope.Delete(kid); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			note(err)
		}
		_ = acct.Delete(kid)
	}
	for id := range b.scope.ids {
		if _, keep := want[id]; !keep {
			if err := scope.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				note(err)
				continue
			}
			// Out of scope first, then fold its final counters into the
			// workload's retired totals.
			var last scopeAcct
			if err := acct.Lookup(id, &last); err == nil {
				r := b.scope.retired[b.scope.ids[id]]
				b.scope.retired[b.scope.ids[id]] = r.add(last)
			}
			_ = acct.Delete(id)
			delete(b.scope.ids, id)
		}
	}
	for id, path := range want {
		if _, have := b.scope.ids[id]; have {
			continue
		}
		// The accounting entry must exist before the slice is in scope, or
		// its first events would not be counted.
		if err := acct.Update(id, scopeAcct{}, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			note(err)
			continue
		}
		if err := scope.Update(id, b.scope.nameIdx[path], ebpf.UpdateAny); err != nil {
			note(err)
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
			b.pollUnixOver()
		}
	}
}

// scopeHealth is called with b.mu held.
func (b *linuxBackend) scopeHealth() (mode string, slices int, scopedOut, inScope uint64, workloads []sensors.ScopeWorkload) {
	if b.cfg.ScopeSlices == nil {
		return scopeModeHost, 0, 0, 0, nil
	}
	for path, a := range b.scopeAccountingIn(b.coll) {
		workloads = append(workloads, sensors.ScopeWorkload{Slice: path, Emitted: a.Emitted, Lost: a.Lost, LostBytes: a.LostBytes, FlowFallback: a.FlowFallback})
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
			out[path] = out[path].add(cur)
		}
	}
	return out
}
