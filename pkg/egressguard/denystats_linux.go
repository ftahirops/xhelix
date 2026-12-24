//go:build linux

package egressguard

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

const (
	statDeniedName  = "xh_egress_denied"
	statAllowedName = "xh_egress_allowed"
	statTotalName   = "xh_egress_deny_total"
	statLostName    = "xh_egress_stat_lost"
)

// validateStatABI rejects an object without the verdict-accounting maps (an
// older object would otherwise load and silently never mark a denial).
func validateStatABI(spec *ebpf.CollectionSpec) error {
	stale := errors.New("egressguard: BPF object is stale: it lacks the verdict-accounting maps; rebuild and install the matching xhelix-egressguard.o")
	d, a, t, l := spec.Maps[statDeniedName], spec.Maps[statAllowedName], spec.Maps[statTotalName], spec.Maps[statLostName]
	if d == nil || d.Type != ebpf.LRUHash || d.KeySize != statKeySize || d.ValueSize != statValueSize ||
		a == nil || a.Type != ebpf.Hash || a.KeySize != statKeySize || a.ValueSize != statValueSize ||
		t == nil || t.Type != ebpf.Hash || t.KeySize != 8 || t.ValueSize != statValueSize ||
		l == nil || l.Type != ebpf.Array || l.KeySize != 4 || l.ValueSize != 8 {
		return stale
	}
	return nil
}

// DenyStats reads the verdict counters of the pinned maps. The backend lock
// is held only to take the map handles; iteration is lock-free.
func (e *ebpfBackend) DenyStats() (DenySnapshot, error) {
	var snap DenySnapshot
	e.mu.Lock()
	if err := e.ensureLoadedLocked(); err != nil {
		e.mu.Unlock()
		return snap, err
	}
	denied, allowed, total, lost := e.collection.Maps[statDeniedName], e.collection.Maps[statAllowedName], e.collection.Maps[statTotalName], e.collection.Maps[statLostName]
	e.mu.Unlock()
	if denied == nil || allowed == nil || total == nil || lost == nil {
		return snap, errors.New("egressguard: verdict-accounting maps missing after load")
	}
	merged := map[[statKeySize]byte]*DenyTuple{}
	read := func(m *ebpf.Map, isDenied bool) error {
		var key [statKeySize]byte
		var val [statValueSize]byte
		it := m.Iterate()
		for it.Next(&key, &val) {
			t := merged[key]
			if t == nil {
				dt, err := decodeStatKey(key[:])
				if err != nil {
					return err
				}
				t = &dt
				merged[key] = t
			}
			count := binary.LittleEndian.Uint64(val[0:8])
			if isDenied {
				t.Denied = count
			} else {
				t.Allowed = count
			}
			if first := binary.LittleEndian.Uint64(val[8:16]); t.FirstNS == 0 || first < t.FirstNS {
				t.FirstNS = first
			}
			if last := binary.LittleEndian.Uint64(val[16:24]); last > t.LastNS {
				t.LastNS = last
			}
		}
		return it.Err()
	}
	if err := read(denied, true); err != nil {
		return snap, fmt.Errorf("egressguard: read denied verdicts: %w", err)
	}
	if err := read(allowed, false); err != nil {
		return snap, fmt.Errorf("egressguard: read allowed verdicts: %w", err)
	}
	for _, t := range merged {
		snap.Tuples = append(snap.Tuples, *t)
	}
	snap.TotalDenied = map[uint64]uint64{}
	var owner uint64
	var val [statValueSize]byte
	it := total.Iterate()
	for it.Next(&owner, &val) {
		snap.TotalDenied[owner] = binary.LittleEndian.Uint64(val[0:8])
	}
	if err := it.Err(); err != nil {
		return snap, fmt.Errorf("egressguard: read denied totals: %w", err)
	}
	var zero uint32
	if err := lost.Lookup(&zero, &snap.Lost); err != nil {
		return snap, fmt.Errorf("egressguard: read verdict loss counter: %w", err)
	}
	return snap, nil
}
