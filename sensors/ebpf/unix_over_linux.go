//go:build linux

package ebpf

import (
	"strconv"

	"github.com/xhelix/xhelix/pkg/model"
)

// unixBudgetVal mirrors struct xh_unix_budget_val.
type unixBudgetVal struct {
	WindowStart uint64
	N           uint64
	Hi          uint64
	Over        uint64
}

// unixOverDeltas turns the kernel's cumulative per-slice "unix connect reports
// refused" counters into the growth since the last call (seen is updated). A
// counter that went down (entry evicted and recreated) counts as all new.
func unixOverDeltas(seen, cur map[uint64]uint64) map[uint64]uint64 {
	out := map[uint64]uint64{}
	for id, v := range cur {
		prev := seen[id]
		switch {
		case v > prev:
			out[id] = v - prev
		case v < prev && v > 0:
			out[id] = v
		}
		seen[id] = v
	}
	for id := range seen {
		if _, ok := cur[id]; !ok {
			delete(seen, id)
		}
	}
	return out
}

// unixOverEvent is the record raised when a workload's unix-connect reports
// were refused for exceeding the per-window budget: an attacker may be
// flooding decoy names. The pipeline resolves the workload from src_slice_id.
func unixOverEvent(slice, refused uint64) model.Event {
	ev := model.NewEvent("ebpf.unix", model.SeverityHigh)
	ev.Tags["kind"] = "unix_over_budget"
	ev.Tags["src_slice_id"] = strconv.FormatUint(slice, 10)
	ev.Tags["unix_refused"] = strconv.FormatUint(refused, 10)
	return ev
}

// pollUnixOver reads xh_unix_budget and emits one event per slice whose
// refused-report counter grew. Called from the scope refresh loop.
func (b *linuxBackend) pollUnixOver() {
	b.mu.Lock()
	coll, out := b.coll, b.out
	b.mu.Unlock()
	if coll == nil || out == nil {
		return
	}
	m := coll.Maps["xh_unix_budget"]
	if m == nil {
		return
	}
	cur := map[uint64]uint64{}
	var k uint64
	var v unixBudgetVal
	for it := m.Iterate(); it.Next(&k, &v); {
		cur[k] = v.Over
	}
	if b.unixOverSeen == nil {
		b.unixOverSeen = map[uint64]uint64{}
	}
	for id, n := range unixOverDeltas(b.unixOverSeen, cur) {
		select {
		case out <- unixOverEvent(id, n):
		default: // the consumer is saturated: the kernel counter keeps the total, the next poll re-reports growth
			b.unixOverSeen[id] -= n
		}
	}
}
