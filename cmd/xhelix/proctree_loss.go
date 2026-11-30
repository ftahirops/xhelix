package main

import (
	"sync"

	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/sensors"
)

// spawnLossSensorName is the only sensor whose drops can lose fork/exec
// records. FIM/netids/DNS sensors drop their own event kinds, which say nothing
// about the process tree and must not trigger reconcile passes.
const spawnLossSensorName = "ebpf"

// spawnLossCounters extracts the process-spawn evidence-loss counters from the
// eBPF sensor's health. DropConsumerFull/DropRingbuf/DropDecode are not
// broken down per event kind by the backend, so they are included whole (a
// conservative over-trigger confined to the eBPF sensor).
func spawnLossCounters(h sensors.Health) proctree.LossCounters {
	return proctree.LossCounters{
		RingbufDrops:  h.DropRingbuf,
		ConsumerDrops: h.DropConsumerFull,
		DecodeDrops:   h.DropDecode,
		KernelDrops:   h.DropKernel,
		ForkRateDrops: h.DropForkRateLimited,
	}
}

// spawnLossTracker turns the eBPF sensor's counters into one monotonic number.
// Each counter is tracked per sensor with delta accounting: a value lower than
// the last sample means the sensor restarted (counters reset), so the new value
// itself is the delta. The first sample of a counter is a baseline.
type spawnLossTracker struct {
	mu    sync.Mutex
	last  map[string]uint64
	total uint64
}

func (t *spawnLossTracker) observe(key string, cur uint64) {
	prev, seen := t.last[key]
	t.last[key] = cur
	switch {
	case !seen:
	case cur >= prev:
		t.total += cur - prev
	default:
		t.total += cur // counter reset (sensor restart)
	}
}

// Total samples ss and returns the monotonic spawn-loss total.
func (t *spawnLossTracker) Total(ss []sensors.Sensor) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last == nil {
		t.last = map[string]uint64{}
	}
	for _, sn := range ss {
		if sn.Name() != spawnLossSensorName {
			continue
		}
		c := spawnLossCounters(sn.Health())
		n := sn.Name()
		t.observe(n+"/ringbuf", c.RingbufDrops)
		t.observe(n+"/consumer", c.ConsumerDrops)
		t.observe(n+"/decode", c.DecodeDrops)
		t.observe(n+"/kernel", c.KernelDrops)
		t.observe(n+"/forkrate", c.ForkRateDrops)
	}
	return t.total
}

// spawnLossReport sums the raw counters of the spawn sensor for Stats output.
func spawnLossReport(ss []sensors.Sensor) proctree.LossCounters {
	var out proctree.LossCounters
	for _, sn := range ss {
		if sn.Name() != spawnLossSensorName {
			continue
		}
		c := spawnLossCounters(sn.Health())
		out.RingbufDrops += c.RingbufDrops
		out.ConsumerDrops += c.ConsumerDrops
		out.DecodeDrops += c.DecodeDrops
		out.KernelDrops += c.KernelDrops
		out.ForkRateDrops += c.ForkRateDrops
	}
	return out
}
