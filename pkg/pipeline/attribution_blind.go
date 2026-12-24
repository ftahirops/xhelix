package pipeline

import (
	"sync"
	"time"
)

// Attribution-blind collection.
//
// With sensors.ebpf.scope: workloads the kernel sensor reports only processes
// of registered workloads. Host-wide file-integrity events then arrive with no
// actor (no PID, no comm) because nothing attributes them, not because the
// writer is suspicious. The verify engine scores "no actor" as evidence, which
// is right for a host-wide sensor and wrong here: on vps1 it produced 10,983
// brp.hard_deny alerts in 18 days, ~10,300 of them for ssh rewriting
// /root/.ssh/known_hosts (2026-12-02..20).
//
// In this mode an unattributed event is capped at a weak signal and repeats for
// the same path are rate limited. Attributed events (a PID or comm is present)
// are never touched.

const (
	blindRepeatEvery = time.Hour // one weak signal per path per hour
	blindMaxPaths    = 4096
)

// blindLimiter is a bounded per-key "at most once per interval" gate.
type blindLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// allow reports whether key may alert now, and records it if so.
func (b *blindLimiter) allow(key string, now time.Time, every time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last == nil {
		b.last = make(map[string]time.Time)
	}
	if at, ok := b.last[key]; ok && now.Sub(at) < every {
		return false
	}
	if len(b.last) >= blindMaxPaths {
		for k, at := range b.last { // drop expired entries first
			if now.Sub(at) >= every {
				delete(b.last, k)
			}
		}
		if len(b.last) >= blindMaxPaths {
			// Still full of live entries: forget them all rather than grow.
			// The cost is at most one extra weak signal per path.
			b.last = make(map[string]time.Time)
		}
	}
	b.last[key] = now
	return true
}
