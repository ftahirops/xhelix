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
	blindRepeatEvery = time.Hour // one weak signal per identical change per hour
	blindPathWindow  = time.Hour
	blindPathMax     = 6 // and at most this many DIFFERENT changes per path per window
	blindMaxKeys     = 4096
)

// blindKey identifies one change: path, action and the new content hash, mode
// and owner. Keying on the path alone let one legitimate (or hostile) write
// spend the hour's budget and hide a different, real change to the same file
// (independent review, 2026-12-24). A different change is a different key and
// is reported at once, subject to the per-path cap.
func blindKey(path, action string, tags map[string]string) string {
	return path + "|" + action + "|" + tags["sha256"] + "|" + tags["file_mode"] + "|" + tags["file_uid"] + "|" + tags["file_gid"]
}

// blindLimiter is a bounded sliding-window counter per key.
type blindLimiter struct {
	mu  sync.Mutex
	hit map[string][]time.Time
}

// allow reports whether key may alert once per interval (see allowN).
func (b *blindLimiter) allow(key string, now time.Time, every time.Duration) bool {
	return b.allowN(key, now, every, 1)
}

// allowN reports whether key has had fewer than max alerts within window, and
// records this one if so.
func (b *blindLimiter) allowN(key string, now time.Time, window time.Duration, max int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hit == nil {
		b.hit = make(map[string][]time.Time)
	}
	times := b.hit[key][:0:0]
	for _, at := range b.hit[key] {
		if now.Sub(at) < window {
			times = append(times, at)
		}
	}
	if len(times) >= max {
		b.hit[key] = times
		return false
	}
	if _, known := b.hit[key]; !known && len(b.hit) >= blindMaxKeys {
		for k, ts := range b.hit { // drop keys with nothing left in the window first
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= window {
				delete(b.hit, k)
			}
		}
		if len(b.hit) >= blindMaxKeys {
			// Still full of live keys: forget them all rather than grow. The
			// cost is at most a few extra weak signals.
			b.hit = make(map[string][]time.Time)
		}
	}
	b.hit[key] = append(times, now)
	return true
}
