package autobaseline

import (
	"fmt"
	"strings"
)

// Limits bounds retained diagnostic/profile keys. MaxBytes is conservative key,
// entry and map admission accounting, not a measurement/cap of the Go heap,
// SQLite driver/cache, temporary query work, or total process memory.
type Limits struct {
	MaxImages            int
	MaxBehaviorsPerImage int
	MaxBehaviors         int
	MaxSHAsPerImage      int
	MaxBytes             uint64
	MaxImageBytes        int
	MaxActionBytes       int
	MaxDetailBytes       int
}

func defaultLimits(l Limits) (Limits, error) {
	if l.MaxImages == 0 {
		l.MaxImages = 4096
	}
	if l.MaxBehaviorsPerImage == 0 {
		l.MaxBehaviorsPerImage = 256
	}
	if l.MaxBehaviors == 0 {
		l.MaxBehaviors = 65536
	}
	if l.MaxSHAsPerImage == 0 {
		l.MaxSHAsPerImage = 64
	}
	if l.MaxBytes == 0 {
		l.MaxBytes = 32 << 20
	}
	if l.MaxImageBytes == 0 {
		l.MaxImageBytes = 8192
	}
	if l.MaxActionBytes == 0 {
		l.MaxActionBytes = 128
	}
	if l.MaxDetailBytes == 0 {
		l.MaxDetailBytes = 4096
	}
	if l.MaxImages < 1 || l.MaxImages > 65536 || l.MaxBehaviorsPerImage < 1 || l.MaxBehaviorsPerImage > 4096 || l.MaxBehaviors < 1 || l.MaxBehaviors > 1<<20 || l.MaxSHAsPerImage < 1 || l.MaxSHAsPerImage > 4096 || l.MaxBytes > 256<<20 || l.MaxImageBytes < 1 || l.MaxImageBytes > 32768 || l.MaxActionBytes < 1 || l.MaxActionBytes > 1024 || l.MaxDetailBytes < 1 || l.MaxDetailBytes > 32768 {
		return Limits{}, fmt.Errorf("autobaseline: invalid retention limits")
	}
	return l, nil
}

func (m *Manager) validKey(image string, b Behavior) bool {
	return image != "" && len(image) <= m.limits.MaxImageBytes && b.Action != "" && len(b.Action) <= m.limits.MaxActionBytes && len(b.Detail) <= m.limits.MaxDetailBytes
}

// markDropLocked records encountered losses, not the size of an unscanned tail.
// Persistence joins the existing flush transaction; no SQLite IO occurs here.
func (m *Manager) markDropLocked(reason string) {
	if m.dropped < ^uint64(0) {
		m.dropped++
	}
	m.incomplete = true
	m.lastDrop = reason
	m.lossDirty = true
	m.dirty = true
}

// admitKeyLocked reserves all required map/key accounting before any mutation.
// Keys are cloned so a short substring cannot retain an arbitrarily large input
// buffer. SHA history has an independent per-bare-image cardinality bound.
type behaviorEntry struct{ pending uint64 }

func (m *Manager) admitKeyLocked(image string, b Behavior) (*behaviorEntry, bool) {
	bs, exists := m.memCache[image]
	_, behaviorExists := bs[b]
	cost := uint64(0)
	if !exists {
		if len(m.memCache) >= m.limits.MaxImages {
			m.markDropLocked("image_limit")
			return nil, false
		}
		cost += uint64(256 + len(image))
	}
	if !behaviorExists {
		if len(bs) >= m.limits.MaxBehaviorsPerImage {
			m.markDropLocked("per_image_behavior_limit")
			return nil, false
		}
		if m.behaviors >= m.limits.MaxBehaviors {
			m.markDropLocked("behavior_limit")
			return nil, false
		}
		cost += uint64(160 + len(b.Action) + len(b.Detail))
	}
	bare, sha := "", ""
	historyExists, newSHA := true, false
	if idx := strings.Index(image, "|sha:"); idx >= 0 {
		bare, sha = image[:idx], image[idx+5:]
		if sha != "" {
			hs, ok := m.shaHistory[bare]
			historyExists = ok
			if _, ok := hs[sha]; !ok {
				if len(hs) >= m.limits.MaxSHAsPerImage {
					m.markDropLocked("hash_history_limit")
					return nil, false
				}
				newSHA = true
				cost += uint64(96 + len(sha))
				if !historyExists {
					cost += uint64(128 + len(bare))
				}
			}
		}
	}
	if cost > m.limits.MaxBytes-m.memoryBytes {
		m.markDropLocked("byte_limit")
		return nil, false
	}
	if !exists {
		bs = map[Behavior]*behaviorEntry{}
		m.memCache[strings.Clone(image)] = bs
	}
	if !behaviorExists {
		bs[Behavior{Action: strings.Clone(b.Action), Detail: strings.Clone(b.Detail)}] = &behaviorEntry{}
		m.behaviors++
	}
	if newSHA {
		if !historyExists {
			m.shaHistory[strings.Clone(bare)] = map[string]struct{}{}
		}
		m.shaHistory[bare][strings.Clone(sha)] = struct{}{}
	}
	m.memoryBytes += cost
	return bs[b], true
}
