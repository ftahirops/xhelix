package egressguard

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

// denyCache is a bounded in-memory map keyed by (lineageID, cgroupID,
// destKey). Used by Guard.ApplyDeny to suppress duplicate scoped denies
// without conflating workloads that share a lineage label or destination.
//
// Bounded by maxEntries (default 4096) to prevent unbounded growth
// under attack. LRU eviction by insertion order (last add wins).
type denyCache struct {
	mu         sync.Mutex
	entries    map[string]time.Time // key → expiry
	maxEntries int
}

func newDenyCache() *denyCache {
	return &denyCache{
		entries:    make(map[string]time.Time),
		maxEntries: 4096,
	}
}

func cacheKey(lineage, cgroup uint64, destKey string) string {
	return strconv.FormatUint(lineage, 10) + ":" + strconv.FormatUint(cgroup, 10) + ":" + destKey
}

func (c *denyCache) has(lineage, cgroup uint64, destKey string) bool {
	if destKey == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey(lineage, cgroup, destKey)
	exp, ok := c.entries[key]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(c.entries, key)
		return false
	}
	return true
}

func (c *denyCache) add(lineage, cgroup uint64, destKey string, ttl time.Duration) {
	if destKey == "" || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Bound: if at cap, evict ~10% oldest by re-scanning. Simple.
	if len(c.entries) >= c.maxEntries {
		threshold := time.Now()
		for k, exp := range c.entries {
			if exp.Before(threshold) {
				delete(c.entries, k)
			}
			if len(c.entries) < c.maxEntries*9/10 {
				break
			}
		}
		// If still at cap, drop random until under limit.
		for k := range c.entries {
			if len(c.entries) < c.maxEntries*9/10 {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[cacheKey(lineage, cgroup, destKey)] = time.Now().Add(ttl)
}

// removeScope drops cached entries for the same kernel scope and destination
// after a separately verified backend removal.
func (c *denyCache) removeScope(cgroup uint64, destKey string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cgroupText := strconv.FormatUint(cgroup, 10)
	for key := range c.entries {
		parts := strings.SplitN(key, ":", 3)
		if len(parts) == 3 && parts[1] == cgroupText && parts[2] == destKey {
			delete(c.entries, key)
		}
	}
}

// Size returns the current entry count (test/metrics helper).
func (c *denyCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
