package connstate

// Bounded, O(1) row eviction, per-process quota and the long-TTL origin index
// (P2b-B review fixes 1, 7).
//
// Rows live on one of three global recency lists, by how expensive they are to
// lose:
//
//	tier 0  terminal rows (closed / reset / idle-timeout): nothing live is lost
//	tier 1  live rows whose direction is not a proven connect (unknown origin,
//	        accepted, ambiguous UDP): cheapest live rows to lose
//	tier 2  live connect (or bidirectional) rows: the origin we most need to
//	        keep, e.g. a sparse C2 flow that is quiet for hours
//
// Eviction takes the least-recently-used row of the lowest non-empty tier, so
// one insert at the cap is O(1) under the write lock and live connect rows are
// only sacrificed when nothing else exists. A per-process quota (a process
// generation cannot hold more than procQuota rows) makes a UDP fan-out or port
// scan evict its OWN oldest rows instead of everyone else's.
//
// Whatever is evicted or idle-swept while still live keeps its origin in a
// compact index (5-tuple + process generation -> origin) with a much longer TTL
// than the row, so a flow that wakes up after eviction recovers its origin
// instead of becoming "unknown / preexisting". Rows that were really CLOSED are
// never indexed (a later row on the same tuple is a new flow).

import (
	"container/list"
	"net/netip"
	"time"
)

const (
	defaultProcQuotaMin = 256
	procScan            = 32 // bounded look-back inside a process list
	// DefaultOriginIndexTTL / DefaultOriginIndexMax bound the origin memory.
	DefaultOriginIndexTTL = 24 * time.Hour
	DefaultOriginIndexMax = 65536
)

type unboundKey struct {
	pid  uint32
	dst  netip.Addr
	port uint16
}

type evictCounters struct {
	terminal, lowValue, liveConnect, procQuota uint64
}

func tierOf(c *Conn) uint8 {
	if isTerminal(c.State) {
		return 0
	}
	if c.Origin == OriginConnect || c.Origin == OriginBidirectional {
		return 2
	}
	return 1
}

// reclassLocked (re)places c on its tier list at the front. Caller holds mu.
func (t *Table) reclassLocked(c *Conn) {
	nt := tierOf(c)
	if c.gel != nil {
		if c.tier == nt {
			t.lru[nt].MoveToFront(c.gel)
			return
		}
		t.lru[c.tier].Remove(c.gel)
	}
	c.tier = nt
	c.gel = t.lru[nt].PushFront(c)
}

// touchLocked records activity at when and refreshes recency. Caller holds mu.
func (t *Table) touchLocked(c *Conn, when time.Time) {
	c.LastSeen = when
	t.reclassLocked(c)
	if c.pel != nil {
		if l := t.procLRU[c.PID]; l != nil {
			l.MoveToFront(c.pel)
		}
	}
}

func (t *Table) procListInsertLocked(c *Conn) {
	if c.pel != nil || c.PID == 0 {
		return
	}
	l := t.procLRU[c.PID]
	if l == nil {
		l = list.New()
		t.procLRU[c.PID] = l
	}
	c.pel = l.PushFront(c)
}

func (t *Table) procListRemoveLocked(pid uint32, c *Conn) {
	if c.pel == nil {
		return
	}
	if l := t.procLRU[pid]; l != nil {
		l.Remove(c.pel)
		if l.Len() == 0 {
			delete(t.procLRU, pid)
		}
	}
	c.pel = nil
}

func (t *Table) quotaLocked() int {
	q := t.procQuota
	if q <= 0 {
		q = t.cap / 10
		if q < defaultProcQuotaMin {
			q = defaultProcQuotaMin
		}
	}
	if q > t.cap {
		q = t.cap
	}
	return q
}

// SetPerProcessQuota overrides the per-process-generation row quota
// (<=0 restores the default max(256, cap/10)).
func (t *Table) SetPerProcessQuota(n int) {
	t.mu.Lock()
	t.procQuota = n
	t.mu.Unlock()
}

// evictVictimLocked removes the chosen row, indexing its origin when it was
// still live, and counts the reason.
func (t *Table) evictVictimLocked(c *Conn, procQuota bool) {
	switch {
	case procQuota:
		t.evict.procQuota++
	case c.tier == 0:
		t.evict.terminal++
	case c.tier == 1:
		t.evict.lowValue++
	default:
		t.evict.liveConnect++
	}
	if c.State != StateClosed && c.State != StateReset {
		t.stashOriginLocked(c)
	}
	t.removeLocked(c.Tuple)
}

// evictGlobalLocked frees one row from the lowest non-empty tier: O(1).
func (t *Table) evictGlobalLocked() bool {
	for i := 0; i < 3; i++ {
		if e := t.lru[i].Back(); e != nil {
			t.evictVictimLocked(e.Value.(*Conn), false)
			return true
		}
	}
	return false
}

// evictProcLocked frees one row of pid's own: prefer a terminal row, then a
// non-connect row, else its least recent, scanning at most procScan rows from
// the cold end.
func (t *Table) evictProcLocked(pid uint32) bool {
	l := t.procLRU[pid]
	if l == nil || l.Len() == 0 {
		return false
	}
	var best *Conn
	n := 0
	for e := l.Back(); e != nil && n < procScan; e, n = e.Prev(), n+1 {
		c := e.Value.(*Conn)
		if best == nil || tierOf(c) < tierOf(best) {
			best = c
			if tierOf(c) == 0 {
				break
			}
		}
	}
	t.evictVictimLocked(best, true)
	return true
}

// ---------------------------------------------------------------- origin index

type originKey struct {
	tup  Tuple
	pid  uint32
	boot uint64
}

type originEntry struct {
	key    originKey
	origin Origin
	basis  string
	last   time.Time
}

type originIndex struct {
	m       map[originKey]*list.Element
	l       *list.List
	max     int
	ttl     time.Duration
	evicted uint64 // dropped by the size bound
	hits    uint64 // origins recovered
}

func newOriginIndex() originIndex {
	return originIndex{
		m: make(map[originKey]*list.Element, 256), l: list.New(),
		max: DefaultOriginIndexMax, ttl: DefaultOriginIndexTTL,
	}
}

// SetOriginIndex overrides the origin-memory bound and TTL (<=0 keeps the
// current value).
func (t *Table) SetOriginIndex(max int, ttl time.Duration) {
	t.mu.Lock()
	if max > 0 {
		t.oidx.max = max
	}
	if ttl > 0 {
		t.oidx.ttl = ttl
	}
	t.mu.Unlock()
}

// stashOriginLocked remembers a live row's origin before the row is dropped.
func (t *Table) stashOriginLocked(c *Conn) {
	if c.Origin == OriginUnknown || c.PID == 0 {
		return
	}
	k := originKey{c.Tuple, c.PID, c.StartBootNS}
	ix := &t.oidx
	if e, ok := ix.m[k]; ok {
		en := e.Value.(*originEntry)
		en.origin, en.basis, en.last = c.Origin, c.OriginBasis, c.LastSeen
		ix.l.MoveToFront(e)
		return
	}
	ix.m[k] = ix.l.PushFront(&originEntry{k, c.Origin, c.OriginBasis, c.LastSeen})
	for len(ix.m) > ix.max {
		e := ix.l.Back()
		delete(ix.m, e.Value.(*originEntry).key)
		ix.l.Remove(e)
		ix.evicted++
	}
}

// recoverOriginLocked returns the remembered origin of (tup, process
// generation) if still within the TTL.
func (t *Table) recoverOriginLocked(tup Tuple, a ConnectEvent, now time.Time) (Origin, string, bool) {
	if a.PID == 0 {
		return OriginUnknown, "", false
	}
	ix := &t.oidx
	k := originKey{tup, a.PID, a.StartBootNS}
	e, ok := ix.m[k]
	if !ok {
		return OriginUnknown, "", false
	}
	en := e.Value.(*originEntry)
	if now.Sub(en.last) > ix.ttl {
		delete(ix.m, k)
		ix.l.Remove(e)
		return OriginUnknown, "", false
	}
	ix.hits++
	return en.origin, en.basis, true
}

// forgetOriginLocked drops a remembered origin (a new connect/accept on the
// tuple supersedes it).
func (t *Table) forgetOriginLocked(tup Tuple, pid uint32, boot uint64) {
	k := originKey{tup, pid, boot}
	if e, ok := t.oidx.m[k]; ok {
		delete(t.oidx.m, k)
		t.oidx.l.Remove(e)
	}
}
