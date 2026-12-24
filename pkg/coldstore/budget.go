package coldstore

// Per-owner (per-workload) fairness inside the one archive budget.
//
// The directory still has ONE hard byte cap (MaxBytes) and ONE free-space
// floor. What changes is WHO pays when either is hit: every owner writes its
// own segments (ev-<ns>.<owner>.jsonl.gz; unowned events keep the old name),
// and eviction always takes the OLDEST segment of the owner that currently
// holds the MOST bytes. That is max-min fairness: an owner below the others'
// usage is never touched while a bigger one exists, so a flooding workload
// converges to the same size as the quietest owner that still has data
// instead of evicting everybody's history; with one owner it is exactly the
// previous oldest-first behaviour.
//
// Limits: the guarantee is per segment (segments are at most MaxBytes/8, so
// the granularity of fairness is one segment), and eviction by size does not
// look at age across owners (the retention horizon, DropOldDays, still does).
// An owner's only segment is evicted only when it is the largest and the
// total cap leaves no other choice.

import (
	"sort"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

const (
	maxOwnerNameLen = 48
	// maxOwners bounds distinct owners so a misbehaving Owner function cannot
	// create unbounded files; owners beyond it share OwnerOverflow.
	maxOwners     = 256
	OwnerOverflow = "_other"
)

// sanitizeOwner maps an owner name to a file-name-safe form. "" stays "".
func sanitizeOwner(o string) string {
	if o == "" {
		return ""
	}
	b := make([]byte, 0, len(o))
	for i := 0; i < len(o) && len(b) < maxOwnerNameLen; i++ {
		c := o[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	return string(b)
}

func segmentName(start int64, owner string) string {
	num := strconv.FormatInt(start, 10)
	for len(num) < 20 {
		num = "0" + num
	}
	if owner == "" {
		return segPrefix + num + segSuffix
	}
	return segPrefix + num + "." + owner + segSuffix
}

type ownerGroup struct {
	owner  string
	events []*model.Event
}

// groupByOwner splits a batch by owner, keeping the order within each owner
// and ordering the groups by first appearance.
func (s *Store) groupByOwner(batch []*model.Event) []ownerGroup {
	if s.owner == nil {
		return []ownerGroup{{owner: "", events: batch}}
	}
	idx := map[string]int{}
	var out []ownerGroup
	for _, e := range batch {
		o := sanitizeOwner(s.owner(e))
		i, ok := idx[o]
		if !ok {
			if len(idx) >= maxOwners {
				o = OwnerOverflow
				if i, ok = idx[o]; !ok {
					idx[o], i = len(out), len(out)
					out = append(out, ownerGroup{owner: o})
				}
			} else {
				idx[o], i = len(out), len(out)
				out = append(out, ownerGroup{owner: o})
			}
		}
		out[i].events = append(out[i].events, e)
	}
	return out
}

// activeIndexLocked is the index of the owner's appendable segment, or -1.
func (s *Store) activeIndexLocked(owner string) int {
	for i := len(s.segs) - 1; i >= 0; i-- {
		if s.segs[i].owner == owner && s.segs[i].open {
			return i
		}
	}
	return -1
}

// victimLocked picks the segment to evict: the oldest of the owner holding the
// most bytes (ties: the owner whose oldest segment is older).
func (s *Store) victimLocked() int {
	bytes := map[string]int64{}
	oldest := map[string]int{}
	for i, g := range s.segs {
		bytes[g.owner] += g.size
		if _, ok := oldest[g.owner]; !ok {
			oldest[g.owner] = i // segs are sorted oldest first
		}
	}
	bestBytes, bestIdx := int64(-1), 0
	for o, b := range bytes {
		if b > bestBytes || b == bestBytes && oldest[o] < bestIdx {
			bestBytes, bestIdx = b, oldest[o]
		}
	}
	return bestIdx
}

// segmentEndsBeforeLocked: everything in segs[i] is older than cutoff. With
// known bounds that is its newest event; otherwise the creation time of the
// next segment of the same owner (nothing was appended after that), and for an
// owner's last sealed segment the file's modification time.
func (s *Store) segmentEndsBeforeLocked(i int, cutoff int64) bool {
	seg := s.segs[i]
	if seg.known && seg.maxT != 0 {
		return seg.maxT <= cutoff
	}
	for j := i + 1; j < len(s.segs); j++ {
		if s.segs[j].owner == seg.owner {
			return s.segs[j].start <= cutoff
		}
	}
	return seg.mod != 0 && seg.mod <= cutoff
}

type ownerCounters struct {
	written      uint64
	evictedSegs  uint64
	evictedBytes uint64
}

func (s *Store) ownerCountersLocked(owner string) *ownerCounters {
	c := s.ownerStat[owner]
	if c == nil {
		c = &ownerCounters{}
		s.ownerStat[owner] = c
	}
	return c
}

// OwnerStat is one owner's share of the archive.
type OwnerStat struct {
	Owner        string `json:"owner"` // "" is shown as "(none)"
	Bytes        int64  `json:"bytes"`
	Segments     int    `json:"segments"`
	Written      uint64 `json:"written"`
	EvictedSegs  uint64 `json:"evicted_segments"`
	EvictedBytes uint64 `json:"evicted_bytes"`
}

func (s *Store) ownerStatsLocked() []OwnerStat {
	by := map[string]*OwnerStat{}
	get := func(o string) *OwnerStat {
		st := by[o]
		if st == nil {
			name := o
			if name == "" {
				name = "(none)"
			}
			st = &OwnerStat{Owner: name}
			by[o] = st
		}
		return st
	}
	for _, g := range s.segs {
		st := get(g.owner)
		st.Bytes += g.size
		st.Segments++
	}
	for o, c := range s.ownerStat {
		st := get(o)
		st.Written, st.EvictedSegs, st.EvictedBytes = c.written, c.evictedSegs, c.evictedBytes
	}
	if len(by) == 1 {
		if _, onlyNone := by[""]; onlyNone {
			return nil // nothing is owned: keep the old, smaller Stats
		}
	}
	out := make([]OwnerStat, 0, len(by))
	for _, st := range by {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return strings.Compare(out[i].Owner, out[j].Owner) < 0 })
	return out
}
