package domainrep

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
)

// domainSet is a compact immutable set of domain names stored as sorted
// 64-bit FNV-1a hashes (8 bytes/entry instead of ~60 for a Go map of
// strings; the 7-day NRD list alone is ~2.3M names). A false positive
// needs a 64-bit collision: with 5M entries the per-query probability is
// ~3e-13, accepted and documented.
type domainSet struct {
	h []uint64
}

func hashName(s string) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime
	}
	return h
}

func newDomainSet(hashes []uint64) *domainSet {
	sort.Slice(hashes, func(i, j int) bool { return hashes[i] < hashes[j] })
	out := hashes[:0]
	for i, v := range hashes {
		if i == 0 || v != hashes[i-1] {
			out = append(out, v)
		}
	}
	return &domainSet{h: out}
}

func (s *domainSet) has(name string) bool {
	if s == nil || len(s.h) == 0 {
		return false
	}
	x := hashName(name)
	i := sort.Search(len(s.h), func(i int) bool { return s.h[i] >= x })
	return i < len(s.h) && s.h[i] == x
}

func (s *domainSet) len() int {
	if s == nil {
		return 0
	}
	return len(s.h)
}

// ipRange is an inclusive range of 16-byte (v4-mapped for IPv4) keys.
type ipRange struct{ lo, hi [16]byte }

// ipSet is an immutable set of disjoint, sorted address ranges.
type ipSet struct {
	r []ipRange
}

// addrKey maps IPv4 to its v4-mapped form so v4 and v6 share one key space.
func addrKey(a netip.Addr) [16]byte { return a.As16() }

func prefixRange(p netip.Prefix) ipRange {
	p = p.Masked()
	a := p.Addr()
	bits := p.Bits()
	if a.Is4() {
		bits += 96
	}
	lo := a.As16()
	hi := lo
	for i := bits; i < 128; i++ {
		hi[i/8] |= 1 << (7 - uint(i%8))
	}
	return ipRange{lo: lo, hi: hi}
}

func cmpKey(a, b [16]byte) int {
	x, y := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(b[:8])
	if x != y {
		if x < y {
			return -1
		}
		return 1
	}
	x, y = binary.BigEndian.Uint64(a[8:]), binary.BigEndian.Uint64(b[8:])
	if x != y {
		if x < y {
			return -1
		}
		return 1
	}
	return 0
}

func incKey(k [16]byte) ([16]byte, bool) {
	for i := 15; i >= 0; i-- {
		k[i]++
		if k[i] != 0 {
			return k, true
		}
	}
	return k, false
}

// newIPSet sorts and merges overlapping/adjacent ranges so lookup is a
// single binary search (the threatintel package learned this the hard
// way: Spamhaus and FireHOL overlap).
func newIPSet(in []ipRange) *ipSet {
	if len(in) == 0 {
		return &ipSet{}
	}
	sort.Slice(in, func(i, j int) bool { return cmpKey(in[i].lo, in[j].lo) < 0 })
	out := make([]ipRange, 0, len(in))
	cur := in[0]
	for _, r := range in[1:] {
		next, ok := incKey(cur.hi)
		if cmpKey(r.lo, cur.hi) <= 0 || ok && cmpKey(r.lo, next) == 0 {
			if cmpKey(r.hi, cur.hi) > 0 {
				cur.hi = r.hi
			}
			continue
		}
		out = append(out, cur)
		cur = r
	}
	out = append(out, cur)
	return &ipSet{r: out}
}

func (s *ipSet) has(a netip.Addr) bool {
	if s == nil || len(s.r) == 0 {
		return false
	}
	k := addrKey(a.Unmap())
	i := sort.Search(len(s.r), func(i int) bool { return cmpKey(s.r[i].hi, k) >= 0 })
	return i < len(s.r) && cmpKey(s.r[i].lo, k) <= 0
}

func (s *ipSet) len() int {
	if s == nil {
		return 0
	}
	return len(s.r)
}

// tokenSet is a plain string set for small lists (JA3 hashes, cert
// SHA-1s, ASNs) — at most tens of thousands of entries.
type tokenSet map[string]struct{}

func (t tokenSet) has(s string) bool {
	if t == nil {
		return false
	}
	_, ok := t[strings.ToLower(s)]
	return ok
}
