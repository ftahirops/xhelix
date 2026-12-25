package cagedns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Lookup is the injectable name source. ttl is the answer TTL when the
// source knows it, 0 otherwise (the system resolver does not expose TTLs, so
// its answers get MinTTL).
type Lookup interface {
	LookupAddrs(ctx context.Context, host string) (addrs []netip.Addr, ttl time.Duration, err error)
}

// SystemLookup uses the host's resolver (net.DefaultResolver).
type SystemLookup struct{}

func (SystemLookup) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	a, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	return a, 0, err
}

var (
	ErrRateLimited = errors.New("cagedns: resolver rate limit reached")
	ErrRefused     = errors.New("cagedns: answer refused")
)

// ResolverOptions bounds the resolver. Zero values take the defaults.
type ResolverOptions struct {
	Lookup          Lookup
	MinTTL, MaxTTL  time.Duration // defaults 30s / 1h
	Timeout         time.Duration // per lookup, default 5s
	MaxConcurrent   int           // default 4
	RatePerSecond   float64       // sustained lookups/s, default 5
	Burst           int           // default 10
	MaxAddrsPerName int           // default 8
	// LocalAddrs lists the host's own interface addresses (nil: read them from
	// the interfaces on each answer). A name resolving to one of them is refused
	// unless the signed static entries list that exact address.
	LocalAddrs func() []netip.Addr
	Now        func() time.Time
}

type cacheEntry struct {
	addrs   []netip.Addr
	looked  time.Time // when the lookup that produced these addresses ran
	expires time.Time
}

// Answer is a validated answer with its freshness facts kept apart (review
// finding 14): FromCache says no lookup ran for this call, LookedUpAt is when
// the addresses were really obtained, Expires is the cache expiry.
type Answer struct {
	Addrs      []netip.Addr
	LookedUpAt time.Time
	Expires    time.Time
	FromCache  bool
}

// Resolver resolves declared names into VALIDATED addresses.
type Resolver struct {
	o   ResolverOptions
	sem chan struct{}

	mu     sync.Mutex
	cache  map[string]cacheEntry
	tokens float64
	last   time.Time
}

func NewResolver(o ResolverOptions) *Resolver {
	if o.Lookup == nil {
		o.Lookup = SystemLookup{}
	}
	if o.MinTTL <= 0 {
		o.MinTTL = 30 * time.Second
	}
	if o.MaxTTL <= 0 {
		o.MaxTTL = time.Hour
	}
	if o.MaxTTL < o.MinTTL {
		o.MaxTTL = o.MinTTL
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.MaxConcurrent <= 0 {
		o.MaxConcurrent = 4
	}
	if o.RatePerSecond <= 0 {
		o.RatePerSecond = 5
	}
	if o.Burst <= 0 {
		o.Burst = 10
	}
	if o.MaxAddrsPerName <= 0 {
		o.MaxAddrsPerName = 8
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.LocalAddrs == nil {
		o.LocalAddrs = interfaceAddrs
	}
	return &Resolver{o: o, sem: make(chan struct{}, o.MaxConcurrent), cache: map[string]cacheEntry{},
		tokens: float64(o.Burst), last: o.Now()}
}

func (r *Resolver) clampTTL(ttl time.Duration) time.Duration {
	if ttl < r.o.MinTTL {
		return r.o.MinTTL
	}
	if ttl > r.o.MaxTTL {
		return r.o.MaxTTL
	}
	return ttl
}

func (r *Resolver) takeToken() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.o.Now()
	r.tokens += now.Sub(r.last).Seconds() * r.o.RatePerSecond
	if max := float64(r.o.Burst); r.tokens > max {
		r.tokens = max
	}
	r.last = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

// Explicit is the set of exact addresses the signed policy's static egress
// entries already list ON THE SAME PORT AND PROTOCOL as the name being resolved. An answer address in a restricted range (loopback,
// link-local, metadata, private, CGNAT) is accepted ONLY if it is in this set;
// nil means none is.
type Explicit map[netip.Addr]struct{}

// Resolve returns the validated, sorted addresses of host. ANY refused or
// invalid address in the answer refuses the WHOLE answer: a mixed answer is
// a compromised or rebinding resolver, not a partly usable one. The cache
// holds the validated answer for its (clamped) TTL; the restricted-range rule
// is re-applied on every call because explicit is per name (address+port+protocol).
func (r *Resolver) Resolve(ctx context.Context, host string, explicit Explicit) ([]netip.Addr, error) {
	a, err := r.ResolveDetailed(ctx, host, explicit, 0)
	return a.Addrs, err
}

// ResolveDetailed is Resolve with the answer's freshness facts. A cache entry
// whose lookup is older than maxAge (0: no limit) is not used: a stale-budget
// decision must be made on a real answer, not on a cache hit that merely
// repeats an old one.
func (r *Resolver) ResolveDetailed(ctx context.Context, host string, explicit Explicit, maxAge time.Duration) (Answer, error) {
	if err := ValidateHost(host); err != nil {
		return Answer{}, err
	}
	r.mu.Lock()
	if e, ok := r.cache[host]; ok && r.o.Now().Before(e.expires) && (maxAge <= 0 || r.o.Now().Sub(e.looked) <= maxAge) {
		raw := append([]netip.Addr(nil), e.addrs...)
		r.mu.Unlock()
		addrs, err := r.Filter(host, raw, explicit)
		if err != nil {
			return Answer{}, err
		}
		return Answer{Addrs: addrs, LookedUpAt: e.looked, Expires: e.expires, FromCache: true}, nil
	}
	r.mu.Unlock()

	if !r.takeToken() {
		return Answer{}, ErrRateLimited
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return Answer{}, ctx.Err()
	}
	lctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	raw, ttl, err := r.o.Lookup.LookupAddrs(lctx, host)
	if err != nil {
		return Answer{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	addrs, err := r.Filter(host, raw, explicit)
	if err != nil {
		return Answer{}, err
	}
	looked := r.o.Now()
	expires := looked.Add(r.clampTTL(ttl))
	r.mu.Lock()
	r.cache[host] = cacheEntry{addrs: addrs, looked: looked, expires: expires}
	r.mu.Unlock()
	return Answer{Addrs: append([]netip.Addr(nil), addrs...), LookedUpAt: looked, Expires: expires}, nil
}

// Filter validates a raw answer.
func (r *Resolver) Filter(host string, raw []netip.Addr, explicit Explicit) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: %s has no addresses", ErrRefused, host)
	}
	if len(raw) > r.o.MaxAddrsPerName {
		return nil, fmt.Errorf("%w: %s returned %d addresses (limit %d)", ErrRefused, host, len(raw), r.o.MaxAddrsPerName)
	}
	local := map[netip.Addr]struct{}{}
	for _, a := range r.o.LocalAddrs() {
		local[a.Unmap()] = struct{}{}
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range raw {
		a = a.Unmap()
		if why := refuseReason(a, explicit, local); why != "" {
			return nil, fmt.Errorf("%w: %s resolved to %s (%s)", ErrRefused, host, a, why)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

var (
	metadataV4 = netip.MustParseAddr("169.254.169.254")
	metadataV6 = netip.MustParseAddr("fd00:ec2::254")
	cgnat      = netip.MustParsePrefix("100.64.0.0/10")

	// Special-use space that is never a public service (RFC 6890 and friends).
	specialUse = []struct {
		p   netip.Prefix
		why string
	}{
		{netip.MustParsePrefix("0.0.0.0/8"), "this-network (0.0.0.0/8)"},
		{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments (192.0.0.0/24)"},
		{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking (198.18.0.0/15)"},
		{netip.MustParsePrefix("240.0.0.0/4"), "reserved (240.0.0.0/4)"},
		{netip.MustParsePrefix("::/96"), "IPv4-compatible IPv6 (::/96)"},
		{netip.MustParsePrefix("100::/64"), "discard-only (100::/64)"},
		{netip.MustParsePrefix("fec0::/10"), "deprecated site-local (fec0::/10)"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "local-use NAT64 (64:ff9b:1::/48)"},
		{netip.MustParsePrefix("2001::/32"), "Teredo (2001::/32)"},
	}
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// interfaceAddrs is every address configured on a local interface.
func interfaceAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// embeddedV4 returns the IPv4 address a NAT64 (64:ff9b::/96) or 6to4 (2002::/16)
// address embeds; such an address reaches that v4 through a gateway, so it is
// judged as the v4 it carries.
func embeddedV4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64WellKnown.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// refuseReason is why an answer address is unusable ("" = usable). Invalid,
// unspecified and multicast addresses are never usable. Loopback, link-local,
// the metadata addresses, private, CGNAT and other special-use space, the host's
// own addresses and anything embedding such a v4 (NAT64, 6to4) are usable only
// when the exact address is in explicit (the signed static policy already
// allows it).
func refuseReason(a netip.Addr, explicit Explicit, local map[netip.Addr]struct{}) string {
	switch {
	case !a.IsValid() || a.Zone() != "":
		return "invalid address"
	case a.IsUnspecified():
		return "unspecified"
	case a.IsMulticast():
		return "multicast"
	}
	why := ""
	switch {
	case a == metadataV4 || a == metadataV6:
		why = "cloud metadata address"
	case a.IsLoopback():
		why = "loopback"
	case a.IsLinkLocalUnicast():
		why = "link-local"
	case a.IsPrivate() || cgnat.Contains(a):
		why = "private address space"
	}
	if _, ok := local[a]; why == "" && ok {
		why = "an address of this host"
	}
	if why == "" {
		for _, s := range specialUse {
			if s.p.Contains(a) {
				why = "special-use address " + s.why
				break
			}
		}
	}
	if why == "" {
		if v4, ok := embeddedV4(a); ok {
			if inner := refuseReason(v4, nil, local); inner != "" {
				why = "embeds a restricted IPv4 (" + v4.String() + ")"
			}
		}
	}
	if why == "" {
		return ""
	}
	if _, ok := explicit[a]; ok {
		return ""
	}
	return why + " not listed in the signed static egress entries"
}
