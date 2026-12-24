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
	Now             func() time.Time
}

type cacheKey struct {
	host         string
	allowPrivate bool
}
type cacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

// Resolver resolves declared names into VALIDATED addresses.
type Resolver struct {
	o   ResolverOptions
	sem chan struct{}

	mu     sync.Mutex
	cache  map[cacheKey]cacheEntry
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
	return &Resolver{o: o, sem: make(chan struct{}, o.MaxConcurrent), cache: map[cacheKey]cacheEntry{},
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

// Resolve returns the validated, sorted addresses of host. ANY refused or
// invalid address in the answer refuses the WHOLE answer: a mixed answer is
// a compromised or rebinding resolver, not a partly usable one.
func (r *Resolver) Resolve(ctx context.Context, host string, allowPrivate bool) ([]netip.Addr, error) {
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	key := cacheKey{host, allowPrivate}
	r.mu.Lock()
	if e, ok := r.cache[key]; ok && r.o.Now().Before(e.expires) {
		out := append([]netip.Addr(nil), e.addrs...)
		r.mu.Unlock()
		return out, nil
	}
	r.mu.Unlock()

	if !r.takeToken() {
		return nil, ErrRateLimited
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	lctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	raw, ttl, err := r.o.Lookup.LookupAddrs(lctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	addrs, err := r.Filter(host, raw, allowPrivate)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.cache[key] = cacheEntry{addrs: addrs, expires: r.o.Now().Add(r.clampTTL(ttl))}
	r.mu.Unlock()
	return append([]netip.Addr(nil), addrs...), nil
}

// Filter validates a raw answer.
func (r *Resolver) Filter(host string, raw []netip.Addr, allowPrivate bool) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: %s has no addresses", ErrRefused, host)
	}
	if len(raw) > r.o.MaxAddrsPerName {
		return nil, fmt.Errorf("%w: %s returned %d addresses (limit %d)", ErrRefused, host, len(raw), r.o.MaxAddrsPerName)
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range raw {
		a = a.Unmap()
		if why := refuseReason(a, allowPrivate); why != "" {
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
)

func refuseReason(a netip.Addr, allowPrivate bool) string {
	switch {
	case !a.IsValid() || a.Zone() != "":
		return "invalid address"
	case a.IsUnspecified():
		return "unspecified"
	case a == metadataV4 || a == metadataV6:
		return "cloud metadata address"
	case a.IsLoopback():
		return "loopback"
	case a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast():
		return "link-local"
	case a.IsMulticast():
		return "multicast"
	case !allowPrivate && (a.IsPrivate() || cgnat.Contains(a)):
		return "private address space not declared with allow_private"
	}
	return ""
}
