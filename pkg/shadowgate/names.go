package shadowgate

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/cagedns"
)

// Bounds of NameHistory: a name keeps at most maxNameSnapshots answers, and at
// most maxNameKeys distinct names are tracked.
const (
	maxNameSnapshots = 256
	maxNameKeys      = cagedns.MaxNamesPerWorkload
)

// DefaultNameMaxStale is how long after its expiry an answer still stands for
// the name (the enforcer keeps the previous set for a bounded staleness when a
// refresh fails; the shadow mirrors that so it never judges stricter or looser
// than the kernel set was).
const DefaultNameMaxStale = 10 * time.Minute

type nameSnap struct {
	at      time.Time // when the answer became the name's set
	expires time.Time // cache expiry of that answer
	addrs   []netip.Addr
}

type nameKey struct {
	host  string
	port  uint16
	proto string
}

// NameHistory is a NameAddrSource backed by an append-only history of the
// validated answers the daemon's DNS refresher applied, so an event is judged
// against the set that was in force at ITS time, not the current one.
//
// It performs no lookup and reads no file: the owner of the refresher feeds
// it with Record. Every recorded answer is re-validated by the pkg/cagedns
// filter (the same one the enforcer uses), so a bad answer is refused here as
// it was refused there.
type NameHistory struct {
	// MaxStale bounds how long past its expiry an answer still applies
	// (default DefaultNameMaxStale).
	MaxStale time.Duration
	// Filter validates an answer; nil uses a default cagedns.Resolver.
	Filter func(host string, raw []netip.Addr, explicit cagedns.Explicit) ([]netip.Addr, error)

	mu    sync.Mutex
	snaps map[nameKey][]nameSnap
}

// Record stores the answer for one policy name. static lists the IPs of the
// signed static entries (the only restricted addresses a name may reach). An
// answer the filter refuses is returned as an error and NOT stored: the
// previous answer stays in force until it expires, exactly as in the enforcer.
func (h *NameHistory) Record(host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error {
	if err := cagedns.ValidateHost(host); err != nil {
		return err
	}
	if (proto != "tcp" && proto != "udp") || port == 0 {
		return fmt.Errorf("name %q: bad port or protocol", host)
	}
	explicit := cagedns.Explicit{}
	for _, a := range static {
		explicit[a.Unmap()] = struct{}{}
	}
	filter := h.Filter
	if filter == nil {
		filter = cagedns.NewResolver(cagedns.ResolverOptions{}).Filter
	}
	ok, err := filter(host, addrs, explicit)
	if err != nil {
		return err
	}
	k := nameKey{host, port, proto}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.snaps == nil {
		h.snaps = map[nameKey][]nameSnap{}
	}
	if _, known := h.snaps[k]; !known && len(h.snaps) >= maxNameKeys {
		return fmt.Errorf("more than %d names tracked", maxNameKeys)
	}
	s := h.snaps[k]
	if n := len(s); n > 0 && at.Before(s[n-1].at) {
		return fmt.Errorf("name %q: answer older than the latest recorded one", host)
	}
	s = append(s, nameSnap{at: at, expires: expires, addrs: ok})
	if len(s) > maxNameSnapshots {
		s = append([]nameSnap(nil), s[len(s)-maxNameSnapshots:]...)
	}
	h.snaps[k] = s
	return nil
}

// ResolvedAddrs implements NameAddrSource: the addresses of the latest answer
// that started at or before `at`, provided `at` is not past its expiry plus
// MaxStale. Otherwise nothing (fail closed).
func (h *NameHistory) ResolvedAddrs(host string, port uint16, proto string, at time.Time) []netip.Addr {
	stale := h.MaxStale
	if stale <= 0 {
		stale = DefaultNameMaxStale
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.snaps[nameKey{host, port, proto}]
	i := sort.Search(len(s), func(i int) bool { return s[i].at.After(at) })
	if i == 0 {
		return nil
	}
	sn := s[i-1]
	if at.After(sn.expires.Add(stale)) {
		return nil
	}
	return sn.addrs
}
