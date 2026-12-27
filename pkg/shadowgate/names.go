package shadowgate

import (
	"fmt"
	"log/slog"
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
	static  []netip.Addr // signed static IPs the answer was validated against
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
	// Path, when set, makes the history survive a daemon restart: it is
	// rewritten after every change and read back by Load (names_persist.go).
	Path string
	// Log receives persistence failures (nil: slog default).
	Log *slog.Logger

	mu    sync.Mutex
	snaps map[nameKey][]nameSnap
}

// Record stores the answer for one policy name. static lists the IPs of the
// signed static entries (the only restricted addresses a name may reach). An
// answer the filter refuses is returned as an error and NOT stored: the
// previous answer stays in force until it expires, exactly as in the enforcer.
func (h *NameHistory) Record(host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error {
	if err := h.record(host, port, proto, addrs, at, expires, static); err != nil {
		return err
	}
	h.persist()
	return nil
}

// RecordApplied implements cagedns.AnswerRecorder: the refresher reports each
// answer AFTER the kernel set carrying it was applied. The history is not
// per-workload (a name's answer is the same whoever asks); the evaluator
// re-checks restricted addresses against its own policy's static entries. An
// empty addrs withdraws the name from `at` on.
func (h *NameHistory) RecordApplied(_ string, host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error {
	var err error
	if len(addrs) == 0 {
		err = h.withdraw(host, port, proto, at)
	} else {
		err = h.record(host, port, proto, addrs, at, expires, static)
	}
	if err != nil {
		return err
	}
	h.persist()
	return nil
}

func (h *NameHistory) withdraw(host string, port uint16, proto string, at time.Time) error {
	if err := cagedns.ValidateHost(host); err != nil {
		return err
	}
	k := nameKey{host, port, proto}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.snaps[k]
	n := len(s)
	if n == 0 || len(s[n-1].addrs) == 0 {
		return nil // nothing to withdraw
	}
	if at.Before(s[n-1].at) {
		return fmt.Errorf("name %q: withdrawal older than the latest recorded answer", host)
	}
	h.snaps[k] = append(s, nameSnap{at: at, expires: at})
	h.trimLocked(k)
	return nil
}

func (h *NameHistory) trimLocked(k nameKey) {
	if s := h.snaps[k]; len(s) > maxNameSnapshots {
		h.snaps[k] = append([]nameSnap(nil), s[len(s)-maxNameSnapshots:]...)
	}
}

func sameAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (h *NameHistory) record(host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error {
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
	// The same answer reported again (the refresher reports every cycle) is the
	// same snapshot with a later expiry, as long as the earlier one still stood
	// (expiry + stale) when it was repeated: history stays bounded in TIME, not
	// just in count, and a gap with no answer is never bridged.
	if n := len(s); n > 0 && sameAddrs(s[n-1].addrs, ok) && !at.After(s[n-1].expires.Add(h.maxStale())) {
		if expires.After(s[n-1].expires) {
			s[n-1].expires = expires
		}
		return nil
	}
	h.snaps[k] = append(s, nameSnap{at: at, expires: expires, addrs: ok, static: append([]netip.Addr(nil), static...)})
	h.trimLocked(k)
	return nil
}

// ResolvedAddrs implements NameAddrSource: the addresses of the latest answer
// that started at or before `at`, provided `at` is not past its expiry plus
// MaxStale. Otherwise nothing (fail closed).
func (h *NameHistory) ResolvedAddrs(host string, port uint16, proto string, at time.Time) []netip.Addr {
	stale := h.maxStale()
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

func (h *NameHistory) maxStale() time.Duration {
	if h.MaxStale <= 0 {
		return DefaultNameMaxStale
	}
	return h.MaxStale
}
