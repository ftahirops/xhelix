package pipeline

// Novelty filter for the STORES only (config storage.novelty_filter).
//
// Once a workload's cage is armed, its ACTIVE policy lists exactly what the
// owner approved. An event that is an exact instance of one of those entries
// carries no information the entry does not already carry, so persisting it
// to the hot and cold stores only spends disk. This filter lets the pipeline
// skip THAT PERSISTENCE and nothing else: rules, the correlator, learning,
// shadow evaluation, the forensic chain, detectors and the live hub all see
// every event, because the skip happens at the very end of Handle, at the two
// store Submit calls, after everything else has run.
//
// The filter can only ever say "skip" when ALL of these hold:
//
//   - the workload has an armed, hash-verified policy loaded (SetPolicy);
//   - the event is of a kind whose policy entry is an exact tuple we can
//     compare field by field (exec: path + sha256; egress connect: dst ip,
//     dst port, protocol). Every other kind is always stored;
//   - every compared field equals the entry (no prefix, no case folding, no
//     "close enough"), and the event has no rule, no verdict above benign and
//     severity info;
//   - the tuple is not also in the policy's denied lists;
//   - no alert was raised anywhere while this event was handled (Mark/Skip);
//   - it is not the sampled exemplar: the first event of each entry and then
//     every ExemplarEvery-th are stored regardless.
//
// Every skipped event is counted per entry (Stats), so nothing disappears
// without a number. The skip is a decision about storage only; it cannot
// change an alert, a verdict or a learned profile.
//
// Honest limits: an exec/egress event that matches an allowed entry is stored
// only as a sample, so forensic replay of "every time the allowed binary ran"
// is gone by design (the counter remains). A connect event carries no
// protocol today, so egress entries never match until the sensor stamps one;
// they are always stored. A correlation alert that fires LATER and cites an
// earlier skipped event finds its own copy of the event (the correlator saw
// it) but not a stored row.

import (
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
)

// DefaultExemplarEvery stores one in this many matching events per entry.
const DefaultExemplarEvery = 100

// StoreFilter decides whether the stores may skip an event. Mark is read at
// the start of event handling, Skip at the persistence point.
type StoreFilter interface {
	Mark() uint64
	Skip(ev model.Event, mark uint64) bool
}

// NoveltyCount is one allowed entry's counters.
type NoveltyCount struct {
	Workload  string `json:"workload"`
	Entry     string `json:"entry"`
	Skipped   uint64 `json:"skipped"`
	Exemplars uint64 `json:"exemplars_stored"`
}

type noveltyEntry struct {
	skipped   atomic.Uint64
	exemplars atomic.Uint64
	seen      atomic.Uint64
}

type noveltySet struct {
	hash    string
	entries map[string]*noveltyEntry // by exact key
}

// NoveltyFilter implements StoreFilter.
type NoveltyFilter struct {
	// Workload maps an event to its workload ("" = none).
	Workload func(model.Event) string
	// Alerts returns a counter that increases on every alert raised or
	// suppressed anywhere in the daemon.
	Alerts func() uint64
	// ExemplarEvery: 0 means DefaultExemplarEvery.
	ExemplarEvery uint64

	mu   sync.RWMutex
	sets map[string]*noveltySet
}

func execKey(path, sha string) string { return "exec\x00" + path + "\x00" + sha }
func egressKey(ip string, port uint16, proto string) string {
	return "egress\x00" + ip + "\x00" + strconv.Itoa(int(port)) + "\x00" + proto
}

func entryLabel(key string) string {
	out := []byte(key)
	for i, b := range out {
		if b == 0 {
			out[i] = ' '
		}
	}
	return string(out)
}

// deniedID canonicalises a denied item key ("egress:<ip>|<port>",
// "exec:<sha>|<path>") so it can be compared with an allow entry. A key of any
// other shape is kept verbatim (it then matches nothing, which is safe: the
// allow entries are only ever exec and egress).
func deniedID(key string) string {
	switch {
	case strings.HasPrefix(key, "egress:") && !strings.HasPrefix(key, "egress:name:"):
		rest := strings.TrimPrefix(key, "egress:")
		// ip|port (legacy) or ip|port|transport; an IP literal has no '|'.
		if parts := strings.Split(rest, "|"); len(parts) == 2 || len(parts) == 3 {
			port, tr := parts[1], ""
			if n, err := strconv.Atoi(port); err == nil {
				port = strconv.Itoa(n)
			}
			if len(parts) == 3 {
				tr = parts[2]
			}
			return "egress|" + parts[0] + "|" + port + "|" + tr
		}
	case strings.HasPrefix(key, "exec:"):
		rest := strings.TrimPrefix(key, "exec:")
		if i := strings.Index(rest, "|"); i >= 0 {
			return "exec|" + strings.ToLower(rest[:i]) + "|" + path.Clean(rest[i+1:])
		}
	}
	return key
}

// SetPolicy loads the verified allowed entries of an armed workload,
// replacing any earlier set. The policy hash is verified here; a policy that
// does not verify is refused and the workload keeps NO set (every event
// stored).
func (f *NoveltyFilter) SetPolicy(workload string, pol cagepolicy.Policy) error {
	if err := pol.VerifyHash(); err != nil {
		f.Clear(workload)
		return err
	}
	denied := map[string]bool{}
	for _, list := range [][]cagepolicy.Denied{pol.NotAllowed, pol.DeferredNotAllowed} {
		for _, d := range list {
			denied[deniedID(d.Key)] = true
		}
	}
	set := &noveltySet{hash: pol.Hash, entries: map[string]*noveltyEntry{}}
	for _, e := range pol.Exec {
		if e.Path == "" || e.SHA256 == "" || denied["exec|"+strings.ToLower(e.SHA256)+"|"+path.Clean(e.Path)] {
			continue
		}
		set.entries[execKey(e.Path, e.SHA256)] = &noveltyEntry{}
	}
	for _, e := range pol.Egress {
		ip, err := netip.ParseAddr(e.IP)
		if err != nil || ip.String() != e.IP || e.Port == 0 || (e.Proto != "tcp" && e.Proto != "udp") {
			continue // not an exact tuple: never matches
		}
		// A legacy or "unknown" denial covers every transport of the
		// ip:port; a concrete tcp/udp denial only its own.
		base := "egress|" + e.IP + "|" + strconv.Itoa(int(e.Port)) + "|"
		if denied[base+e.Proto] || denied[base] || denied[base+"unknown"] {
			continue
		}
		set.entries[egressKey(e.IP, e.Port, e.Proto)] = &noveltyEntry{}
	}
	f.mu.Lock()
	if f.sets == nil {
		f.sets = map[string]*noveltySet{}
	}
	f.sets[workload] = set
	f.mu.Unlock()
	return nil
}

// Loaded returns the hash of the policy currently loaded for a workload ("" if
// none), so a refresher can avoid resetting the counters of an unchanged set.
func (f *NoveltyFilter) Loaded(workload string) string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if s := f.sets[workload]; s != nil {
		return s.hash
	}
	return ""
}

// Clear forgets a workload (disarmed, broken, unknown): all its events stored.
func (f *NoveltyFilter) Clear(workload string) {
	f.mu.Lock()
	delete(f.sets, workload)
	f.mu.Unlock()
}

// Mark returns the alert counter at the start of handling an event.
func (f *NoveltyFilter) Mark() uint64 {
	if f.Alerts == nil {
		return 0
	}
	return f.Alerts()
}

// eventKey returns the exact entry key an event would match, or false for
// every event that cannot be compared exactly.
func eventKey(ev model.Event) (string, bool) {
	switch {
	case ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn", ev.Sensor == "ebpf.spawn":
		sha := ev.Tags["exe_sha256"]
		if ev.Image == "" || sha == "" {
			return "", false
		}
		return execKey(ev.Image, sha), true
	case ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["outbound"] == "true":
		proto := ev.Tags["protocol"]
		if proto != "tcp" && proto != "udp" {
			return "", false
		}
		port, err := strconv.ParseUint(ev.Tags["dst_port"], 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != ev.Tags["dst_port"] {
			return "", false
		}
		return egressKey(ev.Tags["dst_ip"], uint16(port), proto), true
	}
	return "", false
}

// Skip reports whether the stores may skip ev. See the package comment for
// the full list of conditions; any doubt returns false.
func (f *NoveltyFilter) Skip(ev model.Event, mark uint64) bool {
	if f == nil || f.Workload == nil {
		return false
	}
	if ev.Severity != model.SeverityInfo || ev.Rule != "" || ev.Verdict > model.VerdictBenign {
		return false
	}
	key, ok := eventKey(ev)
	if !ok {
		return false
	}
	wl := f.Workload(ev)
	if wl == "" {
		return false
	}
	f.mu.RLock()
	set := f.sets[wl]
	var ent *noveltyEntry
	if set != nil {
		ent = set.entries[key]
	}
	f.mu.RUnlock()
	if ent == nil {
		return false
	}
	if f.Alerts != nil && f.Alerts() != mark {
		return false
	}
	every := f.ExemplarEvery
	if every == 0 {
		every = DefaultExemplarEvery
	}
	if (ent.seen.Add(1)-1)%every == 0 { // the first, then every every-th
		ent.exemplars.Add(1)
		return false
	}
	ent.skipped.Add(1)
	return true
}

// Stats returns the per-entry counters, sorted.
func (f *NoveltyFilter) Stats() []NoveltyCount {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []NoveltyCount
	for wl, set := range f.sets {
		for k, e := range set.entries {
			out = append(out, NoveltyCount{Workload: wl, Entry: entryLabel(k), Skipped: e.skipped.Load(), Exemplars: e.exemplars.Load()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Workload != out[j].Workload {
			return out[i].Workload < out[j].Workload
		}
		return out[i].Entry < out[j].Entry
	})
	return out
}
