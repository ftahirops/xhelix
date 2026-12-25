package cagedns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// AllowUpdater atomically replaces the allow set of an ARMED cage. The kernel
// layer implements it (the daemon wires an adapter); this package only calls
// it, and only when the desired set changed.
type AllowUpdater interface {
	ReplaceAllows(workload string, endpoints []egressguard.Endpoint) error
}

const (
	// DefaultMinUpdateInterval is the least time between two kernel updates
	// of one workload: flapping answers cannot cause an update storm.
	DefaultMinUpdateInterval = 60 * time.Second
	// DefaultMaxStale is how long the addresses of a name that STOPPED
	// resolving (or whose answers are refused) stay allowed after its last
	// success. After it they are removed, so the allow set can only be too
	// wide for MaxStale (+ MinUpdateInterval + one tick), never indefinitely.
	DefaultMaxStale = time.Hour
)

// RefresherOptions wires a Refresher.
type RefresherOptions struct {
	Resolver *Resolver
	Updater  AllowUpdater
	// Policy returns the workload's ACTIVE SIGNED policy view: its static
	// endpoints and its hostnames. It is the ONLY source of names. An error
	// (no active policy, policy does not verify, store closed) skips the
	// workload's NAMES this cycle: nothing is ever added, and the allow set is
	// narrowed at once to the last verified static set.
	Policy func(workload string) (Allowed, error)
	// Armed lists every workload that has an armed cage (usually the receipt
	// directory). Each is reconciled on first sight even when its policy lists
	// no hostnames, so names removed from the policy while the daemon was down
	// still narrow the kernel set back to the static policy. A workload that
	// is not armed is not managed (there is no cage to refine).
	Armed             func() []string
	Now               func() time.Time
	MinUpdateInterval time.Duration
	MaxStale          time.Duration
}

// Allowed is what one workload's active signed policy permits: the exact
// kernel tuples it lists and the hostnames it names.
type Allowed struct {
	Static []egressguard.Endpoint
	Names  []Name
}

type nameState struct {
	addrs       []netip.Addr
	lastSuccess time.Time
	lastErr     string
	failures    int
}

type workState struct {
	names       map[Name]*nameState
	applied     map[egressguard.Endpoint]struct{}
	haveApplied bool
	// lastStatic is the static set of the last policy read that verified; a later
	// unreadable policy narrows the kernel set to it.
	lastStatic map[egressguard.Endpoint]struct{}
	lastUpdate time.Time
	updates    int
	lastErr    string
}

// Refresher keeps each declared workload's allow set equal to
// static UNION resolved, calling the updater only on change.
type Refresher struct {
	o RefresherOptions

	runMu sync.Mutex // serialises Refresh

	mu      sync.Mutex // guards the fields below
	work    map[string]*workState
	lastErr string
	lastRun time.Time
}

func NewRefresher(o RefresherOptions) (*Refresher, error) {
	if o.Resolver == nil || o.Updater == nil || o.Policy == nil || o.Armed == nil {
		return nil, errors.New("cagedns: Resolver, Updater, Policy and Armed are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MinUpdateInterval <= 0 {
		o.MinUpdateInterval = DefaultMinUpdateInterval
	}
	if o.MaxStale <= 0 {
		o.MaxStale = DefaultMaxStale
	}
	return &Refresher{o: o, work: map[string]*workState{}}, nil
}

// Run refreshes every interval until ctx ends.
func (r *Refresher) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	r.Refresh(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Refresh(ctx)
		}
	}
}

func epLess(a, b egressguard.Endpoint) bool {
	if c := a.IP.Compare(b.IP); c != 0 {
		return c < 0
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	return a.Port < b.Port
}

func sortedEndpoints(set map[egressguard.Endpoint]struct{}) []egressguard.Endpoint {
	out := make([]egressguard.Endpoint, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return epLess(out[i], out[j]) })
	return out
}

func sameSet(a, b map[egressguard.Endpoint]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for e := range a {
		if _, ok := b[e]; !ok {
			return false
		}
	}
	return true
}

// Forget drops everything known about a workload's kernel set. Call it when
// the cage is removed: a cage armed again later starts from the static policy,
// so its first cycle must reconcile at once (no stale "applied", no rate limit).
func (r *Refresher) Forget(workload string) {
	r.mu.Lock()
	delete(r.work, workload)
	r.mu.Unlock()
}

// Refresh runs one cycle over every managed workload.
func (r *Refresher) Refresh(ctx context.Context) {
	r.runMu.Lock()
	defer r.runMu.Unlock()
	now := r.o.Now()

	r.mu.Lock()
	r.lastRun = now
	managed := map[string]bool{}
	for w := range r.work {
		managed[w] = true
	}
	r.mu.Unlock()
	armed := map[string]bool{}
	for _, w := range r.o.Armed() {
		managed[w] = true
		armed[w] = true
	}
	// A workload with no cage right now (removed, or not yet re-armed) has no
	// kernel set we know of: forget what was applied, so that when it is armed
	// again (fresh kernel set = static policy) the next cycle reconciles at once
	// instead of believing the old set is still in force or waiting out the
	// update rate limit.
	r.mu.Lock()
	for w, ws := range r.work {
		if !armed[w] {
			ws.haveApplied, ws.applied, ws.updates = false, nil, 0
		}
	}
	r.mu.Unlock()

	names := make([]string, 0, len(managed))
	for w := range managed {
		names = append(names, w)
	}
	sort.Strings(names)
	for _, w := range names {
		r.refreshOne(ctx, w, now)
	}
}

func (r *Refresher) refreshOne(ctx context.Context, workload string, now time.Time) {
	allowed, perr := r.o.Policy(workload)

	r.mu.Lock()
	ws := r.work[workload]
	if ws == nil {
		ws = &workState{names: map[Name]*nameState{}}
		r.work[workload] = ws
	}
	if perr != nil {
		ws.lastErr = "active policy: " + perr.Error()
		// Fail closed: the resolved addresses came from a policy we can no longer
		// verify, so withdraw them now instead of leaving them allowed until it is
		// readable again. Narrowing is not rate limited (it never widens).
		for _, ns := range ws.names {
			ns.addrs = nil
		}
		if ws.lastStatic != nil && (!ws.haveApplied || !sameSet(ws.lastStatic, ws.applied)) {
			if err := r.o.Updater.ReplaceAllows(workload, sortedEndpoints(ws.lastStatic)); err != nil {
				ws.lastErr += "; narrowing to the static set failed: " + err.Error()
				r.lastErr = workload + ": " + ws.lastErr
			} else {
				ws.applied, ws.haveApplied, ws.lastUpdate = ws.lastStatic, true, now
				ws.updates++
			}
		}
		r.mu.Unlock()
		return
	}
	staticSet := map[egressguard.Endpoint]struct{}{}
	for _, e := range allowed.Static {
		staticSet[e] = struct{}{}
	}
	ws.lastStatic = staticSet
	// A bad name list (too many, wildcard, IP literal, duplicate...) is
	// refused WHOLE and the workload falls back to its static set: the policy
	// is the owner's decision, so a half-applied reading of it is never used.
	decl := allowed
	nameErr := ValidateNames(allowed.Names)
	if nameErr != nil {
		decl.Names = nil
	}
	// The kernel's allow set is UNKNOWN until one replace has succeeded: the
	// kernel pins survive a daemon restart, so it may still hold addresses from a
	// previous run's names (independent review, 2026-12-24). Assuming it holds
	// only the static policy made "desired == static" skip the update forever and
	// left revoked addresses allowed. haveApplied is set only by a successful
	// ReplaceAllows, so the first cycle always reconciles.
	want := map[Name]bool{}
	for _, n := range decl.Names {
		want[n] = true
	}
	for n := range ws.names {
		if !want[n] {
			delete(ws.names, n) // undeclared: its addresses go
		}
	}
	for _, n := range decl.Names {
		if ws.names[n] == nil {
			ws.names[n] = &nameState{}
		}
	}
	r.mu.Unlock()

	// Resolve outside the state lock (lookups can take seconds).
	type result struct {
		n     Name
		addrs []netip.Addr
		err   error
	}
	results := make([]result, 0, len(decl.Names))
	for _, n := range decl.Names {
		// The restricted-range exemption is per NAME: only an address the signed
		// policy already allows on THIS name's port and protocol may resolve to a
		// loopback/metadata/private address. A workload-wide exemption by IP let a
		// name on port 443 create <loopback>:443 because <loopback>:80 was listed.
		explicit := Explicit{}
		for _, e := range allowed.Static {
			if e.Port == n.Port && e.Protocol == n.ProtoNumber() {
				explicit[e.IP] = struct{}{}
			}
		}
		a, err := r.o.Resolver.Resolve(ctx, n.Host, explicit)
		results = append(results, result{n, a, err})
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	ws.lastErr = ""
	if nameErr != nil {
		ws.lastErr = "policy hostnames refused (static set only): " + nameErr.Error()
	}
	for _, res := range results {
		ns := ws.names[res.n]
		if res.err != nil {
			ns.failures++
			ns.lastErr = res.err.Error()
			ws.lastErr = fmt.Sprintf("%s: %v", res.n.Host, res.err)
			// KEEP ns.addrs: an error never narrows early and never widens.
		} else {
			ns.addrs, ns.lastSuccess, ns.lastErr = res.addrs, now, ""
		}
		if len(ns.addrs) > 0 && now.Sub(ns.lastSuccess) > r.o.MaxStale {
			ns.addrs = nil // bounded staleness: stop allowing what we cannot confirm
		}
	}
	desired := map[egressguard.Endpoint]struct{}{}
	for e := range staticSet {
		desired[e] = struct{}{}
	}
	for n, ns := range ws.names {
		for _, a := range ns.addrs {
			desired[egressguard.Endpoint{IP: a, Protocol: n.ProtoNumber(), Port: n.Port}] = struct{}{}
		}
	}
	if ws.haveApplied && sameSet(desired, ws.applied) {
		return
	}
	if ws.updates > 0 && now.Sub(ws.lastUpdate) < r.o.MinUpdateInterval {
		return // rate limited; the change stays pending for a later cycle
	}
	if err := r.o.Updater.ReplaceAllows(workload, sortedEndpoints(desired)); err != nil {
		ws.lastErr = "update: " + err.Error()
		r.lastErr = workload + ": " + ws.lastErr
		return // applied unchanged: the kernel still holds the old set
	}
	ws.applied, ws.haveApplied, ws.lastUpdate = desired, true, now
	ws.updates++
}

// NameStatus is one declared name's state.
type NameStatus struct {
	Host        string   `json:"host"`
	Port        uint16   `json:"port"`
	Proto       string   `json:"proto"`
	Addrs       []string `json:"addrs"`
	LastSuccess string   `json:"last_success,omitempty"`
	AgeSeconds  int64    `json:"age_seconds"` // -1: never resolved
	Failures    int      `json:"failures"`
	LastError   string   `json:"last_error,omitempty"`
}

// WorkloadStatus is one managed workload's state.
type WorkloadStatus struct {
	Workload   string       `json:"workload"`
	Applied    int          `json:"applied_endpoints"`
	Updates    int          `json:"updates"`
	LastUpdate string       `json:"last_update,omitempty"`
	LastError  string       `json:"last_error,omitempty"`
	Names      []NameStatus `json:"names"`
}

// Status is the whole refresher state (the `cage.dns` API payload).
type Status struct {
	Enabled      bool             `json:"enabled"`
	Running      bool             `json:"running"`
	Note         string           `json:"note,omitempty"`
	LastRun      string           `json:"last_run,omitempty"`
	LastError    string           `json:"last_error,omitempty"`
	LegacyFiles  []string         `json:"unsigned_declaration_files_ignored,omitempty"`
	MaxStaleSecs int64            `json:"max_stale_seconds"`
	Workloads    []WorkloadStatus `json:"workloads"`
}

func (r *Refresher) Status() Status {
	now := r.o.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{Enabled: true, Running: true, LastError: r.lastErr,
		MaxStaleSecs: int64(r.o.MaxStale / time.Second), Workloads: []WorkloadStatus{}}
	if !r.lastRun.IsZero() {
		st.LastRun = r.lastRun.UTC().Format(time.RFC3339)
	}
	keys := make([]string, 0, len(r.work))
	for w := range r.work {
		keys = append(keys, w)
	}
	sort.Strings(keys)
	for _, w := range keys {
		ws := r.work[w]
		out := WorkloadStatus{Workload: w, Applied: len(ws.applied), Updates: ws.updates, LastError: ws.lastErr, Names: []NameStatus{}}
		if !ws.lastUpdate.IsZero() {
			out.LastUpdate = ws.lastUpdate.UTC().Format(time.RFC3339)
		}
		ns := make([]Name, 0, len(ws.names))
		for n := range ws.names {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool {
			if ns[i].Host != ns[j].Host {
				return ns[i].Host < ns[j].Host
			}
			return ns[i].Port < ns[j].Port
		})
		for _, n := range ns {
			s := ws.names[n]
			item := NameStatus{Host: n.Host, Port: n.Port, Proto: n.Proto, Addrs: []string{}, AgeSeconds: -1,
				Failures: s.failures, LastError: s.lastErr}
			for _, a := range s.addrs {
				item.Addrs = append(item.Addrs, a.String())
			}
			if !s.lastSuccess.IsZero() {
				item.LastSuccess = s.lastSuccess.UTC().Format(time.RFC3339)
				item.AgeSeconds = int64(now.Sub(s.lastSuccess) / time.Second)
			}
			out.Names = append(out.Names, item)
		}
		st.Workloads = append(st.Workloads, out)
	}
	return st
}
