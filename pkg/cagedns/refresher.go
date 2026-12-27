package cagedns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	// Recorder, when set, is told every name answer the kernel set was
	// successfully APPLIED with (never a merely resolved or discarded one).
	Recorder AnswerRecorder
}

// AnswerRecorder receives, per declared name, the addresses now enforced in the
// kernel for it: addrs at apply time `at`, cached until `expires`. static lists
// the signed static IPs on the name's port/protocol (the only restricted
// addresses the name may reach). An empty addrs withdraws the name. The
// shadow gate's NameHistory implements it; a failure is logged, never fatal
// (the consumer fails closed on a missing answer).
type AnswerRecorder interface {
	RecordApplied(workload, host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error
}

// Allowed is what one workload's active signed policy permits: the exact
// kernel tuples it lists and the hostnames it names.
type Allowed struct {
	Static []egressguard.Endpoint
	Names  []Name
	// PolicyHash is the hash of the signed policy this view was read from ("" in
	// tests and fixtures). It becomes part of the apply token.
	PolicyHash string
}

// nameState keeps the freshness facts of one name apart (review finding 14):
// answerAt is when the CURRENT addresses were really looked up (a cache hit does
// not move it), expires is the cache expiry, lastAttempt the last refresh
// attempt, kernelVerified the last time a kernel readback confirmed a set that
// carries these addresses.
type nameState struct {
	addrs          []netip.Addr
	answerAt       time.Time
	expires        time.Time
	fromCache      bool
	lastAttempt    time.Time
	kernelVerified time.Time
	lastErr        string
	failures       int
	recorded       bool // a non-empty answer was reported to the Recorder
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
	// kernelVerified is the last kernel readback of this workload's set.
	kernelVerified time.Time
	// convergedAt is the last time the kernel set equalled the desired set;
	// the kernel budget is judged against it.
	convergedAt    time.Time
	budgetExceeded bool
	applyState     Outcome
	unrecorded     bool // the kernel enforces a set the receipt does not name yet
	discarded      int
	desiredEqual   bool
	lastDiscard    string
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

func (r *Refresher) workState(workload string, now time.Time) *workState {
	ws := r.work[workload]
	if ws == nil {
		ws = &workState{names: map[Name]*nameState{}, convergedAt: now}
		r.work[workload] = ws
	}
	return ws
}

// apply routes one replacement through the revision-checked updater when there
// is one (tok != nil), else through the plain updater.
func (r *Refresher) apply(workload string, tok *Token, eps []egressguard.Endpoint) ApplyResult {
	if vu, ok := r.o.Updater.(VersionedUpdater); ok && tok != nil {
		return vu.ApplyAllows(workload, *tok, eps)
	}
	if err := r.o.Updater.ReplaceAllows(workload, eps); err != nil {
		return ApplyResult{Outcome: OutcomeNotApplied, Err: err}
	}
	return ApplyResult{Outcome: OutcomeApplied}
}

// record folds one typed result into the workload state; the caller holds r.mu.
// It returns true when the kernel now enforces desired (recorded or not).
func (r *Refresher) record(workload string, ws *workState, res ApplyResult, desired map[egressguard.Endpoint]struct{}, now time.Time) bool {
	ws.applyState = res.Outcome
	errText := ""
	if res.Err != nil {
		errText = res.Err.Error()
	}
	switch res.Outcome {
	case OutcomeApplied, OutcomeUnchanged, OutcomeUnrecorded:
		ws.applied, ws.haveApplied = desired, true
		if res.Outcome != OutcomeUnchanged {
			ws.lastUpdate = now
			ws.updates++
		}
		ws.kernelVerified = now
		ws.unrecorded = res.Outcome == OutcomeUnrecorded
		for _, ns := range ws.names {
			ns.kernelVerified = now
		}
		if res.Outcome == OutcomeUnrecorded {
			// Never plain success: the kernel is on the new set but the receipt
			// is stale until a reconcile records it.
			ws.lastErr = "kernel set applied but NOT recorded in the receipt: " + errText
			r.lastErr = workload + ": " + ws.lastErr
		}
		return true
	case OutcomeDiscarded:
		ws.discarded++
		ws.lastDiscard = errText
		slog.Warn("cage dns: resolution discarded, state changed while it ran", "workload", workload, "why", errText)
		return false
	case OutcomeUnknown:
		ws.haveApplied = false // nothing may be assumed: reconcile next cycle
		ws.lastErr = "update: kernel state unknown: " + errText
		r.lastErr = workload + ": " + ws.lastErr
		return false
	default:
		ws.lastErr = "update: " + errText
		r.lastErr = workload + ": " + ws.lastErr
		return false
	}
}

func (r *Refresher) refreshOne(ctx context.Context, workload string, now time.Time) {
	// The token is captured BEFORE the policy is read and before any lookup
	// starts: whatever changes after this point makes the result stale.
	var tok *Token
	if vu, ok := r.o.Updater.(VersionedUpdater); ok {
		t, err := vu.Snapshot(workload)
		if err != nil {
			r.mu.Lock()
			ws := r.workState(workload, now)
			ws.haveApplied = false
			ws.lastErr = "cage state: " + err.Error()
			r.lastErr = workload + ": " + ws.lastErr
			r.mu.Unlock()
			return
		}
		tok = &t
	}
	allowed, perr := r.o.Policy(workload)
	if tok != nil && allowed.PolicyHash != "" {
		tok.PolicyHash = allowed.PolicyHash
	}

	r.mu.Lock()
	ws := r.workState(workload, now)
	if tok != nil {
		ws.kernelVerified = tok.VerifiedAt
		ws.unrecorded = false // Snapshot reconciles an unrecorded switch before it returns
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
			res := r.apply(workload, tok, sortedEndpoints(ws.lastStatic))
			if r.record(workload, ws, res, ws.lastStatic, now) {
				r.recordApplied(workload, ws, ws.lastStatic, now)
			} else if res.Outcome != OutcomeDiscarded {
				ws.lastErr = "active policy: " + perr.Error() + "; narrowing to the static set failed: " + errString(res.Err)
				r.lastErr = workload + ": " + ws.lastErr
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
		n   Name
		ans Answer
		err error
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
		a, err := r.o.Resolver.ResolveDetailed(ctx, n.Host, explicit, r.o.MaxStale)
		results = append(results, result{n, a, err})
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	defer func() {
		// The kernel budget: how long the kernel set has differed from the desired
		// one. Judged on its own clock, apart from answer age (finding 14): a
		// failing kernel update leaves an OLDER set installed however fresh the
		// answers are.
		if ws.haveApplied && ws.desiredEqual {
			ws.convergedAt, ws.budgetExceeded = now, false
			return
		}
		if now.Sub(ws.convergedAt) > r.o.MaxStale {
			if !ws.budgetExceeded {
				slog.Error("cage dns: kernel allow set has differed from the desired set for longer than the stale budget", "workload", workload, "since", ws.convergedAt)
			}
			ws.budgetExceeded = true
		}
	}()
	ws.lastErr = ""
	ws.desiredEqual = false
	if nameErr != nil {
		ws.lastErr = "policy hostnames refused (static set only): " + nameErr.Error()
	}
	for _, res := range results {
		ns := ws.names[res.n]
		ns.lastAttempt = now
		if res.err != nil {
			ns.failures++
			ns.lastErr = res.err.Error()
			ws.lastErr = fmt.Sprintf("%s: %v", res.n.Host, res.err)
			// KEEP ns.addrs: an error never narrows early and never widens.
		} else {
			// answerAt is the REAL lookup time: a cache hit repeats an old answer and
			// must not look like a fresh one.
			ns.addrs, ns.answerAt, ns.expires, ns.fromCache, ns.lastErr = res.ans.Addrs, res.ans.LookedUpAt, res.ans.Expires, res.ans.FromCache, ""
		}
		if len(ns.addrs) > 0 && now.Sub(ns.answerAt) > r.o.MaxStale {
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
		ws.desiredEqual = true
		r.recordApplied(workload, ws, staticSet, now)
		return
	}
	if ws.updates > 0 && now.Sub(ws.lastUpdate) < r.o.MinUpdateInterval {
		return // rate limited; the change stays pending for a later cycle
	}
	res := r.apply(workload, tok, sortedEndpoints(desired))
	if r.record(workload, ws, res, desired, now) {
		ws.desiredEqual = true
		r.recordApplied(workload, ws, staticSet, now)
	}
}

// recordApplied reports the now-enforced answer of every declared name to the
// Recorder. The caller holds r.mu and calls it only after the kernel set that
// carries ws.names' addresses was applied (or already equalled).
func (r *Refresher) recordApplied(workload string, ws *workState, static map[egressguard.Endpoint]struct{}, now time.Time) {
	if r.o.Recorder == nil {
		return
	}
	for n, ns := range ws.names {
		if len(ns.addrs) == 0 && !ns.recorded {
			continue
		}
		var ex []netip.Addr
		for e := range static {
			if e.Port == n.Port && e.Protocol == n.ProtoNumber() {
				ex = append(ex, e.IP)
			}
		}
		expires := ns.expires
		if len(ns.addrs) == 0 || expires.IsZero() {
			expires = now
		}
		if err := r.o.Recorder.RecordApplied(workload, n.Host, n.Port, n.Proto, ns.addrs, now, expires, ex); err != nil {
			slog.Warn("cage dns: applied answer not recorded", "workload", workload, "host", n.Host, "err", err)
			continue
		}
		ns.recorded = len(ns.addrs) > 0
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Provenance maps every address a workload's kernel set carries to the reasons
// that grant it: "static policy" and each declared name that currently resolves
// to it. An address stays allowed while ANY of them still references it; only
// unreferenced permissions expire (review finding 8, display side). static is
// the workload's signed static endpoint list.
func (r *Refresher) Provenance(workload string, static []egressguard.Endpoint) map[egressguard.Endpoint][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[egressguard.Endpoint][]string{}
	for _, e := range static {
		out[e] = append(out[e], "static policy")
	}
	if ws := r.work[workload]; ws != nil {
		for n, ns := range ws.names {
			for _, a := range ns.addrs {
				e := egressguard.Endpoint{IP: a, Protocol: n.ProtoNumber(), Port: n.Port}
				out[e] = append(out[e], "name "+n.Host)
			}
		}
	}
	for e := range out {
		sort.Strings(out[e])
	}
	return out
}

// NameStatus is one declared name's state.
type NameStatus struct {
	Host        string   `json:"host"`
	Port        uint16   `json:"port"`
	Proto       string   `json:"proto"`
	Addrs       []string `json:"addrs"`
	LastSuccess string   `json:"last_success,omitempty"` // when the current addresses were really looked up
	AgeSeconds  int64    `json:"age_seconds"`            // age of that answer; -1: never resolved
	Failures    int      `json:"failures"`
	LastError   string   `json:"last_error,omitempty"`
	// The freshness facts, kept apart (a cache hit is not a fresh answer):
	FromCache      bool   `json:"from_cache"`                   // the last cycle reused a cached answer
	CacheExpires   string `json:"cache_expires,omitempty"`      // when that cached answer stops being served
	LastAttempt    string `json:"last_attempt,omitempty"`       // last refresh attempt (success or failure)
	KernelVerified string `json:"kernel_verified_at,omitempty"` // last kernel readback of a set carrying these addresses
	KernelAgeSecs  int64  `json:"kernel_verified_age_seconds"`  // -1: never
}

// WorkloadStatus is one managed workload's state.
type WorkloadStatus struct {
	Workload   string       `json:"workload"`
	Applied    int          `json:"applied_endpoints"`
	Updates    int          `json:"updates"`
	LastUpdate string       `json:"last_update,omitempty"`
	LastError  string       `json:"last_error,omitempty"`
	Names      []NameStatus `json:"names"`
	// Kernel side (finding 15/14): the outcome of the last apply, whether the
	// kernel enforces a set the receipt does not record yet, resolutions
	// discarded because state changed while they ran, and the kernel budget.
	ApplyState           string `json:"apply_state,omitempty"`
	PendingUnrecorded    bool   `json:"pending_unrecorded"`
	DiscardedResults     int    `json:"discarded_results"`
	LastDiscard          string `json:"last_discard,omitempty"`
	KernelVerified       string `json:"kernel_verified_at,omitempty"`
	KernelAgeSecs        int64  `json:"kernel_verified_age_seconds"`
	KernelBudgetExceeded bool   `json:"kernel_budget_exceeded"`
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
		out := WorkloadStatus{Workload: w, Applied: len(ws.applied), Updates: ws.updates, LastError: ws.lastErr, Names: []NameStatus{},
			ApplyState: string(ws.applyState), PendingUnrecorded: ws.unrecorded, DiscardedResults: ws.discarded, LastDiscard: ws.lastDiscard,
			KernelAgeSecs: -1, KernelBudgetExceeded: ws.budgetExceeded}
		if !ws.kernelVerified.IsZero() {
			out.KernelVerified = ws.kernelVerified.UTC().Format(time.RFC3339)
			out.KernelAgeSecs = int64(now.Sub(ws.kernelVerified) / time.Second)
		}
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
				Failures: s.failures, LastError: s.lastErr, FromCache: s.fromCache, KernelAgeSecs: -1}
			if !s.expires.IsZero() {
				item.CacheExpires = s.expires.UTC().Format(time.RFC3339)
			}
			if !s.lastAttempt.IsZero() {
				item.LastAttempt = s.lastAttempt.UTC().Format(time.RFC3339)
			}
			if !s.kernelVerified.IsZero() {
				item.KernelVerified = s.kernelVerified.UTC().Format(time.RFC3339)
				item.KernelAgeSecs = int64(now.Sub(s.kernelVerified) / time.Second)
			}
			for _, a := range s.addrs {
				item.Addrs = append(item.Addrs, a.String())
			}
			if !s.answerAt.IsZero() {
				item.LastSuccess = s.answerAt.UTC().Format(time.RFC3339)
				item.AgeSeconds = int64(now.Sub(s.answerAt) / time.Second)
			}
			out.Names = append(out.Names, item)
		}
		st.Workloads = append(st.Workloads, out)
	}
	return st
}
