package cagedns

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// verUpdater is a VersionedUpdater whose "current state" can change while a
// resolution runs.
type verUpdater struct {
	mu       sync.Mutex
	gen      uint64
	policy   string
	applied  [][]egressguard.Endpoint
	outcome  Outcome // forced outcome for ApplyAllows ("" = real)
	snapErr  error
	snaps    int
	verified time.Time
}

func (u *verUpdater) ReplaceAllows(string, []egressguard.Endpoint) error {
	return errors.New("legacy path used")
}
func (u *verUpdater) Snapshot(string) (Token, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.snaps++
	if u.snapErr != nil {
		return Token{}, u.snapErr
	}
	return Token{PolicyHash: u.policy, Binding: 7, Generation: u.gen, VerifiedAt: u.verified}, nil
}
func (u *verUpdater) ApplyAllows(_ string, tok Token, eps []egressguard.Endpoint) ApplyResult {
	u.mu.Lock()
	defer u.mu.Unlock()
	if tok.Generation != u.gen || tok.PolicyHash != u.policy {
		return ApplyResult{Outcome: OutcomeDiscarded, Err: errors.New("state changed")}
	}
	switch u.outcome {
	case OutcomeUnrecorded, OutcomeUnknown, OutcomeNotApplied:
		return ApplyResult{Outcome: u.outcome, Err: errors.New("injected " + string(u.outcome))}
	}
	u.applied = append(u.applied, eps)
	u.gen++
	return ApplyResult{Outcome: OutcomeApplied, Generation: u.gen}
}

// hookLookup runs fn at the start of every lookup (the "in-flight resolution").
type hookLookup struct {
	*fakeLookup
	fn func()
}

func (h *hookLookup) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	if h.fn != nil {
		h.fn()
	}
	return h.fakeLookup.LookupAddrs(ctx, host)
}

func versionedRig(t *testing.T, upd *verUpdater, look Lookup, clock *fakeClock, static ...egressguard.Endpoint) *Refresher {
	t.Helper()
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now, MaxStale: 10 * time.Minute,
		Policy: func(string) (Allowed, error) {
			upd.mu.Lock()
			defer upd.mu.Unlock()
			return Allowed{Static: static, Names: oneName().Names, PolicyHash: upd.policy}, nil
		},
		Armed: func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func status(t *testing.T, r *Refresher) WorkloadStatus {
	t.Helper()
	st := r.Status()
	if len(st.Workloads) != 1 {
		t.Fatalf("workloads: %+v", st.Workloads)
	}
	return st.Workloads[0]
}

// Finding 13: a resolution that started under an older generation / policy is
// discarded, counted, and the next cycle (fresh token) applies the answer.
func TestResolutionStartedBeforeAChangeIsDiscarded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(u *verUpdater)
	}{
		{"re-arm bumps the generation", func(u *verUpdater) { u.gen += 5 }},
		{"new policy version", func(u *verUpdater) { u.policy = "policy-v2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
			upd := &verUpdater{gen: 1, policy: "policy-v1"}
			armed := false
			h := &hookLookup{fakeLookup: fl, fn: func() {
				if armed {
					upd.mu.Lock()
					tc.change(upd)
					upd.mu.Unlock()
				}
			}}
			ref := versionedRig(t, upd, h, clock)
			armed = true
			ref.Refresh(context.Background())
			if len(upd.applied) != 0 {
				t.Fatalf("a stale result reached the kernel: %v", upd.applied)
			}
			if ws := status(t, ref); ws.DiscardedResults != 1 || ws.ApplyState != string(OutcomeDiscarded) {
				t.Fatalf("discard not counted: %+v", ws)
			}
			armed = false
			upd.mu.Lock()
			upd.policy = "policy-v2"
			upd.mu.Unlock()
			clock.Add(2 * time.Second)
			ref.Refresh(context.Background())
			if len(upd.applied) != 1 || ips(upd.applied[0]) != "93.184.216.34:443" {
				t.Fatalf("the next cycle must apply under the fresh token: %v", upd.applied)
			}
		})
	}
}

// Finding 14: a cache hit is not a fresh answer; the answer age is the lookup
// time, and a cache entry older than the stale budget is not served.
func TestCacheHitDoesNotLookFresh(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: 30 * time.Minute}
	upd := &verUpdater{gen: 1, policy: "p"}
	ref := versionedRig(t, upd, fl, clock)
	ref.Refresh(context.Background())
	clock.Add(5 * time.Minute)
	ref.Refresh(context.Background())
	ws := status(t, ref)
	n := ws.Names[0]
	if !n.FromCache || n.AgeSeconds != 300 || n.CacheExpires == "" || n.LastAttempt == "" {
		t.Fatalf("cache hit presented as fresh: %+v", n)
	}
	if fl.calls != 1 {
		t.Fatalf("lookups = %d, want 1 (cache hit)", fl.calls)
	}
	// Past the budget the cache is bypassed: a real lookup must run, and when it
	// fails the address is withdrawn (the old code renewed it from the cache).
	fl.fail(errors.New("servfail"))
	clock.Add(6 * time.Minute) // answer is now 11 min old, budget 10
	ref.Refresh(context.Background())
	if fl.calls != 2 {
		t.Fatalf("a cache entry older than the stale budget was served (lookups=%d)", fl.calls)
	}
	if got := status(t, ref).Names[0]; len(got.Addrs) != 0 {
		t.Fatalf("an answer older than the budget stays allowed on the strength of a cache entry: %+v", got)
	}
}

// Finding 14: kernel verification age is its own clock. Fresh answers cannot
// hide a kernel update that keeps failing.
func TestKernelBudgetIsJudgedSeparatelyFromAnswerAge(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p", verified: clock.Now()}
	ref := versionedRig(t, upd, fl, clock)
	ref.Refresh(context.Background()) // applied
	fl.set("api.example.com", "93.184.216.35")
	upd.mu.Lock()
	upd.outcome = OutcomeNotApplied
	upd.mu.Unlock()
	for i := 0; i < 14; i++ { // 14 minutes of fresh answers, failing kernel
		clock.Add(time.Minute)
		upd.mu.Lock()
		upd.verified = clock.Now().Add(-14 * time.Minute)
		upd.mu.Unlock()
		ref.Refresh(context.Background())
	}
	ws := status(t, ref)
	if !ws.KernelBudgetExceeded {
		t.Fatalf("kernel budget not flagged: %+v", ws)
	}
	if ws.Names[0].AgeSeconds >= 600 {
		t.Fatalf("answer age is not fresh: %+v", ws.Names[0])
	}
	if ws.KernelAgeSecs < 600 {
		t.Fatalf("kernel verification age not reported separately: %+v", ws)
	}
}

// Finding 15: applied-but-unrecorded is never plain success.
func TestUnrecordedOutcomeIsSurfacedNotSuccess(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p", outcome: OutcomeUnrecorded}
	ref := versionedRig(t, upd, fl, clock)
	ref.Refresh(context.Background())
	ws := status(t, ref)
	if ws.ApplyState != string(OutcomeUnrecorded) || !ws.PendingUnrecorded || ws.LastError == "" {
		t.Fatalf("partial state hidden: %+v", ws)
	}
	if ref.Status().LastError == "" {
		t.Fatal("unrecorded switch must reach the top-level error")
	}
	// The next cycle's Snapshot reconciles; with the receipt writable again the
	// flag clears.
	upd.mu.Lock()
	upd.outcome = ""
	upd.mu.Unlock()
	clock.Add(2 * time.Second)
	ref.Refresh(context.Background())
	if ws := status(t, ref); ws.PendingUnrecorded {
		t.Fatalf("flag not cleared after reconcile: %+v", ws)
	}
}

// Finding 15: an unknown kernel state is retried, never assumed.
func TestUnknownOutcomeForcesReconcileNextCycle(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p", outcome: OutcomeUnknown}
	ref := versionedRig(t, upd, fl, clock)
	ref.Refresh(context.Background())
	if ws := status(t, ref); ws.ApplyState != string(OutcomeUnknown) || ws.Applied != 0 {
		t.Fatalf("unknown state treated as applied: %+v", ws)
	}
	upd.mu.Lock()
	upd.outcome = ""
	upd.mu.Unlock()
	clock.Add(2 * time.Second)
	ref.Refresh(context.Background())
	if len(upd.applied) != 1 {
		t.Fatalf("not retried: %v", upd.applied)
	}
}

// Finding 8 (display side) / review matrix: one name rotates while a second
// name and a static rule share its former address: only unreferenced
// permissions expire, and Provenance names every reason.
func TestSharedAddressStaysAllowedWhileAnyReferenceRemains(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	look := &fakeLookup{ans: map[string][]string{
		"a.example.com": {"93.184.216.34", "93.184.216.40"},
		"b.example.com": {"93.184.216.34"},
	}, ttl: time.Minute}
	upd := &fakeUpdater{}
	static := []egressguard.Endpoint{ep("93.184.216.40", 443)}
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now, MinUpdateInterval: time.Second,
		Policy: func(string) (Allowed, error) {
			return Allowed{Static: static, Names: []Name{
				{Host: "a.example.com", Port: 443, Proto: "tcp"}, {Host: "b.example.com", Port: 443, Proto: "tcp"}}}, nil
		},
		Armed: func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref.Refresh(context.Background())
	prov := ref.Provenance("dnsapp", static)
	if got := prov[ep("93.184.216.34", 443)]; len(got) != 2 || got[0] != "name a.example.com" || got[1] != "name b.example.com" {
		t.Fatalf("shared address provenance: %v", got)
	}
	if got := prov[ep("93.184.216.40", 443)]; len(got) != 2 || got[0] != "name a.example.com" || got[1] != "static policy" {
		t.Fatalf("static+name provenance: %v", got)
	}
	// a.example.com rotates away from BOTH addresses to a third one.
	look.set("a.example.com", "93.184.216.99")
	clock.Add(2 * time.Minute) // cache expired
	ref.Refresh(context.Background())
	if ips(upd.last) != "93.184.216.34:443,93.184.216.40:443,93.184.216.99:443" {
		t.Fatalf("a shared or static address expired with one name's rotation: %s", ips(upd.last))
	}
	// Now b rotates too: .34 is referenced by nobody and goes; the static .40 stays.
	look.set("b.example.com", "93.184.216.100")
	clock.Add(2 * time.Minute)
	ref.Refresh(context.Background())
	if ips(upd.last) != "93.184.216.40:443,93.184.216.99:443,93.184.216.100:443" {
		t.Fatalf("only the unreferenced address must expire: %s", ips(upd.last))
	}
}
