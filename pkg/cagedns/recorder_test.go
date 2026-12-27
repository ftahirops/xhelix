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

type recCall struct {
	workload, host string
	port           uint16
	proto          string
	addrs          []netip.Addr
	at, expires    time.Time
	static         []netip.Addr
}

type fakeRecorder struct {
	mu    sync.Mutex
	calls []recCall
}

func (f *fakeRecorder) RecordApplied(workload, host string, port uint16, proto string, addrs []netip.Addr, at, expires time.Time, static []netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, recCall{workload, host, port, proto, addrs, at, expires, static})
	return nil
}

func (f *fakeRecorder) n() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func recorderRig(t *testing.T, upd *verUpdater, look Lookup, clock *fakeClock, rec AnswerRecorder, allowed func() (Allowed, error)) *Refresher {
	t.Helper()
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now, MaxStale: 10 * time.Minute, Recorder: rec,
		Policy: func(string) (Allowed, error) { return allowed() },
		Armed:  func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func okPolicy(static ...egressguard.Endpoint) func() (Allowed, error) {
	return func() (Allowed, error) {
		return Allowed{Static: static, Names: oneName().Names, PolicyHash: "p"}, nil
	}
}

// An answer is recorded only once the kernel set that carries it was applied,
// with the apply time and the signed static IPs of that name's port.
func TestRecorderSeesOnlyAppliedAnswers(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p", outcome: OutcomeNotApplied}
	rec := &fakeRecorder{}
	ref := recorderRig(t, upd, fl, clock, rec, okPolicy(ep("10.0.0.5", 443)))
	ref.Refresh(context.Background())
	if rec.n() != 0 {
		t.Fatalf("an answer the kernel did NOT take was recorded: %+v", rec.calls)
	}
	upd.mu.Lock()
	upd.outcome = ""
	upd.mu.Unlock()
	clock.Add(2 * time.Minute)
	ref.Refresh(context.Background())
	if rec.n() != 1 {
		t.Fatalf("calls = %d, want 1: %+v", rec.n(), rec.calls)
	}
	c := rec.calls[0]
	if c.workload != "dnsapp" || c.host != "api.example.com" || c.port != 443 || c.proto != "tcp" ||
		len(c.addrs) != 1 || c.addrs[0].String() != "93.184.216.34" || !c.at.Equal(clock.Now()) ||
		len(c.static) != 1 || c.static[0].String() != "10.0.0.5" {
		t.Fatalf("recorded %+v", c)
	}
}

// A resolution discarded because the state moved is never recorded.
func TestRecorderNeverSeesDiscardedResolutions(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p"}
	h := &hookLookup{fakeLookup: fl, fn: func() { upd.mu.Lock(); upd.gen += 3; upd.mu.Unlock() }}
	rec := &fakeRecorder{}
	ref := recorderRig(t, upd, h, clock, rec, okPolicy())
	ref.Refresh(context.Background())
	if rec.n() != 0 {
		t.Fatalf("a discarded result was recorded: %+v", rec.calls)
	}
}

// With no name in the signed policy nothing is recorded.
func TestRecorderOnlySeesPolicyNames(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p"}
	rec := &fakeRecorder{}
	ref := recorderRig(t, upd, fl, clock, rec, func() (Allowed, error) { return Allowed{PolicyHash: "p"}, nil })
	ref.Refresh(context.Background())
	if rec.n() != 0 {
		t.Fatalf("recorded without a policy name: %+v", rec.calls)
	}
}

// When the answer stops being applied (policy unreadable: withdrawn), the
// recorder is told with an empty address list so the shadow stops allowing it.
func TestRecorderIsToldOfWithdrawal(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	fl := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &verUpdater{gen: 1, policy: "p"}
	rec := &fakeRecorder{}
	var perr error
	ref := recorderRig(t, upd, fl, clock, rec, func() (Allowed, error) {
		if perr != nil {
			return Allowed{}, perr
		}
		return okPolicy()()
	})
	ref.Refresh(context.Background())
	perr = errors.New("policy does not verify")
	clock.Add(2 * time.Minute)
	ref.Refresh(context.Background())
	if rec.n() != 2 || len(rec.calls[1].addrs) != 0 || rec.calls[1].host != "api.example.com" {
		t.Fatalf("withdrawal not reported: %+v", rec.calls)
	}
}
