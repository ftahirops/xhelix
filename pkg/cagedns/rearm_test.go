package cagedns

import (
	"context"
	"testing"
	"time"
)

// A cage that was removed and armed again starts with a fresh kernel set (the
// static policy only). The refresher must not believe its old applied set is
// still in force, nor hold the new cage back with the update rate limit:
// found on a VM, where a re-armed hostname app was denied for a whole minute.
func TestRearmedCageIsReconciledAtOnce(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	look := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &fakeUpdater{}
	armed := true
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now,
		Policy: func(string) (Allowed, error) { return Allowed{Names: oneName().Names}, nil },
		Armed: func() []string {
			if armed {
				return []string{"dnsapp"}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref.Refresh(context.Background())
	if upd.calls != 1 {
		t.Fatalf("first arm: %d updates, want 1", upd.calls)
	}
	armed = false // cage remove
	clock.Add(2 * time.Second)
	ref.Refresh(context.Background())
	armed = true // cage add: kernel set is the static policy again
	clock.Add(2 * time.Second)
	ref.Refresh(context.Background())
	if upd.calls != 2 {
		t.Fatalf("re-armed cage not reconciled at once: %d updates, want 2", upd.calls)
	}
}

// cage remove then cage add can happen between two refresh cycles: Forget (called
// by the disarm handler) is what makes the next cycle reconcile.
func TestForgetMakesTheNextCycleReconcile(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	look := &fakeLookup{ans: map[string][]string{"api.example.com": {"93.184.216.34"}}, ttl: time.Minute}
	upd := &fakeUpdater{}
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now,
		Policy: func(string) (Allowed, error) { return Allowed{Names: oneName().Names}, nil },
		Armed:  func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref.Refresh(context.Background())
	ref.Forget("dnsapp")
	clock.Add(2 * time.Second)
	ref.Refresh(context.Background())
	if upd.calls != 2 {
		t.Fatalf("after Forget the cage was not reconciled: %d updates, want 2", upd.calls)
	}
}
