package egressrefresh

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressresolve"
)

type fakeSource struct{ units []Unit }

func (f fakeSource) Units() []Unit { return f.units }

type fakeResolver map[string][]net.IP

func (f fakeResolver) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	ips, ok := f[host]
	if !ok || len(ips) == 0 {
		return nil, errors.New("no such host")
	}
	return ips, nil
}

var _ egressresolve.Resolver = fakeResolver{}

type recApplier struct {
	mu   sync.Mutex
	last map[string][]string
}

func newRecApplier() *recApplier { return &recApplier{last: map[string][]string{}} }
func (r *recApplier) Apply(unit string, cidrs []string) error {
	r.mu.Lock()
	r.last[unit] = append([]string(nil), cidrs...)
	r.mu.Unlock()
	return nil
}
func (r *recApplier) Commit() error { return nil }

func TestRefreshMergesStaticAndResolved(t *testing.T) {
	src := fakeSource{units: []Unit{{
		Name: "nginx.service", StaticCIDRs: []string{"10.0.0.0/8"}, FQDNs: []string{"api.example.com"},
	}}}
	res := fakeResolver{"api.example.com": {net.ParseIP("203.0.113.7")}}
	app := newRecApplier()
	r := New(src, res, app, 10*time.Minute)

	r.RefreshOnce(context.Background(), t0)

	got := app.last["nginx.service"]
	if !eq(got, []string{"10.0.0.0/8", "203.0.113.7/32"}) {
		t.Errorf("merged allow-set wrong: %v", got)
	}
}

func TestRefreshDoesNotShrinkOnResolveFailure(t *testing.T) {
	src := fakeSource{units: []Unit{{
		Name: "nginx.service", FQDNs: []string{"api.example.com"},
	}}}
	res := fakeResolver{"api.example.com": {net.ParseIP("203.0.113.7")}}
	app := newRecApplier()
	r := New(src, res, app, 10*time.Minute)

	r.RefreshOnce(context.Background(), t0) // resolves -> 203.0.113.7/32 tracked

	// Now DNS fails; 5 min later, within grace -> IP must persist.
	r2 := New(src, brokenResolver{}, app, 10*time.Minute)
	r2.tracker = r.tracker // share tracked state
	r2.RefreshOnce(context.Background(), t0.Add(5*time.Minute))

	got := app.last["nginx.service"]
	if !eq(got, []string{"203.0.113.7/32"}) {
		t.Errorf("transient DNS failure must NOT shrink allow-set, got %v", got)
	}
}

type brokenResolver struct{}

func (brokenResolver) LookupIP(_ context.Context, _ string) ([]net.IP, error) {
	return nil, errors.New("dns down")
}

func TestRefreshOnlyAppliesOnChange(t *testing.T) {
	src := fakeSource{units: []Unit{{Name: "u", StaticCIDRs: []string{"10.0.0.0/8"}}}}
	app := &countApplier{}
	r := New(src, fakeResolver{}, app, time.Hour)
	r.RefreshOnce(context.Background(), t0)
	r.RefreshOnce(context.Background(), t0.Add(time.Minute)) // identical set
	if app.n != 1 {
		t.Errorf("Apply called %d times; want 1 (no change second pass)", app.n)
	}
}

type countApplier struct{ n int }

func (c *countApplier) Apply(string, []string) error { c.n++; return nil }
func (c *countApplier) Commit() error                { return nil }

type commitCounter struct{ applies, commits int }

func (c *commitCounter) Apply(string, []string) error { c.applies++; return nil }
func (c *commitCounter) Commit() error                { c.commits++; return nil }

func TestRefreshCommitsOncePerPass(t *testing.T) {
	src := fakeSource{units: []Unit{
		{Name: "a", StaticCIDRs: []string{"10.0.0.0/8"}},
		{Name: "b", StaticCIDRs: []string{"10.0.0.0/8"}},
	}}
	cc := &commitCounter{}
	New(src, fakeResolver{}, cc, time.Hour).RefreshOnce(context.Background(), t0)
	if cc.applies != 2 || cc.commits != 1 {
		t.Errorf("applies=%d commits=%d; want 2 applies, 1 commit", cc.applies, cc.commits)
	}
}

type retryCommitApplier struct {
	applyCalls  int
	commitCalls int
	failCommit  bool
}

func (a *retryCommitApplier) Apply(string, []string) error {
	a.applyCalls++
	return nil
}

func (a *retryCommitApplier) Commit() error {
	a.commitCalls++
	if a.failCommit {
		return errors.New("reload failed")
	}
	return nil
}

func TestRefreshDoesNotCacheSetBeforeCommit(t *testing.T) {
	src := fakeSource{units: []Unit{{Name: "nginx.service", StaticCIDRs: []string{"10.0.0.0/8"}}}}
	app := &retryCommitApplier{failCommit: true}
	r := New(src, fakeResolver{}, app, time.Hour)
	r.RefreshOnce(context.Background(), t0)
	if _, ok := r.lastSet["nginx.service"]; ok {
		t.Fatal("failed commit was recorded as applied")
	}
	app.failCommit = false
	r.RefreshOnce(context.Background(), t0.Add(time.Minute))
	if app.applyCalls != 2 || app.commitCalls != 2 || r.lastSet["nginx.service"] == "" {
		t.Fatalf("failed refresh was not retried: applies=%d commits=%d state=%v", app.applyCalls, app.commitCalls, r.lastSet)
	}
	r.RefreshOnce(context.Background(), t0.Add(2*time.Minute))
	if app.applyCalls != 2 {
		t.Fatalf("successfully committed set was redundantly reapplied: applies=%d", app.applyCalls)
	}
}
