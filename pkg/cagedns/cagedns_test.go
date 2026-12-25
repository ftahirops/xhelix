package cagedns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeLookup struct {
	mu    sync.Mutex
	ans   map[string][]string
	ttl   time.Duration
	err   error
	calls int
}

func (f *fakeLookup) LookupAddrs(_ context.Context, host string) ([]netip.Addr, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []netip.Addr
	for _, s := range f.ans[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, f.ttl, nil
}
func (f *fakeLookup) set(host string, ips ...string) {
	f.mu.Lock()
	f.ans[host] = ips
	f.mu.Unlock()
}
func (f *fakeLookup) fail(err error) { f.mu.Lock(); f.err = err; f.mu.Unlock() }

type fakeUpdater struct {
	mu    sync.Mutex
	calls int
	last  []egressguard.Endpoint
	err   error
}

func (u *fakeUpdater) ReplaceAllows(_ string, eps []egressguard.Endpoint) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	if u.err != nil {
		return u.err
	}
	u.last = eps
	return nil
}

type decl struct{ Names []Name }

type rig struct {
	clock *fakeClock
	look  *fakeLookup
	upd   *fakeUpdater
	ref   *Refresher
	decl  *decl
}

// newRig builds a refresher whose ONLY name source is the policy callback
// (the active signed policy in production): rig.decl.Names plus static.
func newRig(t *testing.T, d decl, static ...egressguard.Endpoint) *rig {
	t.Helper()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	look := &fakeLookup{ans: map[string][]string{}, ttl: time.Minute}
	upd := &fakeUpdater{}
	res := NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000})
	cur := &d
	ref, err := NewRefresher(RefresherOptions{
		Resolver: res, Updater: upd, Now: clock.Now,
		Policy: func(string) (Allowed, error) { return Allowed{Static: static, Names: cur.Names}, nil },
		Armed:  func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{clock, look, upd, ref, cur}
}

func oneName() decl {
	return decl{Names: []Name{{Host: "api.example.com", Port: 443, Proto: "tcp"}}}
}

func ep(ip string, port uint16) egressguard.Endpoint {
	return egressguard.Endpoint{IP: netip.MustParseAddr(ip), Protocol: 6, Port: port}
}

func ips(eps []egressguard.Endpoint) string {
	var s []string
	for _, e := range eps {
		s = append(s, fmt.Sprintf("%s:%d", e.IP, e.Port))
	}
	return strings.Join(s, ",")
}

// ---- declarations ----

func TestValidateNamesStrict(t *testing.T) {
	ok := Name{Host: "api.example.com", Port: 443, Proto: "tcp"}
	if err := ValidateNames([]Name{ok}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateNames(nil); err != nil {
		t.Fatalf("no hostnames is a valid (static-only) policy: %v", err)
	}
	bad := map[string]Name{
		"wildcard":     {"*.example.com", 1, "tcp"},
		"uppercase":    {"API.example.com", 1, "tcp"},
		"ip literal":   {"1.2.3.4", 1, "tcp"},
		"octal ip":     {"0177.0.0.1", 1, "tcp"},
		"single label": {"localhost", 1, "tcp"},
		"trailing dot": {"a.example.com.", 1, "tcp"},
		"underscore":   {"a_b.example.com", 1, "tcp"},
		"port 0":       {"a.example.com", 0, "tcp"},
		"proto":        {"a.example.com", 1, "icmp"},
		"empty":        {"", 1, "tcp"},
	}
	for name, n := range bad {
		if err := ValidateNames([]Name{n}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateNames([]Name{ok, ok}); err == nil {
		t.Error("duplicate accepted")
	}
	var many []Name
	for i := 0; i <= MaxNamesPerWorkload; i++ {
		many = append(many, Name{Host: fmt.Sprintf("h%d.example.com", i), Port: 1, Proto: "tcp"})
	}
	if err := ValidateNames(many); err == nil {
		t.Error("more than MaxNamesPerWorkload accepted")
	}
	if err := ValidateNames(many[:MaxNamesPerWorkload]); err != nil {
		t.Errorf("exactly MaxNamesPerWorkload refused: %v", err)
	}
}

// The retired unsigned NAME.dns.json files are only DETECTED, never read.
func TestLegacyDeclFilesAreReportedNotLoaded(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"dnsapp.dns.json", "Other.DNS.JSON", "app.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(`{"names":[{"host":"evil.example.com","port":1,"proto":"tcp"}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := LegacyDeclFiles(dir)
	if err != nil || strings.Join(got, ",") != "Other.DNS.JSON,dnsapp.dns.json" {
		t.Fatalf("legacy files: %v %v", got, err)
	}
	if got, err := LegacyDeclFiles(filepath.Join(dir, "missing")); err != nil || len(got) != 0 {
		t.Fatalf("missing dir: %v %v", got, err)
	}
}

// ---- resolver ----

func TestResolverRefusesRebinding(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "::1", "169.254.169.254", "169.254.1.1", "fe80::1", "224.0.0.1",
		"ff02::1", "0.0.0.0", "fd00:ec2::254", "::ffff:127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.1", "100.64.0.1", "fc00::1"} {
		rig := newRig(t, oneName())
		rig.look.set("api.example.com", bad)
		_, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", nil)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: not refused (%v)", bad, err)
		}
	}
}

// A restricted address (private, loopback, link-local, metadata) is usable
// ONLY when that exact address is already listed in the signed static egress
// entries (Explicit); a different restricted address stays refused.
func TestResolverRestrictedAddressOnlyWhenExplicitlyListed(t *testing.T) {
	rig := newRig(t, oneName())
	for _, listed := range []string{"10.0.0.5", "127.0.0.1", "169.254.169.254", "169.254.1.1", "fd00:ec2::254", "100.64.0.9"} {
		rig.look.set("db.example.com", listed)
		r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now})
		if _, err := r.Resolve(context.Background(), "db.example.com", nil); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted with no explicit entry", listed)
		}
		exp := Explicit{netip.MustParseAddr(listed): {}}
		got, err := r.Resolve(context.Background(), "db.example.com", exp)
		if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr(listed) {
			t.Errorf("%s explicitly listed was refused: %v %v", listed, got, err)
		}
		// a different restricted address is not covered by that entry
		other := "10.9.9.9"
		if listed == "10.0.0.5" {
			other = "10.0.0.6"
		}
		rig.look.set("db.example.com", other)
		r2 := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now})
		if _, err := r2.Resolve(context.Background(), "db.example.com", exp); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted although only %s is listed", other, listed)
		}
	}
	// unspecified and multicast are never usable, even when "listed"
	for _, never := range []string{"0.0.0.0", "224.0.0.1", "ff02::1"} {
		rig.look.set("db.example.com", never)
		r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now})
		if _, err := r.Resolve(context.Background(), "db.example.com", Explicit{netip.MustParseAddr(never): {}}); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted", never)
		}
	}
}

// The cache must not leak one workload's explicit allowance to another.
func TestResolverCacheDoesNotLeakExplicitAllowance(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("db.example.com", "10.0.0.5")
	r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now})
	if _, err := r.Resolve(context.Background(), "db.example.com", Explicit{netip.MustParseAddr("10.0.0.5"): {}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), "db.example.com", nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("a cached answer allowed for one workload was served to another: %v", err)
	}
}

func TestResolverMixedAnswerRefusedWhole(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34", "127.0.0.1")
	if _, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("mixed answer used: %v", err)
	}
}

func TestResolverCapsAddrsPerName(t *testing.T) {
	rig := newRig(t, oneName())
	var many []string
	for i := 1; i <= 9; i++ {
		many = append(many, fmt.Sprintf("93.184.216.%d", i))
	}
	rig.look.set("api.example.com", many...)
	if _, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("9 addresses accepted: %v", err)
	}
	rig.look.set("api.example.com", many[:8]...)
	if got, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", nil); err != nil || len(got) != 8 {
		t.Fatalf("8 addresses: %v %v", got, err)
	}
}

func TestResolverTTLClamp(t *testing.T) {
	for _, c := range []struct {
		ttl      time.Duration
		wantCall int
		advance  time.Duration
	}{
		{0, 2, 31 * time.Second},               // TTL 0 -> clamped to 30s: re-queried after 31s
		{0, 1, 20 * time.Second},               // ...but NOT hammered before 30s
		{720 * time.Hour, 1, 59 * time.Minute}, // huge TTL -> 1h cap: still cached at 59m
		{720 * time.Hour, 2, 61 * time.Minute}, // ...and re-queried after 1h
	} {
		rig := newRig(t, oneName())
		rig.look.ttl = c.ttl
		rig.look.set("api.example.com", "93.184.216.34")
		r := rig.ref.o.Resolver
		if _, err := r.Resolve(context.Background(), "api.example.com", nil); err != nil {
			t.Fatal(err)
		}
		rig.clock.Add(c.advance)
		if _, err := r.Resolve(context.Background(), "api.example.com", nil); err != nil {
			t.Fatal(err)
		}
		if rig.look.calls != c.wantCall {
			t.Errorf("ttl=%v advance=%v: lookups=%d want %d", c.ttl, c.advance, rig.look.calls, c.wantCall)
		}
	}
}

func TestResolverRateLimit(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1, 0)}
	look := &fakeLookup{ans: map[string][]string{"a.example.com": {"93.184.216.34"}}}
	r := NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1, Burst: 2, MinTTL: time.Nanosecond})
	var limited int
	for i := 0; i < 5; i++ {
		clock.Add(time.Nanosecond * 2)
		if _, err := r.Resolve(context.Background(), "a.example.com", nil); errors.Is(err, ErrRateLimited) {
			limited++
		}
	}
	if limited == 0 || look.calls > 3 {
		t.Fatalf("rate limit not applied: limited=%d lookups=%d", limited, look.calls)
	}
}

type blockLookup struct {
	cur, max int
	mu       sync.Mutex
	gate     chan struct{}
}

func (b *blockLookup) LookupAddrs(ctx context.Context, _ string) ([]netip.Addr, time.Duration, error) {
	b.mu.Lock()
	b.cur++
	if b.cur > b.max {
		b.max = b.cur
	}
	b.mu.Unlock()
	select {
	case <-b.gate:
	case <-ctx.Done():
	}
	b.mu.Lock()
	b.cur--
	b.mu.Unlock()
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, 0, nil
}

func TestResolverBoundedConcurrency(t *testing.T) {
	bl := &blockLookup{gate: make(chan struct{})}
	r := NewResolver(ResolverOptions{Lookup: bl, MaxConcurrent: 2, RatePerSecond: 1000, Burst: 1000, Timeout: 5 * time.Second})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = r.Resolve(context.Background(), fmt.Sprintf("h%d.example.com", i), nil)
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	close(bl.gate)
	wg.Wait()
	if bl.max > 2 {
		t.Fatalf("concurrency %d exceeded the bound 2", bl.max)
	}
}

func TestResolverTimeout(t *testing.T) {
	bl := &blockLookup{gate: make(chan struct{})}
	r := NewResolver(ResolverOptions{Lookup: bl, Timeout: 50 * time.Millisecond})
	start := time.Now()
	_, _ = r.Resolve(context.Background(), "a.example.com", nil)
	if time.Since(start) > 2*time.Second {
		t.Fatal("lookup was not bounded by the timeout")
	}
}

// ---- refresher ----

func TestRefresherUnionAndOnlyOnChange(t *testing.T) {
	static := ep("203.0.113.9", 5432)
	rig := newRig(t, oneName(), static)
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 || ips(rig.upd.last) != "93.184.216.34:443,203.0.113.9:5432" {
		t.Fatalf("first update: calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(ctx) // unchanged answer
	if rig.upd.calls != 1 {
		t.Fatalf("updater called without a change: %d", rig.upd.calls)
	}
	rig.look.set("api.example.com", "93.184.216.35")
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "93.184.216.35:443,203.0.113.9:5432" {
		t.Fatalf("rotation: calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

// With nothing resolved the desired set is the static policy. The kernel's
// real state is unknown on first sight (pins survive a restart), so the first
// cycle reconciles ONCE to exactly the static set; later cycles do nothing.
func TestRefresherNoCallWhenNothingResolvedAndStaticOnly(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.fail(errors.New("servfail"))
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 1 || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("first sight must reconcile the kernel to the static set once: calls=%d last=%q", rig.upd.calls, ips(rig.upd.last))
	}
	rig.clock.Add(5 * time.Minute)
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 1 {
		t.Fatalf("an unchanged set was pushed again: %d calls", rig.upd.calls)
	}
}

// Independent review finding: after a daemon restart the kernel still holds the
// previous run's set. Assuming it held only the static policy meant
// "desired == static" never reached the kernel and revoked addresses stayed
// allowed. A FRESH refresher must reconcile an armed workload even when its
// declaration was removed while the daemon was down.
func TestRefresherFirstSightReconcilesArmedWorkloadWithoutHostnames(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	upd := &fakeUpdater{}
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: &fakeLookup{ans: map[string][]string{}, ttl: time.Minute}, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now,
		Policy: func(string) (Allowed, error) { // the signed policy lists no hostnames any more
			return Allowed{Static: []egressguard.Endpoint{ep("203.0.113.9", 5432)}}, nil
		},
		Armed: func() []string { return []string{"dnsapp"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref.Refresh(context.Background())
	if upd.calls != 1 || ips(upd.last) != "203.0.113.9:5432" {
		t.Fatalf("the stale dynamic set was not narrowed back to the static policy: calls=%d last=%q", upd.calls, ips(upd.last))
	}
	ref.Refresh(context.Background())
	if upd.calls != 1 {
		t.Fatalf("pushed again: %d", upd.calls)
	}
}

// The kernel state stays "unknown" until a replace has SUCCEEDED, so a failed
// first reconcile is retried every cycle, not assumed done.
func TestRefresherFailedFirstReconcileIsRetried(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.fail(errors.New("servfail"))
	rig.upd.err = errors.New("not armed")
	rig.ref.Refresh(context.Background())
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 2 {
		t.Fatalf("a failed first reconcile was not retried: %d calls", rig.upd.calls)
	}
	rig.upd.mu.Lock()
	rig.upd.err = nil
	rig.upd.mu.Unlock()
	rig.ref.Refresh(context.Background())
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 3 {
		t.Fatalf("after one success it must stop: %d calls", rig.upd.calls)
	}
}

func TestRefresherErrorKeepsPreviousNeverEmpties(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 {
		t.Fatal("no initial update")
	}
	rig.look.fail(errors.New("SERVFAIL"))
	for i := 0; i < 5; i++ {
		rig.clock.Add(5 * time.Minute) // well within MaxStale (1h)
		rig.ref.Refresh(ctx)
	}
	if rig.upd.calls != 1 {
		t.Fatalf("resolution failure changed the allow set (%d updates)", rig.upd.calls)
	}
	st := rig.ref.Status().Workloads[0]
	if st.Names[0].Failures != 5 || st.Names[0].LastError == "" || st.Names[0].AgeSeconds != 25*60 || st.Names[0].Addrs[0] != "93.184.216.34" {
		t.Fatalf("status: %+v", st.Names[0])
	}
	if st.LastError == "" {
		t.Fatal("LastError not exposed")
	}
}

func TestRefresherStaleAddressesExpire(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	rig.look.fail(errors.New("NXDOMAIN"))
	rig.clock.Add(59 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 {
		t.Fatal("addresses dropped before MaxStale")
	}
	rig.clock.Add(2 * time.Minute) // 61m since last success
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("stale addresses not removed: calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

func TestRefresherRebindingAnswerKeepsPrevious(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	rig.look.set("api.example.com", "93.184.216.34", "169.254.169.254")
	rig.clock.Add(10 * time.Minute)
	rig.ref.Refresh(ctx)
	rig.look.set("api.example.com", "127.0.0.1")
	rig.clock.Add(10 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 || ips(rig.upd.last) != "93.184.216.34:443" {
		t.Fatalf("rebinding answer reached the kernel: calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

// A hostile resolver answering for every name with as many addresses as it
// likes cannot push the allow set past static + names*MaxAddrsPerName, and
// can never add an endpoint on a port/proto the owner did not declare.
func TestRefresherHostileResolverBounded(t *testing.T) {
	d := decl{Names: []Name{{Host: "a.example.com", Port: 443, Proto: "tcp"}, {Host: "b.example.com", Port: 53, Proto: "udp"}}}
	rig := newRig(t, d)
	var many []string
	for i := 1; i <= 200; i++ {
		many = append(many, fmt.Sprintf("93.184.%d.%d", i, i))
	}
	rig.look.set("a.example.com", many...)
	rig.look.set("b.example.com", many[:8]...)
	rig.ref.Refresh(context.Background())
	// a.example.com (200 addresses) is refused whole; only b contributes.
	if len(rig.upd.last) != 8 {
		t.Fatalf("allow set size %d, want 8", len(rig.upd.last))
	}
	for _, e := range rig.upd.last {
		if e.Port != 53 || e.Protocol != 17 {
			t.Fatalf("endpoint outside the declaration: %+v", e)
		}
	}
}

func TestRefresherFlappingNoUpdateStorm(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.ttl = 0 // clamped to the 30s floor: every 31s cycle sees the flip
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		ip := "93.184.216.34"
		if i%2 == 1 {
			ip = "93.184.216.35"
		}
		rig.look.set("api.example.com", ip)
		rig.clock.Add(31 * time.Second) // each answer is fresh (> MinTTL) but < 60s min interval pairs
		rig.ref.Refresh(ctx)
	}
	// 20 cycles over ~10.3 minutes with a 60s floor: at most 1 update per 60s.
	if rig.upd.calls > 11 || rig.upd.calls < 1 {
		t.Fatalf("updates=%d over 20 flaps; the 60s floor allows at most 11", rig.upd.calls)
	}
	if rig.upd.calls >= 20 {
		t.Fatal("update storm")
	}
}

func TestRefresherUpdaterErrorKeepsStateAndRetries(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34")
	rig.upd.err = errors.New("not armed")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	if rig.ref.Status().Workloads[0].LastError == "" || rig.ref.Status().LastError == "" {
		t.Fatal("update failure not exposed")
	}
	rig.upd.err = nil
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "93.184.216.34:443" {
		t.Fatalf("retry after failed update: calls=%d", rig.upd.calls)
	}
}

// No active (or verifiable) policy: nothing is changed and nothing is added.
func TestRefresherPolicyErrorSkipsWorkloadAndNeverWidens(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 {
		t.Fatal("no initial update")
	}
	rig.ref.o.Policy = func(string) (Allowed, error) {
		return Allowed{}, errors.New("policy does not verify: policy hash mismatch (modified)")
	}
	rig.look.set("api.example.com", "93.184.216.99") // resolver change that must NOT be applied
	rig.clock.Add(5 * time.Minute)
	rig.ref.Refresh(ctx)
	// The policy no longer verifies: the kernel set is NARROWED to the static set
	// (one update), never widened by the new resolver answer.
	if rig.upd.calls != 2 || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("policy failure: %d calls, set %q; want one narrowing to the static set", rig.upd.calls, ips(rig.upd.last))
	}
	if e := rig.ref.Status().Workloads[0].LastError; !strings.Contains(e, "active policy") {
		t.Fatalf("policy failure not exposed: %q", e)
	}
}

// A workload with no policy at all is never given an allow set.
func TestRefresherFirstSightWithPolicyErrorUpdatesNothing(t *testing.T) {
	rig := newRig(t, oneName())
	rig.ref.o.Policy = func(string) (Allowed, error) { return Allowed{}, errors.New("no active policy") }
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 0 {
		t.Fatalf("updated without a policy: %d", rig.upd.calls)
	}
}

// Removing a hostname from the signed policy (a new activated version)
// withdraws its addresses on the next cycle.
func TestRefresherNameRemovedFromPolicyNarrowsToStatic(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	rig.decl.Names = nil
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

// THE point of the change: a name that is not in the signed policy is never
// resolved and never reaches the kernel, however the resolver answers.
func TestRefresherResolvesOnlyNamesInThePolicy(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34")
	rig.look.set("evil.example.com", "198.51.100.66")
	rig.ref.Refresh(context.Background())
	if ips(rig.upd.last) != "93.184.216.34:443" {
		t.Fatalf("set %s", ips(rig.upd.last))
	}
	rig.look.mu.Lock()
	calls := rig.look.calls
	rig.look.mu.Unlock()
	if calls != 1 {
		t.Fatalf("looked up %d names; only the one in the policy may be resolved", calls)
	}
}

// A bad name list (wildcard, IP literal, too many) refuses the WHOLE list:
// the workload falls back to its static set and the reason is exposed.
func TestRefresherInvalidNameListFallsBackToStatic(t *testing.T) {
	var tooMany []Name
	for i := 0; i <= MaxNamesPerWorkload; i++ {
		tooMany = append(tooMany, Name{Host: fmt.Sprintf("h%d.example.com", i), Port: 443, Proto: "tcp"})
	}
	cases := map[string][]Name{
		"wildcard":   {{"api.example.com", 443, "tcp"}, {"*.example.com", 443, "tcp"}},
		"ip literal": {{"api.example.com", 443, "tcp"}, {"10.0.0.1", 443, "tcp"}},
		"too many":   tooMany,
	}
	for name, names := range cases {
		rig := newRig(t, decl{Names: names}, ep("203.0.113.9", 5432))
		for _, n := range names {
			rig.look.set(n.Host, "93.184.216.34")
		}
		rig.ref.Refresh(context.Background())
		if rig.upd.calls != 1 || ips(rig.upd.last) != "203.0.113.9:5432" {
			t.Errorf("%s: dynamic addresses applied from an invalid list: calls=%d set=%s", name, rig.upd.calls, ips(rig.upd.last))
		}
		if e := rig.ref.Status().Workloads[0].LastError; !strings.Contains(e, "hostnames refused") {
			t.Errorf("%s: refusal not exposed: %q", name, e)
		}
	}
}

// A name resolving to loopback / metadata is refused (previous set kept),
// unless the signed STATIC policy lists that exact address.
func TestRefresherLoopbackAndMetadataRefusedUnlessStaticallyListed(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "169.254.169.254"} {
		rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
		rig.look.set("api.example.com", bad)
		rig.ref.Refresh(context.Background())
		if ips(rig.upd.last) != "203.0.113.9:5432" {
			t.Errorf("%s reached the kernel: %s", bad, ips(rig.upd.last))
		}
		// listed in the static policy on a DIFFERENT port: the signed policy never
		// allowed bad:443, so DNS must not create that tuple (security review
		// 2026-12-24: the exemption used to be workload-wide by IP only).
		rig3 := newRig(t, oneName(), ep(bad, 80))
		rig3.look.set("api.example.com", bad)
		rig3.ref.Refresh(context.Background())
		if ips(rig3.upd.last) != bad+":80" {
			t.Errorf("%s listed only on port 80 was widened to the name's port: %s", bad, ips(rig3.upd.last))
		}
		// listed exactly (same address, port and protocol) in the static policy: the
		// name may resolve to it, and nothing beyond what the policy already holds appears.
		rig2 := newRig(t, oneName(), ep(bad, 443))
		rig2.look.set("api.example.com", bad)
		rig2.ref.Refresh(context.Background())
		if ips(rig2.upd.last) != bad+":443" {
			t.Errorf("%s explicitly listed on the name's port was not applied: %s", bad, ips(rig2.upd.last))
		}
	}
}

// Wildcard and CNAME rules are written down in the package doc; this pins the
// behaviour the doc states: only exact names are looked up, and an answer is
// judged by its addresses alone (the resolver follows CNAMEs; whatever the
// chain ends in is filtered like any answer).
func TestRefresherCNAMEChainJudgedByAddressesOnly(t *testing.T) {
	rig := newRig(t, oneName())
	// api.example.com is a CNAME to cdn.evil.net, which answers with metadata: refused.
	rig.look.set("api.example.com", "169.254.169.254")
	rig.ref.Refresh(context.Background())
	if len(rig.upd.last) != 0 {
		t.Fatalf("CNAME target resolving to metadata reached the kernel: %s", ips(rig.upd.last))
	}
	// ...and a CNAME to a public address is followed (that is the documented limit).
	rig.look.set("api.example.com", "198.51.100.7")
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(context.Background())
	if ips(rig.upd.last) != "198.51.100.7:443" {
		t.Fatalf("set %s", ips(rig.upd.last))
	}
}

// A resolver change (the name moves to a new IP) is followed once the answer
// TTL expires and the update interval has passed.
func TestRefresherFollowsNameMovingToANewIPWithinTTL(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.ttl = 45 * time.Second
	ctx := context.Background()
	rig.look.set("api.example.com", "93.184.216.34")
	rig.ref.Refresh(ctx)
	rig.look.set("api.example.com", "93.184.216.77")
	rig.clock.Add(20 * time.Second) // inside the TTL: still the cached answer
	rig.ref.Refresh(ctx)
	if ips(rig.upd.last) != "93.184.216.34:443" {
		t.Fatalf("followed a change before the TTL expired: %s", ips(rig.upd.last))
	}
	rig.clock.Add(61 * time.Second) // TTL and the 60s update floor are both over
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "93.184.216.77:443" {
		t.Fatalf("name move not followed: calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

func TestNewRefresherRequiresParts(t *testing.T) {
	if _, err := NewRefresher(RefresherOptions{}); err == nil {
		t.Fatal("empty options accepted")
	}
	r := NewResolver(ResolverOptions{})
	if _, err := NewRefresher(RefresherOptions{Resolver: r, Updater: &fakeUpdater{}, Policy: func(string) (Allowed, error) { return Allowed{}, nil }}); err == nil {
		t.Fatal("a refresher without the armed-workload list was accepted")
	}
}
