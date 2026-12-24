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

type rig struct {
	clock *fakeClock
	look  *fakeLookup
	upd   *fakeUpdater
	ref   *Refresher
	decl  *Decl
}

func newRig(t *testing.T, decl Decl, static ...egressguard.Endpoint) *rig {
	t.Helper()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	look := &fakeLookup{ans: map[string][]string{}, ttl: time.Minute}
	upd := &fakeUpdater{}
	res := NewResolver(ResolverOptions{Lookup: look, Now: clock.Now, RatePerSecond: 1000, Burst: 1000})
	d := decl
	ref, err := NewRefresher(RefresherOptions{
		Resolver: res, Updater: upd, Now: clock.Now,
		Decls:  func() (map[string]Decl, error) { return map[string]Decl{"dnsapp": d}, nil },
		Static: func(string) ([]egressguard.Endpoint, error) { return static, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{clock, look, upd, ref, &d}
}

func oneName() Decl {
	return Decl{Names: []Name{{Host: "api.example.com", Port: 443, Proto: "tcp"}}}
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

func TestParseDeclStrict(t *testing.T) {
	good := `{"names":[{"host":"api.example.com","port":443,"proto":"tcp"}]}`
	if _, err := ParseDecl([]byte(good), "t"); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"unknown field": `{"names":[{"host":"a.example.com","port":1,"proto":"tcp"}],"x":1}`,
		"wildcard":      `{"names":[{"host":"*.example.com","port":1,"proto":"tcp"}]}`,
		"uppercase":     `{"names":[{"host":"API.example.com","port":1,"proto":"tcp"}]}`,
		"ip literal":    `{"names":[{"host":"1.2.3.4","port":1,"proto":"tcp"}]}`,
		"single label":  `{"names":[{"host":"localhost","port":1,"proto":"tcp"}]}`,
		"trailing dot":  `{"names":[{"host":"a.example.com.","port":1,"proto":"tcp"}]}`,
		"underscore":    `{"names":[{"host":"a_b.example.com","port":1,"proto":"tcp"}]}`,
		"port 0":        `{"names":[{"host":"a.example.com","port":0,"proto":"tcp"}]}`,
		"proto":         `{"names":[{"host":"a.example.com","port":1,"proto":"icmp"}]}`,
		"empty":         `{"names":[]}`,
		"trailing json": good + `{}`,
		"dup":           `{"names":[{"host":"a.example.com","port":1,"proto":"tcp"},{"host":"a.example.com","port":1,"proto":"tcp"}]}`,
	}
	for name, doc := range bad {
		if _, err := ParseDecl([]byte(doc), "t"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []string
	for i := 0; i <= MaxNamesPerFile; i++ {
		many = append(many, fmt.Sprintf(`{"host":"h%d.example.com","port":1,"proto":"tcp"}`, i))
	}
	if _, err := ParseDecl([]byte(`{"names":[`+strings.Join(many, ",")+`]}`), "t"); err == nil {
		t.Error("too many names accepted")
	}
}

func TestLoadDirTrustAndSize(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("dnsapp.dns.json", `{"names":[{"host":"api.example.com","port":443,"proto":"tcp"}]}`, 0o644)
	write("other.yaml", "workloads: []", 0o644) // not ours: ignored
	got, err := LoadDir(dir)
	if err != nil || len(got) != 1 || got["dnsapp"].Names[0].Host != "api.example.com" {
		t.Fatalf("load: %v %v", got, err)
	}
	p := write("loose.dns.json", `{"names":[{"host":"api.example.com","port":443,"proto":"tcp"}]}`, 0o666)
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("group-writable file accepted: %v", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	write("big.dns.json", `{"names":[],"pad":"`+strings.Repeat("x", MaxFileBytes)+`"}`, 0o644)
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized file accepted: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "big.dns.json")); err != nil {
		t.Fatal(err)
	}
	write("Bad-Name.dns.json", `{}`, 0o644)
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("bad workload name accepted")
	}
	if got, err := LoadDir(filepath.Join(dir, "missing")); err != nil || len(got) != 0 {
		t.Fatalf("missing dir should be empty: %v %v", got, err)
	}
}

func TestLoadDirRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "t.json")
	if err := os.WriteFile(target, []byte(`{"names":[{"host":"a.example.com","port":1,"proto":"tcp"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "dnsapp.dns.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("symlinked declaration accepted")
	}
}

// ---- resolver ----

func TestResolverRefusesRebinding(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "::1", "169.254.169.254", "169.254.1.1", "fe80::1", "224.0.0.1",
		"ff02::1", "0.0.0.0", "fd00:ec2::254", "::ffff:127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.1", "100.64.0.1", "fc00::1"} {
		rig := newRig(t, oneName())
		rig.look.set("api.example.com", bad)
		_, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", false)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: not refused (%v)", bad, err)
		}
	}
}

func TestResolverAllowPrivateOnlyWhenDeclared(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("db.example.com", "10.0.0.5")
	if _, err := rig.ref.o.Resolver.Resolve(context.Background(), "db.example.com", true); err != nil {
		t.Fatalf("declared private refused: %v", err)
	}
	// ...but loopback and metadata stay refused even when private is allowed.
	for _, bad := range []string{"127.0.0.1", "169.254.169.254"} {
		rig.look.set("db.example.com", bad)
		r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now})
		if _, err := r.Resolve(context.Background(), "db.example.com", true); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted with allow_private", bad)
		}
	}
}

func TestResolverMixedAnswerRefusedWhole(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34", "127.0.0.1")
	if _, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", false); !errors.Is(err, ErrRefused) {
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
	if _, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", false); !errors.Is(err, ErrRefused) {
		t.Fatalf("9 addresses accepted: %v", err)
	}
	rig.look.set("api.example.com", many[:8]...)
	if got, err := rig.ref.o.Resolver.Resolve(context.Background(), "api.example.com", false); err != nil || len(got) != 8 {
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
		if _, err := r.Resolve(context.Background(), "api.example.com", false); err != nil {
			t.Fatal(err)
		}
		rig.clock.Add(c.advance)
		if _, err := r.Resolve(context.Background(), "api.example.com", false); err != nil {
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
		if _, err := r.Resolve(context.Background(), "a.example.com", false); errors.Is(err, ErrRateLimited) {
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
			_, _ = r.Resolve(context.Background(), fmt.Sprintf("h%d.example.com", i), false)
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
	_, _ = r.Resolve(context.Background(), "a.example.com", false)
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
func TestRefresherFirstSightReconcilesArmedWorkloadWithoutDeclaration(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	upd := &fakeUpdater{}
	ref, err := NewRefresher(RefresherOptions{
		Resolver: NewResolver(ResolverOptions{Lookup: &fakeLookup{ans: map[string][]string{}, ttl: time.Minute}, Now: clock.Now, RatePerSecond: 1000, Burst: 1000}),
		Updater:  upd, Now: clock.Now,
		Decls: func() (map[string]Decl, error) { return map[string]Decl{}, nil }, // declaration gone
		Static: func(string) ([]egressguard.Endpoint, error) {
			return []egressguard.Endpoint{ep("203.0.113.9", 5432)}, nil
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
	d := Decl{Names: []Name{{Host: "a.example.com", Port: 443, Proto: "tcp"}, {Host: "b.example.com", Port: 53, Proto: "udp"}}}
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

func TestRefresherStaticErrorSkipsWorkload(t *testing.T) {
	rig := newRig(t, oneName())
	rig.ref.o.Static = func(string) ([]egressguard.Endpoint, error) { return nil, errors.New("policy store closed") }
	rig.look.set("api.example.com", "93.184.216.34")
	rig.ref.Refresh(context.Background())
	if rig.upd.calls != 0 {
		t.Fatal("updated without knowing the static policy (could drop static endpoints)")
	}
}

func TestRefresherDeclRemovalNarrowsToStatic(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	rig.ref.o.Decls = func() (map[string]Decl, error) { return map[string]Decl{}, nil }
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 2 || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("calls=%d set=%s", rig.upd.calls, ips(rig.upd.last))
	}
}

func TestRefresherDeclLoadErrorKeepsDecls(t *testing.T) {
	rig := newRig(t, oneName())
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	rig.ref.o.Decls = func() (map[string]Decl, error) { return nil, errors.New("file is group-writable") }
	rig.clock.Add(2 * time.Minute)
	rig.ref.Refresh(ctx)
	if rig.upd.calls != 1 || rig.ref.Status().DeclsError == "" {
		t.Fatalf("calls=%d status=%+v", rig.upd.calls, rig.ref.Status())
	}
}

func TestNewRefresherRequiresParts(t *testing.T) {
	if _, err := NewRefresher(RefresherOptions{}); err == nil {
		t.Fatal("empty options accepted")
	}
}
