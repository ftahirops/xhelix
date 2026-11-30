package domainrep

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scriptedOracle answers the self-test from a switchable mode so retry
// scheduling can be driven without a network.
type scriptedOracle struct {
	mode atomic.Value // "error" | "ok" | "mismatch"
}

func (o *scriptedOracle) id() string { return "scripted" }
func (o *scriptedOracle) selfTest() (blocked, control string) {
	return "test.invalid-block.org", "example.com"
}
func (o *scriptedOracle) check(_ context.Context, name string) OracleResult {
	switch o.mode.Load() {
	case "error":
		return OracleResult{Oracle: o.id(), Error: "dial tcp: network is unreachable"}
	case "mismatch":
		return OracleResult{Oracle: o.id()} // nothing blocked
	}
	return OracleResult{Oracle: o.id(), Blocked: name != "example.com", Signature: "sig"}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func scriptedSet(o oracle, clk *fakeClock) *oracleSet {
	return &oracleSet{
		global: newBucket(1000, 100), cache: &resultCache{m: map[string]cacheEntry{}, max: 100},
		ttl: time.Hour, errTTL: time.Minute, timeout: time.Second, selfTestEvery: 24 * time.Hour,
		queue: make(chan string, 4), log: quietLog(), now: clk.now,
		states: []*oracleState{{o: o, limiter: newBucket(1000, 100), state: OraclePending}},
	}
}

// A transport error during the self-test is inconclusive: the oracle stays
// pending (not failed), status names the retry and next attempt, and the
// retry follows 30s → 2m → 10m → normal interval. A later success flips it
// to ok; only a classification mismatch sets failed.
func TestOracleSelfTestTransportErrorRetriesWithBackoff(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	o := &scriptedOracle{}
	o.mode.Store("error")
	set := scriptedSet(o, clk)
	ctx := context.Background()

	for i, want := range []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 24 * time.Hour, 24 * time.Hour} {
		set.selfTestDue(ctx)
		st := set.status()[0]
		if st.State != OraclePending {
			t.Fatalf("attempt %d: query error must leave oracle pending, got %q (%s)", i+1, st.State, st.SelfTestDetail)
		}
		if st.SelfTestRetries != i+1 || !st.NextSelfTest.Equal(clk.now().Add(want)) {
			t.Fatalf("attempt %d: retries=%d next=%v, want retries=%d next=+%v", i+1, st.SelfTestRetries, st.NextSelfTest, i+1, want)
		}
		if !strings.Contains(st.SelfTestDetail, "query error") || !strings.Contains(st.SelfTestDetail, fmt.Sprintf("retry %d", i+1)) {
			t.Fatalf("attempt %d: detail %q", i+1, st.SelfTestDetail)
		}
		// Not due yet: nothing runs.
		before := set.states[0].queries.Load()
		clk.add(want - time.Second)
		set.selfTestDue(ctx)
		if set.states[0].queries.Load() != before {
			t.Fatalf("attempt %d: self-test ran before its backoff elapsed", i+1)
		}
		clk.add(time.Second)
	}
	if r := set.check(ctx, "anything.org"); len(r) != 0 {
		t.Fatalf("pending oracle was queried: %v", r)
	}

	o.mode.Store("ok")
	set.selfTestDue(ctx)
	if st := set.status()[0]; st.State != OracleOK || st.SelfTestRetries != 0 || !st.NextSelfTest.Equal(clk.now().Add(24*time.Hour)) {
		t.Fatalf("recovered self-test: %+v", st)
	}

	o.mode.Store("mismatch")
	clk.add(24 * time.Hour)
	set.selfTestDue(ctx)
	if st := set.status()[0]; st.State != OracleFailed || st.SelfTestRetries != 0 || !strings.Contains(st.SelfTestDetail, "NOT classified blocked") {
		t.Fatalf("classification mismatch must fail: %+v", st)
	}
	if d := set.nextSelfTestIn(); d != 24*time.Hour {
		t.Fatalf("failed oracle retest in %v, want the normal interval", d)
	}
}

// A chatty or DGA-flooding name must not occupy more than one queue slot
// (starving distinct names); a freshly cached name is not queued at all.
func TestOracleEnqueueDedupesPendingAndCached(t *testing.T) {
	set, _ := testOracleSet(t, "", nil)
	set.selfTest(context.Background())
	set.queue = make(chan string, 3)
	for i := 0; i < 50; i++ {
		set.enqueue("chatty.bad-site.net")
	}
	set.enqueue("distinct-a.org")
	set.enqueue("distinct-b.org")
	if got := len(set.queue); got != 3 || set.dropped.Load() != 0 {
		t.Fatalf("queue len=%d dropped=%d; want 3 distinct names, 0 dropped", got, set.dropped.Load())
	}
	set.enqueue("overflow.org") // genuinely full → dropped, and not left pending
	if set.dropped.Load() != 1 {
		t.Fatalf("dropped=%d want 1", set.dropped.Load())
	}
	set.pendingMu.Lock()
	_, leaked := set.pending["overflow.org"]
	n := len(set.pending)
	set.pendingMu.Unlock()
	if leaked || n != 3 {
		t.Fatalf("pending set leaked overflow (leaked=%v size=%d)", leaked, n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { set.worker(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		set.pendingMu.Lock()
		n = len(set.pending)
		set.pendingMu.Unlock()
		if n == 0 && len(set.queue) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if n != 0 {
		t.Fatalf("worker did not release pending names: %d", n)
	}
	// Now cached by both oracles: re-observing it must not use a slot.
	set.enqueue("chatty.bad-site.net")
	if len(set.queue) != 0 {
		t.Fatal("freshly cached name was re-queued")
	}
}

// The DBL oracle resolves <name>.<key>.dbl.dq.spamhaus.net through the host
// resolver; DNS telemetry then shows that name. Re-observing it would send
// the DQS key to every other oracle (and recurse into DBL).
func TestObserveResolvedSkipsDQSSelfLookups(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]string, error) {
		if strings.HasPrefix(host, "dbltest.com.") {
			return []string{"127.0.1.2"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	s, err := New(Config{CacheDir: t.TempDir(), Logger: quietLog(), Oracles: OracleConfig{
		Enabled: true, SpamhausDQSKey: "Abc123SecretKey", DBLLookup: lookup, GlobalQPS: 100, PerOracleQPS: 100, QueueSize: 16}})
	if err != nil {
		t.Fatal(err)
	}
	s.oracles.selfTest(context.Background())
	if st := s.oracles.status()[0]; st.State != OracleOK {
		t.Fatalf("dbl self-test: %+v", st)
	}
	for _, n := range []string{
		"evil-site.org.abc123secretkey.dbl.dq.spamhaus.net",
		"x.dq.spamhaus.net",
		"dq.spamhaus.net",
		"evil-site.org.abc123secretkey.dbl.mirror.example.net", // key label, any zone
	} {
		s.ObserveResolved(n)
	}
	if got := len(s.oracles.queue); got != 0 {
		t.Fatalf("DQS self-lookups queued for oracles: %d", got)
	}
	s.ObserveResolved("evil-site.org")
	if got := len(s.oracles.queue); got != 1 {
		t.Fatalf("ordinary resolved name not queued: %d", got)
	}
}

// The abuse.ch Auth-Key header must not follow a redirect to another host,
// but is kept for a same-host redirect.
func TestFeedFetchDropsAuthKeyOnCrossHostRedirect(t *testing.T) {
	var foreignKey, sameKey atomic.Value
	foreignKey.Store("")
	sameKey.Store("")
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignKey.Store(r.Header.Get("Auth-Key"))
		_, _ = w.Write([]byte("evil.example-c2.net\n"))
	}))
	defer foreign.Close()
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, foreign.URL+"/list.txt", http.StatusFound)
		case "/same":
			http.Redirect(w, r, origin.URL+"/final", http.StatusFound)
		case "/final":
			sameKey.Store(r.Header.Get("Auth-Key"))
			_, _ = w.Write([]byte("evil.example-c2.net\n"))
		}
	}))
	defer origin.Close()
	// 127.0.0.1 vs localhost would share a host string; the two httptest
	// servers differ by port, which is part of the compared host.
	for _, tc := range []struct{ path, want string }{{"/cross", ""}, {"/same", "SECRETKEY"}} {
		s, err := New(Config{CacheDir: t.TempDir(), Logger: quietLog(), HTTPClient: &http.Client{Timeout: 5 * time.Second},
			AbuseCHAuthKey: "SECRETKEY", FeedURLs: map[string]string{"urlhaus_hostfile": origin.URL + tc.path}})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range s.store.feeds {
			if f.spec.Name == "urlhaus_hostfile" {
				if err := s.store.fetch(context.Background(), f); err != nil {
					t.Fatalf("%s: %v", tc.path, err)
				}
			}
		}
	}
	if k := foreignKey.Load().(string); k != "" {
		t.Fatalf("Auth-Key forwarded to a different host: %q", k)
	}
	if k := sameKey.Load().(string); k != "SECRETKEY" {
		t.Fatalf("same-host redirect lost Auth-Key: %q", k)
	}
	// The caller's own redirect policy still runs.
	stop := errors.New("no redirects")
	c := withCredentialRedirectPolicy(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return stop }})
	if _, err := c.Get(origin.URL + "/same"); !errors.Is(err, stop) {
		t.Fatalf("caller CheckRedirect not honoured: %v", err)
	}
}
