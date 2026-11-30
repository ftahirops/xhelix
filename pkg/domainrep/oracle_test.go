package domainrep

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func writeZip(t *testing.T, path, name, content string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, content)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// fakeAnswer describes how a fake resolver answers one name.
type fakeAnswer struct {
	rcode dnsmessage.RCode
	addrs []string
	soa   bool
	ede   int // 0 = none
}

// fakeDoH is an RFC 8484 server answering from a table; unknown names
// get NXDOMAIN with SOA (a genuine non-existent name).
func fakeDoH(t *testing.T, table map[string]fakeAnswer, queries *atomic.Int64) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if queries != nil {
			queries.Add(1)
		}
		if r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad ct", 415)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var p dnsmessage.Parser
		h, err := p.Start(body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		q, err := p.Question()
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		name := strings.TrimSuffix(q.Name.String(), ".")
		a, ok := table[name]
		if !ok {
			a = fakeAnswer{rcode: dnsmessage.RCodeNameError, soa: true}
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: a.rcode})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		for _, ip := range a.addrs {
			var v4 [4]byte
			copy(v4[:], net.ParseIP(ip).To4())
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: v4})
		}
		_ = b.StartAuthorities()
		if a.soa {
			zone := dnsmessage.MustNewName("example.")
			_ = b.SOAResource(dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.SOAResource{NS: zone, MBox: zone, Serial: 1, Refresh: 1, Retry: 1, Expire: 1, MinTTL: 1})
		}
		_ = b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		_ = rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		var opt dnsmessage.OPTResource
		if a.ede != 0 {
			opt.Options = []dnsmessage.Option{{Code: 15, Data: []byte{0, byte(a.ede)}}}
		}
		_ = b.OPTResource(rh, opt)
		msg, err := b.Finish()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(msg)
	}))
	t.Cleanup(srv.Close)
	return srv
}

var resolves = fakeAnswer{rcode: dnsmessage.RCodeSuccess, addrs: []string{"104.18.4.35"}}

func ep(s *httptest.Server) Endpoint { return Endpoint{URL: s.URL + "/dns-query"} }

// testOracleSet builds Quad9 + Cloudflare oracles against fakes that
// mimic the vendor behaviour verified live on 2026-11-29.
func testOracleSet(t *testing.T, extraBlocked string, q9q *atomic.Int64) (*oracleSet, OracleConfig) {
	q9f := map[string]fakeAnswer{
		"isitblocked.org": {rcode: dnsmessage.RCodeNameError, ede: 17}, // block: NXDOMAIN, no SOA, EDE 17
		"example.com":     resolves,
		"c2.bad-site.net": {rcode: dnsmessage.RCodeNameError, ede: 17},
		"benign.org":      resolves,
	}
	unf := map[string]fakeAnswer{
		"isitblocked.org": resolves, "example.com": resolves, "c2.bad-site.net": resolves, "benign.org": resolves,
		"malware.testcategory.com": resolves,
	}
	cff := map[string]fakeAnswer{
		"malware.testcategory.com": {rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}, ede: 16},
		"example.com":              resolves,
		"c2.bad-site.net":          {rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}, ede: 16},
		"benign.org":               resolves,
	}
	if extraBlocked != "" {
		cff[extraBlocked] = fakeAnswer{rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}, ede: 16}
	}
	cfg := OracleConfig{Enabled: true, Quad9: true, Cloudflare: true, GlobalQPS: 1000, PerOracleQPS: 1000, Timeout: 2 * time.Second,
		Quad9FilteredEP: ep(fakeDoH(t, q9f, q9q)), Quad9UnfilteredEP: ep(fakeDoH(t, unf, nil)),
		CloudflareFilteredEP: ep(fakeDoH(t, cff, nil)), CloudflareUnfilteredEP: ep(fakeDoH(t, unf, nil))}
	return buildOracles(cfg, quietLog(), time.Now), cfg
}

func TestClassifiers(t *testing.T) {
	nx := func(soa bool, ede int) dnsAnswer {
		return dnsAnswer{RCode: dnsmessage.RCodeNameError, HasSOA: soa, EDE: ede}
	}
	ok := dnsAnswer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}, EDE: -1}
	sink := dnsAnswer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("0.0.0.0")}, EDE: 16}
	if b, sig := classifyQuad9(nx(false, 17), ok); !b || sig != "nxdomain_no_soa+ede17" {
		t.Errorf("quad9 block: %v %s", b, sig)
	}
	if b, _ := classifyQuad9(nx(true, -1), nx(true, -1)); b {
		t.Error("genuine NXDOMAIN classified blocked")
	}
	if b, _ := classifyQuad9(nx(false, 17), nx(true, -1)); b {
		t.Error("blocked only if the unfiltered sibling resolves")
	}
	if b, _ := classifyQuad9(ok, ok); b {
		t.Error("normal answer classified blocked")
	}
	if b, sig := classifyCloudflare(sink, ok); !b || sig != "sinkhole_0.0.0.0+ede16" {
		t.Errorf("cloudflare block: %v %s", b, sig)
	}
	if b, _ := classifyCloudflare(sink, sink); b {
		t.Error("cloudflare: sinkhole on both sides is not a filter difference")
	}
	if b, _ := classifyNextDNS(sink, ok); !b {
		t.Error("nextdns sinkhole")
	}
	if b, _ := classifyNextDNS(nx(true, -1), ok); b {
		t.Error("nextdns NXDOMAIN with SOA is not a block")
	}
}

func TestOracleSelfTestAndAgreement(t *testing.T) {
	var q9q atomic.Int64
	set, _ := testOracleSet(t, "", &q9q)
	ctx := context.Background()
	// Before self-test nothing is queried.
	if r := set.check(ctx, "c2.bad-site.net"); len(r) != 0 {
		t.Fatalf("pending oracles were queried: %v", r)
	}
	set.selfTest(ctx)
	for _, st := range set.status() {
		if st.State != OracleOK {
			t.Fatalf("%s self-test: %s %s", st.Name, st.State, st.SelfTestDetail)
		}
	}
	res := set.check(ctx, "c2.bad-site.net")
	v := Verdict{Oracle: res}
	v.finish()
	if v.Strength != "strong" || len(res) != 2 {
		t.Fatalf("two agreeing oracles: %+v", v)
	}
	res = set.check(ctx, "benign.org")
	for _, r := range res {
		if r.Blocked {
			t.Fatalf("benign blocked: %+v", r)
		}
	}
	// Cached: no new network query for the same name within TTL.
	before := q9q.Load()
	res = set.check(ctx, "c2.bad-site.net")
	if q9q.Load() != before || !res[0].Cached {
		t.Errorf("cache miss on repeat query")
	}
	if c := set.cached("c2.bad-site.net"); len(c) != 2 {
		t.Errorf("cached() = %v", c)
	}
	// Non-existent name: genuine NXDOMAIN+SOA on Quad9 → not blocked.
	for _, r := range set.check(ctx, "does-not-exist.example-zone.org") {
		if r.Blocked {
			t.Errorf("non-existent name blocked by %s", r.Oracle)
		}
	}
}

func TestOracleSelfTestFailureDisables(t *testing.T) {
	// Cloudflare fake that blocks nothing: self-test must fail and the
	// oracle must not be consulted afterwards.
	unf := map[string]fakeAnswer{"malware.testcategory.com": resolves, "example.com": resolves, "x.org": resolves}
	cff := map[string]fakeAnswer{"malware.testcategory.com": resolves, "example.com": resolves, "x.org": {rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}}}
	set := buildOracles(OracleConfig{Enabled: true, Cloudflare: true, GlobalQPS: 100, PerOracleQPS: 100, Timeout: time.Second,
		CloudflareFilteredEP: ep(fakeDoH(t, cff, nil)), CloudflareUnfilteredEP: ep(fakeDoH(t, unf, nil))}, quietLog(), time.Now)
	set.selfTest(context.Background())
	st := set.status()[0]
	if st.State != OracleFailed || !strings.Contains(st.SelfTestDetail, "NOT classified blocked") {
		t.Fatalf("want failed self-test, got %+v", st)
	}
	if r := set.check(context.Background(), "x.org"); len(r) != 0 {
		t.Fatalf("failed oracle still queried: %v", r)
	}
	// Unreachable resolver: inconclusive, so pending (not queried, retried
	// on backoff) rather than failed.
	dead := buildOracles(OracleConfig{Enabled: true, Quad9: true, Timeout: 200 * time.Millisecond,
		Quad9FilteredEP: Endpoint{URL: "http://127.0.0.1:1/dns-query"}, Quad9UnfilteredEP: Endpoint{URL: "http://127.0.0.1:1/dns-query"}}, quietLog(), time.Now)
	dead.selfTest(context.Background())
	if st := dead.status()[0]; st.State != OraclePending || st.SelfTestRetries != 1 {
		t.Fatalf("unreachable oracle: want pending with a retry scheduled, got %+v", st)
	}
	if r := dead.check(context.Background(), "x.org"); len(r) != 0 {
		t.Fatalf("pending oracle queried: %v", r)
	}
}

func TestOracleQueueAndWorker(t *testing.T) {
	set, _ := testOracleSet(t, "", nil)
	set.selfTest(context.Background())
	set.queue = make(chan string, 1)
	set.enqueue("c2.bad-site.net")
	set.enqueue("benign.org") // full → dropped
	if set.dropped.Load() != 1 {
		t.Fatalf("dropped=%d", set.dropped.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { set.worker(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(set.cached("c2.bad-site.net")) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if len(set.cached("c2.bad-site.net")) != 2 {
		t.Fatal("worker did not populate cache")
	}
}

func TestRateLimiter(t *testing.T) {
	b := newBucket(20, 1)
	start := time.Now()
	for i := 0; i < 4; i++ {
		if err := b.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// 1 burst token + 3 more at 20/s ≈ 150ms.
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Errorf("rate limiter too permissive: %v", el)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := newBucket(0.001, 1)
	_ = slow.wait(context.Background())
	if err := slow.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("want canceled, got %v", err)
	}
}

func TestNextDNSOracleWithReason(t *testing.T) {
	nd := map[string]fakeAnswer{
		"malware.testcategory.com": {rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}},
		"example.com":              resolves,
		"tracker.bad.org":          {rcode: dnsmessage.RCodeSuccess, addrs: []string{"0.0.0.0"}},
	}
	unf := map[string]fakeAnswer{"malware.testcategory.com": resolves, "example.com": resolves, "tracker.bad.org": resolves}
	ndSrv := fakeDoH(t, nd, nil)
	var gotKey atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("X-Api-Key"))
		if !strings.HasPrefix(r.URL.Path, "/profiles/abc123/logs") || r.URL.Query().Get("search") == "" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"domain":"`+r.URL.Query().Get("search")+`","status":"blocked","reasons":[{"id":"blocklist:nextdns-recommended","name":"NextDNS Ads & Trackers Blocklist"}]}]}`)
	}))
	defer api.Close()
	// The fake DoH ignores the path, so the profile suffix is harmless.
	set := buildOracles(OracleConfig{Enabled: true, NextDNSProfile: "abc123", NextDNSAPIKey: "k", GlobalQPS: 100, PerOracleQPS: 100,
		NextDNSBaseURL: ndSrv.URL, NextDNSAPIBaseURL: api.URL, Quad9UnfilteredEP: ep(fakeDoH(t, unf, nil))}, quietLog(), time.Now)
	set.selfTest(context.Background())
	if st := set.status()[0]; st.State != OracleOK {
		t.Fatalf("nextdns self-test: %+v", st)
	}
	r := set.check(context.Background(), "tracker.bad.org")
	if len(r) != 1 || !r[0].Blocked || r[0].Reason != "NextDNS Ads & Trackers Blocklist" {
		t.Fatalf("nextdns result: %+v", r)
	}
	if gotKey.Load() != "k" {
		t.Error("api key header missing")
	}
}

func TestDBLOracle(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]string, error) {
		switch {
		case strings.HasPrefix(host, "dbltest.com."):
			return []string{"127.0.1.2"}, nil
		case strings.HasPrefix(host, "phish.example-bad.net."):
			return []string{"127.0.1.4"}, nil
		case strings.HasPrefix(host, "ratelimited.net."):
			return []string{"127.255.255.255"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	set := buildOracles(OracleConfig{Enabled: true, SpamhausDQSKey: "KEY", DBLLookup: lookup, GlobalQPS: 100, PerOracleQPS: 100}, quietLog(), time.Now)
	set.selfTest(context.Background())
	if st := set.status()[0]; st.State != OracleOK {
		t.Fatalf("dbl self-test: %+v", st)
	}
	r := set.check(context.Background(), "phish.example-bad.net")
	if !r[0].Blocked || r[0].Reason != "phish" {
		t.Errorf("dbl phish: %+v", r)
	}
	r = set.check(context.Background(), "ratelimited.net")
	if r[0].Blocked || r[0].Error == "" {
		t.Errorf("dbl error code must be an error, not a block: %+v", r)
	}
}

func TestServiceStartIsNonBlockingAndCheck(t *testing.T) {
	_, cfg := testOracleSet(t, "", nil)
	fs := newFixtureServer(t, nil)
	s := newTestService(t, fs, func(c *Config) { c.Oracles = cfg })
	start := time.Now()
	s.Start(context.Background())
	if time.Since(start) > 200*time.Millisecond {
		t.Errorf("Start blocked for %v", time.Since(start))
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := s.Status()
		ok := len(st.Oracles) == 2 && st.Oracles[0].State == OracleOK && st.Oracles[1].State == OracleOK && feedStatus(s, "hagezi_tif").Loaded
		if ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	v := s.Check(context.Background(), "c2.bad-site.net", true)
	if v.Strength != "strong" || len(v.Oracle) != 2 {
		t.Fatalf("Check: %+v", v)
	}
	// Infra names are never sent to oracles.
	if v := s.Check(context.Background(), "d1234abcd.cloudfront.net", true); len(v.Oracle) != 0 || !v.Infra {
		t.Errorf("infra: %+v", v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}
