package domainrep

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fixtureServer serves testdata/<file> at /<feed name>.
type fixtureServer struct {
	*httptest.Server
	mu       sync.Mutex
	files    map[string]string // path -> fixture file
	fail     atomic.Bool
	hits     atomic.Int64
	notMod   atomic.Bool
	authSeen atomic.Value
}

func newFixtureServer(t *testing.T, files map[string]string) *fixtureServer {
	fs := &fixtureServer{files: files}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.hits.Add(1)
		if k := r.Header.Get("Auth-Key"); k != "" {
			fs.authSeen.Store(k)
		}
		if fs.fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if fs.notMod.Load() && r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fs.mu.Lock()
		name, ok := fs.files[r.URL.Path]
		fs.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(b)
	}))
	t.Cleanup(fs.Close)
	return fs
}

var allFixtures = map[string]string{
	"spamhaus_drop_v4":   "drop_v4.json",
	"spamhaus_drop_v6":   "drop_v6.json",
	"spamhaus_asndrop":   "asndrop.json",
	"abusech_feodo":      "feodo.txt",
	"abusech_sslbl_ja3":  "sslbl_ja3.csv",
	"abusech_sslbl_cert": "sslbl_cert.csv",
	"phishing_database":  "phishing.txt",
	"tor_exits":          "tor_exits.txt",
	"firehol_level1":     "firehol_level1.netset",
	"hagezi_tif":         "tif.txt",
	"hagezi_nrd7":        "nrd7.txt",
	"hagezi_dga7":        "dga7.txt",
}

func newTestService(t *testing.T, fs *fixtureServer, mod func(*Config)) *Service {
	t.Helper()
	urls := map[string]string{}
	files := map[string]string{}
	for feed, file := range allFixtures {
		urls[feed] = fs.URL + "/" + feed
		files["/"+feed] = file
	}
	fs.mu.Lock()
	fs.files = files
	fs.mu.Unlock()
	cfg := Config{CacheDir: t.TempDir(), FeedURLs: urls, Logger: quietLog(), HTTPClient: fs.Client()}
	if mod != nil {
		mod(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func feedStatus(s *Service, name string) FeedStatus {
	for _, f := range s.Status().Feeds {
		if f.Name == name {
			return f
		}
	}
	return FeedStatus{}
}

func TestFeedsFetchParseAndMatch(t *testing.T) {
	fs := newFixtureServer(t, nil)
	s := newTestService(t, fs, nil)
	s.store.refreshDue(context.Background())

	for name := range allFixtures {
		st := feedStatus(s, name)
		if !st.Enabled || !st.Loaded || st.LastError != "" {
			t.Errorf("%s: enabled=%v loaded=%v err=%q", name, st.Enabled, st.Loaded, st.LastError)
		}
	}
	cases := []struct {
		q        string
		list     string
		strength string
	}{
		{"1.10.16.5", "spamhaus_drop_v4", "strong"},
		{"2001:678:254::1", "spamhaus_drop_v6", "strong"},
		{"50.16.16.211", "abusech_feodo", "strong"},
		{"185.220.101.1", "tor_exits", "weak"},
		{"2.57.122.9", "firehol_level1", "strong"},
		{"evil-c2.example-bad.com", "hagezi_tif", "strong"},
		{"deep.sub.evil-c2.example-bad.com", "hagezi_tif", "strong"}, // wildcard
		{"login-secure.weebly.com", "phishing_database", "strong"},
		{"freshbrandshop.com", "hagezi_nrd7", "weak"},
		{"kqwzrtplm.ru", "hagezi_dga7", "moderate"},
		{"xjw9qkz2v.com", "hagezi_nrd7", "moderate"}, // DGA score + NRD
	}
	for _, c := range cases {
		v := s.Lookup(c.q)
		found := false
		for _, l := range v.Lists {
			if l == c.list {
				found = true
			}
		}
		if !found || v.Strength != c.strength {
			t.Errorf("%s: lists=%v strength=%s reasons=%v; want %s/%s", c.q, v.Lists, v.Strength, v.Reasons, c.list, c.strength)
		}
	}
	// Exact-only list: subdomains of a phishing host do not match.
	if v := s.Lookup("x.login-secure.weebly.com"); len(v.Lists) != 0 {
		t.Errorf("phishing list must be exact-match, got %v", v.Lists)
	}
	// FireHOL bogons are never matched.
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "127.0.0.1", "0.1.2.3", "239.1.1.1"} {
		if v := s.Lookup(ip); len(v.Lists) != 0 {
			t.Errorf("%s must not match (non-public), got %v", ip, v.Lists)
		}
	}
	if v := s.Lookup("google.com"); v.Strength != "none" || len(v.Lists) != 0 {
		t.Errorf("google.com: %+v", v)
	}
	if got := s.LookupASN(2601); len(got) != 1 || got[0] != "spamhaus_asndrop" {
		t.Errorf("ASN lookup: %v", got)
	}
	if got := s.tokenHit(CatJA3, "B386946A5A44D1DDCC843BC75336DFCE"); len(got) != 1 {
		t.Errorf("ja3 lookup: %v", got)
	}
	if got := s.tokenHit(CatCertSHA1, "4a8b95cc5144c38487a37d4b2ffda383f827319c"); len(got) != 1 {
		t.Errorf("cert lookup: %v", got)
	}
}

func TestFeedLastGoodKeptOnFailureAndCacheReload(t *testing.T) {
	fs := newFixtureServer(t, nil)
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	dir := t.TempDir()
	s := newTestService(t, fs, func(c *Config) { c.CacheDir = dir; c.Now = clock; c.RefreshInterval = time.Hour })
	s.store.refreshDue(context.Background())
	if v := s.Lookup("50.16.16.211"); v.Strength != "strong" {
		t.Fatalf("initial load failed: %+v", v)
	}
	// Upstream breaks; refresh fails; old data stays.
	fs.fail.Store(true)
	now = now.Add(2 * time.Hour)
	s.store.refreshDue(context.Background())
	st := feedStatus(s, "abusech_feodo")
	if st.LastError == "" || !st.Loaded {
		t.Fatalf("want error + still loaded, got %+v", st)
	}
	if v := s.Lookup("50.16.16.211"); v.Strength != "strong" {
		t.Fatalf("last-good lost after failed refresh")
	}
	// Retry backoff: an immediate second tick does not hammer upstream.
	hits := fs.hits.Load()
	s.store.refreshDue(context.Background())
	if fs.hits.Load() != hits {
		t.Errorf("refresh retried inside backoff window")
	}
	// Staleness after 3 intervals.
	now = now.Add(4 * time.Hour)
	if !feedStatus(s, "abusech_feodo").Stale {
		t.Errorf("feed should be stale")
	}
	// A fresh process with the network down restores from disk cache.
	s2 := newTestService(t, fs, func(c *Config) { c.CacheDir = dir; c.Now = clock })
	s2.store.loadCache()
	if v := s2.Lookup("evil-c2.example-bad.com"); v.Strength != "strong" {
		t.Fatalf("cache reload failed: %+v", v)
	}
}

func TestFeedNotModifiedAndOversize(t *testing.T) {
	fs := newFixtureServer(t, nil)
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	s := newTestService(t, fs, func(c *Config) { c.Now = func() time.Time { return now }; c.RefreshInterval = time.Hour })
	s.store.refreshDue(context.Background())
	fs.notMod.Store(true)
	now = now.Add(5 * time.Hour)
	s.store.refreshDue(context.Background())
	st := feedStatus(s, "hagezi_tif")
	if st.LastError != "" || !st.FetchedAt.Equal(now) || !st.Loaded {
		t.Fatalf("304 handling: %+v", st)
	}

	// Oversize body is rejected, nothing is swapped in.
	big := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("1.2.3.4\n"), (defaultMaxBytes/8)+10))
	}))
	defer srv.Close()
	s2, err := New(Config{CacheDir: big, Logger: quietLog(), HTTPClient: srv.Client(), FeedURLs: map[string]string{"abusech_feodo": srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	var f *feed
	for _, x := range s2.store.feeds {
		if x.spec.Name == "abusech_feodo" {
			f = x
		}
	}
	if err := s2.store.fetch(context.Background(), f); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("want oversize error, got %v", err)
	}
	if f.data.Load() != nil {
		t.Fatal("oversize feed was loaded")
	}
}

func TestFeedSelectionAndKeyGating(t *testing.T) {
	if _, err := New(Config{CacheDir: t.TempDir(), DisabledFeeds: []string{"nope"}}); err == nil {
		t.Fatal("unknown feed accepted")
	}
	s, err := New(Config{CacheDir: t.TempDir(), Logger: quietLog(), DisabledFeeds: []string{"hagezi_nrd7"}, EnabledFeeds: []string{"hagezi_dga14"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"hagezi_nrd7": false, "hagezi_dga14": true, "urlhaus_hostfile": false, "threatfox_hostfile": false,
		"rank_top": false, "abusech_sslbl_ip": false, "hagezi_tif": true, "spamhaus_drop_v4": true}
	for n, on := range want {
		if st := feedStatus(s, n); st.Enabled != on {
			t.Errorf("%s enabled=%v want %v (%s)", n, st.Enabled, on, st.OffReason)
		}
	}
	if st := feedStatus(s, "urlhaus_hostfile"); !strings.Contains(st.OffReason, "auth key") {
		t.Errorf("urlhaus off reason: %q", st.OffReason)
	}
	// With a key, key-gated feeds turn on, the key is substituted into
	// the URL, sent as Auth-Key, and never shown in status.
	fs := newFixtureServer(t, map[string]string{"/v2/files/exports/SECRETKEY/hostfile.txt": "tif.txt"})
	s, err = New(Config{CacheDir: t.TempDir(), Logger: quietLog(), HTTPClient: fs.Client(), AbuseCHAuthKey: "SECRETKEY",
		FeedURLs: map[string]string{"urlhaus_hostfile": fs.URL + "/v2/files/exports/{auth_key}/hostfile.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	st := feedStatus(s, "urlhaus_hostfile")
	if !st.Enabled || strings.Contains(st.URL, "SECRETKEY") {
		t.Fatalf("keyed feed: %+v", st)
	}
	for _, f := range s.store.feeds {
		if f.spec.Name == "urlhaus_hostfile" {
			if err := s.store.fetch(context.Background(), f); err != nil {
				t.Fatal(err)
			}
		}
	}
	if fs.authSeen.Load() != "SECRETKEY" {
		t.Errorf("Auth-Key header not sent")
	}
}

func TestRankDamper(t *testing.T) {
	// Build a tiny Tranco-style zip.
	dir := t.TempDir()
	zpath := filepath.Join(dir, "top.zip")
	writeZip(t, zpath, "top-1m.csv", "1,google.com\n2,cloudflare.com\n3,www.wikipedia.org\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, _ := os.ReadFile(zpath)
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	s, err := New(Config{CacheDir: dir, Logger: quietLog(), HTTPClient: srv.Client(), RankListURL: srv.URL + "/top.zip",
		DisabledFeeds: catalogNamesExcept("rank_top")})
	if err != nil {
		t.Fatal(err)
	}
	s.store.refreshDue(context.Background())
	if v := s.Lookup("maps.google.com"); !v.Ranked || !v.RankLoaded {
		t.Errorf("google ranked: %+v", v)
	}
	if v := s.Lookup("en.wikipedia.org"); !v.Ranked {
		t.Errorf("wikipedia ranked (registrable of www.wikipedia.org): %+v", v)
	}
	// With a rank list loaded, an unranked random-looking name is moderate.
	if v := s.Lookup("xjw9qkz2v.com"); v.Ranked || v.Strength != "moderate" {
		t.Errorf("unranked DGA: %+v", v)
	}
}

func catalogNamesExcept(keep string) []string {
	var out []string
	for _, s := range Catalog() {
		if s.Name != keep {
			out = append(out, s.Name)
		}
	}
	return out
}

func TestStrengthRules(t *testing.T) {
	mk := func(cats []string, dga float64, oracles int) Verdict {
		v := Verdict{cats: map[string]bool{}, DGAScore: dga}
		for _, c := range cats {
			v.cats[c] = true
		}
		for i := 0; i < oracles; i++ {
			v.Oracle = append(v.Oracle, OracleResult{Oracle: "o" + string(rune('a'+i)), Blocked: true})
		}
		v.finish()
		return v
	}
	cases := []struct {
		name string
		v    Verdict
		want string
	}{
		{"nothing", mk(nil, 0.1, 0), "none"},
		{"dga alone never raises", mk(nil, 0.95, 0), "weak"},
		{"nrd alone", mk([]string{CatNRD}, 0.1, 0), "weak"},
		{"dga+nrd", mk([]string{CatNRD}, 0.9, 0), "moderate"},
		{"one oracle", mk(nil, 0, 1), "moderate"},
		{"two oracles agree", mk(nil, 0, 2), "strong"},
		{"threat list", mk([]string{CatThreat}, 0, 0), "strong"},
		{"tor", mk([]string{CatTor}, 0, 0), "weak"},
	}
	for _, c := range cases {
		if c.v.Strength != c.want {
			t.Errorf("%s: got %s (%v)", c.name, c.v.Strength, c.v.Reasons)
		}
	}
}

func TestEnrichEvent(t *testing.T) {
	fs := newFixtureServer(t, nil)
	s := newTestService(t, fs, func(c *Config) {
		c.Oracles = OracleConfig{Enabled: true, Quad9: true, QueueSize: 8}
	})
	s.store.refreshDue(context.Background())

	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Tags["outbound"] = "true"
	ev.Tags["dst_ip"] = "50.16.16.211"
	s.EnrichEvent(&ev)
	if ev.Tags["bad_ip_match"] != "true" || ev.Tags["bad_ip_lists"] != "abusech_feodo" {
		t.Errorf("bad ip tags: %v", ev.Tags)
	}

	ev = model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Tags["dst_ip"] = "185.220.101.2"
	s.EnrichEvent(&ev)
	if ev.Tags["tor_node"] != "true" || ev.Tags["bad_ip_match"] != "" {
		t.Errorf("tor tags: %v", ev.Tags)
	}

	ev = model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Tags["dst_ip"] = "10.0.0.5" // in firehol bogons
	s.EnrichEvent(&ev)
	if ev.Tags["bad_ip_match"] != "" {
		t.Errorf("private IP flagged: %v", ev.Tags)
	}

	// SNI is looked up offline but never queued for the oracles.
	ev = model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Tags["sni"] = "a.evil-c2.example-bad.com"
	s.EnrichEvent(&ev)
	if ev.Tags["domain_rep_strength"] != "strong" || ev.Tags["domain_rep_lists"] != "hagezi_tif" {
		t.Errorf("sni tags: %v", ev.Tags)
	}
	if n := len(s.oracles.queue); n != 0 {
		t.Errorf("SNI must not be sent to oracles, queue=%d", n)
	}

	// A resolved name is queued; infra / local names are not.
	ev = model.NewEvent("netids", model.SeverityInfo)
	ev.Tags["dns_qname"] = "kqwzrtplm.ru"
	s.EnrichEvent(&ev)
	for _, n := range []string{"d1234abcd.cloudfront.net", "printer.local", "10.0.0.1"} {
		s.ObserveResolved(n)
	}
	if n := len(s.oracles.queue); n != 1 {
		t.Errorf("queue=%d want 1", n)
	}
	if ev.Tags["domain_rep_strength"] != "moderate" || ev.Tags["domain_rep_dga_score"] == "" {
		t.Errorf("dns tags: %v", ev.Tags)
	}

	// Clean events get no domain_rep tags.
	ev = model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Tags["sni"] = "github.com"
	ev.Tags["dst_ip"] = "140.82.112.3"
	s.EnrichEvent(&ev)
	for k := range ev.Tags {
		if strings.HasPrefix(k, "domain_rep") || k == "bad_ip_match" {
			t.Errorf("clean event tagged %s", k)
		}
	}

	ev = model.NewEvent("netids", model.SeverityInfo)
	ev.Tags["ja3"] = "8991a387e4cc841740f25d6f5139f92d"
	s.EnrichEvent(&ev)
	if ev.Tags["ja3_bad"] != "true" {
		t.Errorf("ja3 tag: %v", ev.Tags)
	}

	// Nil safety.
	var nilSvc *Service
	nilSvc.EnrichEvent(&ev)
	nilSvc.ObserveResolved("x.com")
	_ = nilSvc.Status()
	_ = nilSvc.Lookup("x.com")
}

func TestNames(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM.": "www.example.com",
		"münchen.de":       "xn--mnchen-3ya.de",
		"example.com:443":  "example.com",
		"1.2.3.4":          "",
		"localhost":        "",
		"bad_char!.com":    "",
		"":                 "",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q)=%q want %q", in, got, want)
		}
	}
	if e, l := Registrable("a.b.example.co.uk"); e != "example.co.uk" || l != "example" {
		t.Errorf("registrable: %s %s", e, l)
	}
	got := suffixCandidates("a.b.example.co.uk")
	want := []string{"a.b.example.co.uk", "b.example.co.uk", "example.co.uk"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("suffixCandidates=%v", got)
	}
	if isPublicAddr(netip.MustParseAddr("100.64.1.1")) || !isPublicAddr(netip.MustParseAddr("8.8.8.8")) {
		t.Error("isPublicAddr")
	}
}

func TestIPSetMerge(t *testing.T) {
	var rs []ipRange
	for _, p := range []string{"1.0.0.0/24", "1.0.1.0/24", "1.0.0.128/25", "5.5.5.5/32", "2001:db8::/32"} {
		rs = append(rs, prefixRange(netip.MustParsePrefix(p)))
	}
	s := newIPSet(rs)
	if s.len() != 3 {
		t.Errorf("merged ranges=%d want 3", s.len())
	}
	for ip, want := range map[string]bool{"1.0.0.1": true, "1.0.1.255": true, "1.0.2.0": false, "5.5.5.5": true, "5.5.5.6": false, "2001:db8::1": true, "2001:db9::": false, "::ffff:1.0.0.5": true} {
		if got := s.has(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}
