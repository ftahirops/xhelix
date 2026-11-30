package domainrep

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
	"github.com/xhelix/xhelix/pkg/model"
)

// Endpoint is one DoH resolver: URL plus an optional bootstrap IP:port
// that is dialled instead of resolving the URL host.
type Endpoint struct {
	URL       string
	Bootstrap string
}

// Default resolver endpoints. DoH hostnames verified live 2026-11-29
// (dns.quad9.net / dns10.quad9.net answer at 9.9.9.9 / 9.9.9.10;
// security.cloudflare-dns.com / cloudflare-dns.com at 1.1.1.2 / 1.1.1.1).
var (
	Quad9Filtered        = Endpoint{URL: "https://dns.quad9.net/dns-query", Bootstrap: "9.9.9.9:443"}
	Quad9Unfiltered      = Endpoint{URL: "https://dns10.quad9.net/dns-query", Bootstrap: "9.9.9.10:443"}
	CloudflareFiltered   = Endpoint{URL: "https://security.cloudflare-dns.com/dns-query", Bootstrap: "1.1.1.2:443"}
	CloudflareUnfiltered = Endpoint{URL: "https://cloudflare-dns.com/dns-query", Bootstrap: "1.1.1.1:443"}
)

// OracleConfig configures the resolver oracles.
type OracleConfig struct {
	Enabled           bool
	Quad9             bool
	Cloudflare        bool
	NextDNSProfile    string // empty = NextDNS off
	NextDNSAPIKey     string // optional; enables logs-API block reasons
	NextDNSTestDomain string // self-test name your profile blocks
	SpamhausDQSKey    string // empty = DBL off
	CacheTTL          time.Duration
	Timeout           time.Duration
	SelfTestInterval  time.Duration
	GlobalQPS         float64
	PerOracleQPS      float64
	QueueSize         int

	// Endpoint overrides (tests, mirrors). Zero value = defaults above.
	Quad9FilteredEP, Quad9UnfilteredEP           Endpoint
	CloudflareFilteredEP, CloudflareUnfilteredEP Endpoint
	NextDNSBaseURL, NextDNSAPIBaseURL            string
	DBLLookup                                    func(ctx context.Context, host string) ([]string, error)
}

// Config configures a Service.
type Config struct {
	CacheDir        string
	RefreshInterval time.Duration
	EnabledFeeds    []string          // turn on default-off feeds
	DisabledFeeds   []string          // turn off default-on feeds
	FeedURLs        map[string]string // per-feed URL override
	AbuseCHAuthKey  string            // unlocks urlhaus/threatfox; sent as Auth-Key to abuse.ch
	RankListURL     string            // Tranco / Umbrella zip; empty = no popularity damper
	RankTopN        int
	Oracles         OracleConfig
	Logger          *slog.Logger
	HTTPClient      *http.Client
	Now             func() time.Time
}

// Service is the reputation engine. All methods are nil-safe.
type Service struct {
	cfg     Config
	store   *feedStore
	oracles *oracleSet
	log     *slog.Logger
	group   *lifecycle.Group
}

// New validates cfg and builds an unstarted Service. It performs no I/O.
func New(cfg Config) (*Service, error) {
	if cfg.CacheDir == "" {
		return nil, fmt.Errorf("domainrep: cache dir required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 6 * time.Hour
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: 5 * time.Minute, // NRD lists are ~50 MB
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
				TLSHandshakeTimeout:   15 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
		}
	}
	known := map[string]FeedSpec{}
	for _, s := range Catalog() {
		known[s.Name] = s
	}
	for _, list := range [][]string{cfg.EnabledFeeds, cfg.DisabledFeeds} {
		for _, n := range list {
			if _, ok := known[n]; !ok {
				return nil, fmt.Errorf("domainrep: unknown feed %q", n)
			}
		}
	}
	for n := range cfg.FeedURLs {
		if _, ok := known[n]; !ok {
			return nil, fmt.Errorf("domainrep: unknown feed %q in feed_urls", n)
		}
	}
	in := func(list []string, n string) bool {
		for _, x := range list {
			if x == n {
				return true
			}
		}
		return false
	}
	keys := map[string]string{"abusech": cfg.AbuseCHAuthKey}
	st := &feedStore{dir: cfg.CacheDir, client: withCredentialRedirectPolicy(cfg.HTTPClient), log: cfg.Logger, now: cfg.Now,
		opts: parseOpts{rankTopN: cfg.RankTopN}, authKeys: keys}
	for _, spec := range Catalog() {
		f := &feed{spec: spec, url: spec.URL}
		if u := cfg.FeedURLs[spec.Name]; u != "" {
			f.url = u
		}
		if spec.Category == CatRank && cfg.RankListURL != "" {
			f.url = cfg.RankListURL
		}
		f.enabled = (spec.DefaultOn || in(cfg.EnabledFeeds, spec.Name)) && !in(cfg.DisabledFeeds, spec.Name)
		if spec.Category == CatRank {
			f.enabled = cfg.RankListURL != "" && !in(cfg.DisabledFeeds, spec.Name)
			if !f.enabled {
				f.offReason = "rank_list_url not set"
			}
		}
		if !f.enabled && f.offReason == "" {
			f.offReason = "disabled"
			if !spec.DefaultOn {
				f.offReason = "off by default (enable via enabled_feeds)"
			}
		}
		if spec.KeyGated != "" {
			if keys[spec.KeyGated] == "" {
				f.enabled = false
				f.offReason = "needs " + spec.KeyGated + " auth key"
			} else if !in(cfg.DisabledFeeds, spec.Name) {
				f.enabled = true
				f.offReason = ""
			}
		}
		f.url = strings.ReplaceAll(f.url, "{auth_key}", keys["abusech"])
		f.interval = cfg.RefreshInterval
		if spec.MinInterval > f.interval {
			f.interval = spec.MinInterval
		}
		st.feeds = append(st.feeds, f)
	}
	s := &Service{cfg: cfg, store: st, log: cfg.Logger}
	if cfg.Oracles.Enabled {
		s.oracles = buildOracles(cfg.Oracles, cfg.Logger, cfg.Now)
	}
	return s, nil
}

func orEP(e, def Endpoint) Endpoint {
	if e.URL == "" {
		return def
	}
	return e
}

func buildOracles(c OracleConfig, log *slog.Logger, now func() time.Time) *oracleSet {
	if c.CacheTTL <= 0 {
		c.CacheTTL = 24 * time.Hour
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.GlobalQPS <= 0 {
		c.GlobalQPS = 2
	}
	if c.PerOracleQPS <= 0 {
		c.PerOracleQPS = 1
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 1024
	}
	doh := func(e Endpoint) *dohClient { return newDoHClient(e.URL, e.Bootstrap, c.Timeout) }
	var list []oracle
	if c.Quad9 {
		list = append(list, &pairOracle{name: "quad9", filtered: doh(orEP(c.Quad9FilteredEP, Quad9Filtered)),
			unfiltered: doh(orEP(c.Quad9UnfilteredEP, Quad9Unfiltered)), classify: classifyQuad9, testName: "isitblocked.org"})
	}
	if c.Cloudflare {
		list = append(list, &pairOracle{name: "cloudflare", filtered: doh(orEP(c.CloudflareFilteredEP, CloudflareFiltered)),
			unfiltered: doh(orEP(c.CloudflareUnfilteredEP, CloudflareUnfiltered)), classify: classifyCloudflare, testName: "malware.testcategory.com"})
	}
	if c.NextDNSProfile != "" {
		base := c.NextDNSBaseURL
		if base == "" {
			base = "https://dns.nextdns.io"
		}
		test := c.NextDNSTestDomain
		if test == "" {
			test = "malware.testcategory.com"
		}
		p := &pairOracle{name: "nextdns", filtered: doh(Endpoint{URL: strings.TrimSuffix(base, "/") + "/" + c.NextDNSProfile}),
			unfiltered: doh(orEP(c.Quad9UnfilteredEP, Quad9Unfiltered)), classify: classifyNextDNS, testName: test}
		if c.NextDNSAPIKey != "" {
			api := c.NextDNSAPIBaseURL
			if api == "" {
				api = "https://api.nextdns.io"
			}
			p.reason = nextDNSReason(&http.Client{Timeout: c.Timeout}, api, c.NextDNSProfile, c.NextDNSAPIKey)
		}
		list = append(list, p)
	}
	if c.SpamhausDQSKey != "" {
		lk := c.DBLLookup
		if lk == nil {
			lk = net.DefaultResolver.LookupHost
		}
		list = append(list, &dblOracle{key: c.SpamhausDQSKey, lookup: lk})
	}
	set := &oracleSet{global: newBucket(c.GlobalQPS, 10), cache: &resultCache{m: map[string]cacheEntry{}, max: 100_000},
		ttl: c.CacheTTL, errTTL: 10 * time.Minute, timeout: c.Timeout, queue: make(chan string, c.QueueSize), log: log, now: now}
	for _, o := range list {
		set.states = append(set.states, &oracleState{o: o, limiter: newBucket(c.PerOracleQPS, 5), state: OraclePending})
	}
	if c.SelfTestInterval <= 0 {
		c.SelfTestInterval = 24 * time.Hour
	}
	set.selfTestEvery = c.SelfTestInterval
	return set
}

// Start launches cache load, feed refresh, oracle self-test and the
// async oracle worker in the background. It never blocks on the network.
func (s *Service) Start(parent context.Context) {
	if s == nil || s.group != nil {
		return
	}
	s.group = lifecycle.NewGroup(parent)
	s.group.Go("domainrep-feeds", func(ctx context.Context) {
		s.store.loadCache()
		s.store.refreshDue(ctx)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.store.refreshDue(ctx)
			}
		}
	})
	if s.oracles != nil && len(s.oracles.states) > 0 {
		s.group.Go("domainrep-oracle-selftest", s.oracles.selfTestLoop)
		s.group.Go("domainrep-oracle-worker", s.oracles.worker)
	}
}

// Shutdown stops all background work within ctx's deadline.
func (s *Service) Shutdown(ctx context.Context) error {
	if s == nil || s.group == nil {
		return nil
	}
	return s.group.Stop(ctx)
}

// Verdict is the reputation of one domain or IP.
type Verdict struct {
	Query       string         `json:"query"`
	Kind        string         `json:"kind"` // "domain" | "ip" | "invalid" | "local"
	Registrable string         `json:"registrable,omitempty"`
	Lists       []string       `json:"lists,omitempty"`
	Oracle      []OracleResult `json:"oracle,omitempty"`
	DGAScore    float64        `json:"dga_score"`
	DGA         *DGAFeatures   `json:"dga,omitempty"`
	NRD         bool           `json:"nrd"`
	Ranked      bool           `json:"ranked"`
	RankLoaded  bool           `json:"rank_loaded"`
	Tor         bool           `json:"tor,omitempty"`
	Infra       bool           `json:"infra,omitempty"`
	// Strength: "none" | "weak" | "moderate" | "strong". See strength().
	Strength string   `json:"strength"`
	Reasons  []string `json:"reasons,omitempty"`

	cats map[string]bool

	// Popularity-damper bookkeeping (see finish). threatFeeds are the
	// distinct threat/phishing feeds that listed the name; threatSpecific is
	// true when any of them matched an entry other than the registrable
	// domain itself (a listed subdomain, or a listed parent such as a
	// private-suffix platform), i.e. the listing is more specific than what
	// the popularity list vouches for.
	threatFeeds    []string
	threatSpecific bool
}

// Categories returns the feed categories of the lists that matched
// (threat, phishing, tor, nrd, dga, asn, ...), sorted.
func (v Verdict) Categories() []string {
	out := make([]string, 0, len(v.cats))
	for c, ok := range v.cats {
		if ok && c != "" {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// DGAHigh is the DGA score treated as "random-looking".
const DGAHigh = 0.7

// Lookup is the offline (non-blocking) verdict: feeds, DGA score and
// already-cached oracle results. Safe on the event hot path.
func (s *Service) Lookup(q string) Verdict {
	v := Verdict{Query: q, cats: map[string]bool{}}
	q = strings.TrimSpace(q)
	if a, err := netip.ParseAddr(strings.Trim(q, "[]")); err == nil {
		v.Kind = "ip"
		s.lookupIP(&v, a.Unmap())
	} else if d := NormalizeDomain(q); d != "" {
		if isLocalName(d) {
			v.Kind = "local"
		} else {
			v.Kind = "domain"
			v.Query = d
			s.lookupDomain(&v, d)
			if s != nil {
				v.Oracle = s.oracles.cached(d)
			}
		}
	} else {
		v.Kind = "invalid"
	}
	v.finish()
	return v
}

// Check is Lookup plus live oracle queries (rate-limited, bounded by
// ctx). Only call it for names the host resolved or an operator asked
// about explicitly: every call discloses the name to the vendors.
func (s *Service) Check(ctx context.Context, q string, useOracles bool) Verdict {
	v := s.Lookup(q)
	if s != nil && useOracles && v.Kind == "domain" && !v.Infra {
		v.Oracle = s.oracles.check(ctx, v.Query)
		v.cats = map[string]bool{}
		for _, l := range v.Lists {
			v.cats[s.categoryOf(l)] = true
		}
		v.Reasons = nil
		v.finish()
	}
	return v
}

// LookupASN reports whether asn is on an ASN feed (Spamhaus ASN-DROP).
// The package has no IP→ASN source; callers with geoip/ASN data pass it.
func (s *Service) LookupASN(asn uint32) []string {
	if s == nil || asn == 0 {
		return nil
	}
	k := strconv.FormatUint(uint64(asn), 10)
	var out []string
	for _, f := range s.store.feeds {
		if d := f.data.Load(); d != nil && f.spec.Category == CatASN && d.tokens.has(k) {
			out = append(out, f.spec.Name)
		}
	}
	return out
}

func (s *Service) tokenHit(cat, tok string) []string {
	if s == nil || tok == "" {
		return nil
	}
	tok = strings.ToLower(strings.ReplaceAll(tok, ":", ""))
	var out []string
	for _, f := range s.store.feeds {
		if d := f.data.Load(); d != nil && f.spec.Category == cat && d.tokens.has(tok) {
			out = append(out, f.spec.Name)
		}
	}
	return out
}

func (s *Service) categoryOf(feedName string) string {
	for _, f := range s.store.feeds {
		if f.spec.Name == feedName {
			return f.spec.Category
		}
	}
	return ""
}

func (s *Service) lookupIP(v *Verdict, a netip.Addr) {
	if !isPublicAddr(a) {
		v.Reasons = append(v.Reasons, "non-public address: never matched")
		return
	}
	if s == nil {
		return
	}
	for _, f := range s.store.feeds {
		d := f.data.Load()
		if d == nil || d.ips == nil || f.spec.Category == CatRank {
			continue
		}
		if d.ips.has(a) {
			v.Lists = append(v.Lists, f.spec.Name)
			v.cats[f.spec.Category] = true
		}
	}
}

func (s *Service) lookupDomain(v *Verdict, d string) {
	v.Registrable, _ = Registrable(d)
	score, feat := DGAScore(d)
	v.DGAScore, v.DGA, v.Infra = score, &feat, feat.Infra
	if s == nil {
		return
	}
	cands := suffixCandidates(d)
	for _, f := range s.store.feeds {
		fd := f.data.Load()
		if fd == nil || fd.domains.len() == 0 {
			continue
		}
		if f.spec.Category == CatRank {
			v.RankLoaded = true
			if v.Registrable != "" && fd.domains.has(v.Registrable) {
				v.Ranked = true
			}
			continue
		}
		matched := ""
		if fd.domains.has(d) {
			matched = d
		} else if f.spec.Wildcard {
			for _, c := range cands[1:] {
				if fd.domains.has(c) {
					matched = c
					break
				}
			}
		}
		if matched != "" {
			v.Lists = append(v.Lists, f.spec.Name)
			v.cats[f.spec.Category] = true
			if f.spec.Category == CatThreat || f.spec.Category == CatPhishing {
				v.threatFeeds = append(v.threatFeeds, f.spec.Name)
				if matched != v.Registrable {
					v.threatSpecific = true
				}
			}
		}
	}
}

// finish derives NRD/Tor flags, strength and reasons.
//
//	strong   : a threat/phishing list hit (except a single-feed hit on a
//	           top-N ranked apex: moderate, see popularSingleFeed), or ≥2 oracles agree it is blocked
//	moderate : one oracle blocked; a DGA-list hit; DGA score ≥0.7 AND
//	           (NRD or — when a rank list is loaded — unranked); ASN-DROP
//	weak     : NRD alone, DGA score alone, Tor exit
//	none     : nothing
//
// A lexical DGA score never raises above weak on its own.
func (v *Verdict) finish() {
	if v.cats == nil {
		v.cats = map[string]bool{}
	}
	v.NRD = v.cats[CatNRD]
	v.Tor = v.cats[CatTor]
	blocked := 0
	var blockedBy []string
	for _, r := range v.Oracle {
		if r.Blocked {
			blocked++
			blockedBy = append(blockedBy, r.Oracle+":"+r.Signature)
		}
	}
	sort.Strings(v.Lists)
	rank := 0
	set := func(n int) {
		if n > rank {
			rank = n
		}
	}
	if v.cats[CatThreat] || v.cats[CatPhishing] {
		if v.popularSingleFeed(blocked) {
			// Popularity damper for threat lists: a registrable domain in
			// the top-N that sits on exactly ONE threat/phishing feed, with
			// no resolver oracle agreeing and a listing no more specific
			// than the apex, is far more likely a shared/abused legitimate
			// service (gravatar.com is on phishing_database) than malice.
			// Capped at moderate, never dropped: the tag and reason stay.
			set(2)
			v.Reasons = append(v.Reasons, "on threat list: "+strings.Join(v.Lists, ",")+
				"; listed on a single feed but ranked in the top N popularity (likely shared/abused legitimate domain)")
		} else {
			set(3)
			v.Reasons = append(v.Reasons, "on threat list: "+strings.Join(v.Lists, ","))
		}
	}
	if blocked >= 2 {
		set(3)
		v.Reasons = append(v.Reasons, "blocked by ≥2 resolver oracles: "+strings.Join(blockedBy, ","))
	} else if blocked == 1 {
		set(2)
		v.Reasons = append(v.Reasons, "blocked by 1 resolver oracle: "+blockedBy[0])
	}
	if v.cats[CatDGA] {
		set(2)
		v.Reasons = append(v.Reasons, "on DGA list (newly registered, high entropy)")
	}
	if v.cats[CatASN] {
		set(2)
		v.Reasons = append(v.Reasons, "ASN on ASN-DROP")
	}
	high := v.DGAScore >= DGAHigh
	switch {
	case high && v.NRD:
		set(2)
		v.Reasons = append(v.Reasons, fmt.Sprintf("random-looking label (dga %.2f) on a newly registered domain", v.DGAScore))
	case high && v.RankLoaded && !v.Ranked:
		set(2)
		v.Reasons = append(v.Reasons, fmt.Sprintf("random-looking label (dga %.2f) not in popularity rank", v.DGAScore))
	case high:
		set(1)
		v.Reasons = append(v.Reasons, fmt.Sprintf("random-looking label (dga %.2f); lexical score alone is not a verdict", v.DGAScore))
	case v.NRD:
		set(1)
		v.Reasons = append(v.Reasons, "newly registered domain")
	}
	if v.Tor {
		set(1)
		v.Reasons = append(v.Reasons, "Tor exit relay")
	}
	v.Strength = []string{"none", "weak", "moderate", "strong"}[rank]
}

// popularSingleFeed reports whether the threat-list damper applies. It is
// deliberately narrow; every clause keeps a real detection strong:
//   - domain verdict with a loaded rank list and the registrable in the
//     top-N (no rank list loaded = no information = unchanged);
//   - exactly one distinct threat/phishing feed listed it (>=2 feeds agree
//     = strong);
//   - no resolver oracle blocked it (>=1 independent block = strong);
//   - every matching entry is the registrable domain itself, so a listed
//     subdomain of a ranked apex (evil.sites.example.com) stays strong.
//
// Residual risk: a domain that is both popular AND truly malicious on one
// feed only (compromised legitimate site, abused platform apex listed
// whole) is reported moderate instead of strong.
func (v *Verdict) popularSingleFeed(blocked int) bool {
	return v.Kind == "domain" && v.RankLoaded && v.Ranked &&
		len(v.threatFeeds) == 1 && !v.threatSpecific && blocked == 0
}

// ObserveResolved queues name for an async oracle check. Callers MUST
// only pass names the host itself resolved (DNS query/answer telemetry),
// never SNI/Host headers or operator input: every queued name is sent to
// the resolver vendors. Local, infra and popular names are skipped, as are
// the DBL oracle's own DQS lookups (see isOracleSelfQuery).
func (s *Service) ObserveResolved(name string) {
	if s == nil || s.oracles == nil {
		return
	}
	d := NormalizeDomain(name)
	if d == "" || isLocalName(d) || isInfra(d) || s.isOracleSelfQuery(d) {
		return
	}
	if e, _ := Registrable(d); e != "" && s.ranked(e) {
		return
	}
	s.oracles.enqueue(d)
}

// spamhausDQSZone is the DQS parent zone; DBL lookups are
// <name>.<key>.dbl.dq.spamhaus.net.
const spamhausDQSZone = "dq.spamhaus.net"

// isOracleSelfQuery reports whether d is a lookup the DBL oracle itself
// made through the host resolver. Re-observing it would feed it back to
// every oracle (Quad9/Cloudflare/NextDNS would receive the DQS key, and DBL
// would recurse on <name>.<key>.dbl... names). There is no configurable
// DQS zone; any name carrying the configured key as a label is also skipped
// so a mirror zone cannot leak it either.
func (s *Service) isOracleSelfQuery(d string) bool {
	if d == spamhausDQSZone || strings.HasSuffix(d, "."+spamhausDQSZone) {
		return true
	}
	key := strings.ToLower(s.cfg.Oracles.SpamhausDQSKey)
	if key == "" {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == key {
			return true
		}
	}
	return false
}

func (s *Service) ranked(etld1 string) bool {
	for _, f := range s.store.feeds {
		if f.spec.Category == CatRank {
			if d := f.data.Load(); d != nil && d.domains.has(etld1) {
				return true
			}
		}
	}
	return false
}

// EnrichEvent stamps reputation tags on ev so CEL rules can alert on
// them. It is non-blocking and allocation-light; call it before
// Rules.Eval. Tags written:
//
//	bad_ip_match=true, bad_ip_lists=<feeds>   dst_ip on a threat IP feed
//	tor_node=true                             dst_ip is a Tor exit
//	domain_rep_strength / _name / _lists / _oracles / _dga_score / _nrd / _reasons
//	ja3_bad=true, ja3_bad_lists                tags[ja3] on SSLBL JA3
//	tls_cert_bad=true                          tags[tls_cert_sha1] on SSLBL
//	asn_bad=true                               tags[dst_asn] on ASN-DROP
//
// Names in dns_qname / dns_name (resolver telemetry) are also queued for
// the async oracles; sni / http_host are looked up offline only.
func (s *Service) EnrichEvent(ev *model.Event) {
	if s == nil || ev == nil || ev.Tags == nil {
		return
	}
	t := ev.Tags
	if ip := t["dst_ip"]; ip != "" {
		v := s.Lookup(ip)
		if v.Kind == "ip" && len(v.Lists) > 0 {
			var bad []string
			for _, l := range v.Lists {
				switch s.categoryOf(l) {
				case CatThreat:
					bad = append(bad, l)
				case CatTor:
					t["tor_node"] = "true"
				}
			}
			if len(bad) > 0 {
				t["bad_ip_match"] = "true"
				t["bad_ip_lists"] = strings.Join(bad, ",")
			}
		}
	}
	if asn := t["dst_asn"]; asn != "" {
		if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(asn), "AS"), 10, 32); err == nil {
			if hits := s.LookupASN(uint32(n)); len(hits) > 0 {
				t["asn_bad"] = "true"
			}
		}
	}
	if hits := s.tokenHit(CatJA3, t["ja3"]); len(hits) > 0 {
		t["ja3_bad"] = "true"
		t["ja3_bad_lists"] = strings.Join(hits, ",")
	}
	for _, k := range []string{"tls_cert_sha1", "tls_fingerprint"} {
		if hits := s.tokenHit(CatCertSHA1, t[k]); len(hits) > 0 {
			t["tls_cert_bad"] = "true"
		}
	}
	var best Verdict
	bestRank := -1
	var seen [4]string
	for i, k := range [4]string{"dns_qname", "dns_name", "sni", "http_host"} {
		n := t[k]
		if n == "" || n == seen[0] || n == seen[1] || n == seen[2] {
			continue
		}
		seen[i] = n
		if k == "dns_qname" || k == "dns_name" {
			s.ObserveResolved(n)
		}
		v := s.Lookup(n)
		if v.Kind != "domain" {
			continue
		}
		if r := strengthRank(v.Strength); r > bestRank {
			best, bestRank = v, r
		}
	}
	if bestRank <= 0 {
		return
	}
	t["domain_rep_strength"] = best.Strength
	t["domain_rep_name"] = best.Query
	if len(best.Lists) > 0 {
		t["domain_rep_lists"] = strings.Join(best.Lists, ",")
	}
	var ob []string
	for _, r := range best.Oracle {
		if r.Blocked {
			ob = append(ob, r.Oracle)
		}
	}
	if len(ob) > 0 {
		t["domain_rep_oracles"] = strings.Join(ob, ",")
	}
	t["domain_rep_dga_score"] = strconv.FormatFloat(best.DGAScore, 'f', 2, 64)
	if best.NRD {
		t["domain_rep_nrd"] = "true"
	}
	t["domain_rep_reasons"] = strings.Join(best.Reasons, "; ")
}

func strengthRank(s string) int {
	switch s {
	case "weak":
		return 1
	case "moderate":
		return 2
	case "strong":
		return 3
	}
	return 0
}

// Status is the operator view (xhelixctl reputation status).
type Status struct {
	Feeds          []FeedStatus   `json:"feeds"`
	Oracles        []OracleStatus `json:"oracles"`
	OraclesEnabled bool           `json:"oracles_enabled"`
	QueueDropped   uint64         `json:"oracle_queue_dropped"`
	CacheEntries   int            `json:"oracle_cache_entries"`
	Privacy        string         `json:"privacy"`
}

// PrivacyNote is surfaced in status output.
const PrivacyNote = "resolver oracles send each resolved domain name plus this host's IP to the oracle vendors (Quad9, Cloudflare, NextDNS, Spamhaus DQS when enabled); vendor ToS confirmation for automated product lookups is pending"

// Status returns feed freshness and oracle self-test state.
func (s *Service) Status() Status {
	if s == nil {
		return Status{}
	}
	st := Status{Feeds: s.store.status(), Privacy: PrivacyNote}
	if s.oracles != nil {
		st.OraclesEnabled = true
		st.Oracles = s.oracles.status()
		st.QueueDropped = s.oracles.dropped.Load()
		st.CacheEntries = s.oracles.cache.len()
	}
	return st
}
