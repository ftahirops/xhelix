package domainrep

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rules"
)

// damperService builds a service with a custom tif (hagezi_tif, wildcard,
// threat) and phishing_database list plus an optional Tranco-style rank zip.
func damperService(t *testing.T, tif, phish string, rankCSV string) *Service {
	t.Helper()
	dir := t.TempDir()
	zpath := filepath.Join(dir, "top.zip")
	if rankCSV != "" {
		writeZip(t, zpath, "top-1m.csv", rankCSV)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tif":
			_, _ = w.Write([]byte(tif))
		case "/phish":
			_, _ = w.Write([]byte(phish))
		case "/top.zip":
			b, _ := os.ReadFile(zpath)
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := Config{CacheDir: filepath.Join(dir, "cache"), Logger: quietLog(), HTTPClient: srv.Client(),
		DisabledFeeds: catalogNamesExcept("hagezi_tif"),
		FeedURLs:      map[string]string{"hagezi_tif": srv.URL + "/tif", "phishing_database": srv.URL + "/phish"}}
	cfg.DisabledFeeds = nil
	for _, sp := range Catalog() {
		if sp.Name != "hagezi_tif" && sp.Name != "phishing_database" && sp.Name != "rank_top" {
			cfg.DisabledFeeds = append(cfg.DisabledFeeds, sp.Name)
		}
	}
	if rankCSV != "" {
		cfg.RankListURL = srv.URL + "/top.zip"
	} else {
		cfg.DisabledFeeds = append(cfg.DisabledFeeds, "rank_top")
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.store.refreshDue(context.Background())
	return s
}

const dampRank = "8,wild-listed.net\n1,google.com\n2,gravatar.com\n3,github.com\n4,both-listed.net\n5,blocked-listed.net\n6,duckdns.org\n7,sites-platform.net\n"

func TestThreatListPopularityDamper(t *testing.T) {
	tif := "wild-listed.net\nboth-listed.net\nblocked-listed.net\nevil.sites-platform.net\nunranked-bad.com\nevil.workers.dev\nevil.duckdns.org\n"
	phish := "gravatar.com\nboth-listed.net\nfoo.github.io\n"
	rank := dampRank
	withRank := damperService(t, tif, phish, rank)
	noRank := damperService(t, tif, phish, "")

	// scripted oracle that blocks everything but example.com
	o := &scriptedOracle{}
	o.mode.Store("ok")
	set := scriptedSet(o, &fakeClock{t: time.Unix(1_800_000_000, 0)})
	set.states[0].state = OracleOK
	withRank.oracles = set

	const dampedReason = "listed on a single feed but ranked in the top N popularity (likely shared/abused legitimate domain)"
	cases := []struct {
		name       string
		svc        *Service
		query      string
		oracle     bool
		want       string
		wantDamped bool
	}{
		{"ranked apex, one feed -> moderate", withRank, "gravatar.com", false, "moderate", true},
		{"ranked apex listed on wildcard feed, subdomain query -> moderate", withRank, "cdn.wild-listed.net", false, "moderate", true},
		{"ranked apex, two feeds -> strong", withRank, "both-listed.net", false, "strong", false},
		{"ranked apex, one feed + oracle block -> strong", withRank, "blocked-listed.net", true, "strong", false},
		{"ranked platform, listed SUBDOMAIN entry -> strong", withRank, "evil.sites-platform.net", false, "strong", false},
		{"ranked apex, only a subdomain of it listed (private suffix github.io not ranked) -> strong", withRank, "foo.github.io", false, "strong", false},
		{"ranked duckdns.org, listed subdomain -> strong", withRank, "evil.duckdns.org", false, "strong", false},
		{"unranked, one list -> strong", withRank, "unranked-bad.com", false, "strong", false},
		{"unranked platform subdomain -> strong", withRank, "evil.workers.dev", false, "strong", false},
		{"rank not loaded, popular listed domain -> strong (unchanged)", noRank, "gravatar.com", false, "strong", false},
		{"rank not loaded, two feeds -> strong", noRank, "both-listed.net", false, "strong", false},
	}
	for _, c := range cases {
		var v Verdict
		if c.oracle {
			v = c.svc.Check(context.Background(), c.query, true)
		} else {
			v = c.svc.Lookup(c.query)
		}
		if v.Strength != c.want {
			t.Errorf("%s: strength=%s want %s (ranked=%v lists=%v reasons=%v)", c.name, v.Strength, c.want, v.Ranked, v.Lists, v.Reasons)
		}
		got := strings.Contains(strings.Join(v.Reasons, ";"), dampedReason)
		if got != c.wantDamped {
			t.Errorf("%s: damped reason present=%v want %v: %v", c.name, got, c.wantDamped, v.Reasons)
		}
		if c.wantDamped && (len(v.Lists) == 0 || len(v.Reasons) == 0) {
			t.Errorf("%s: list/reason must remain visible: %+v", c.name, v)
		}
	}

	// IP verdicts are untouched even if the rank list is loaded.
	if v := withRank.Lookup("8.8.8.8"); v.Strength != "none" || v.Kind != "ip" {
		t.Errorf("ip: %+v", v)
	}
	// Hand-built verdicts (no domain lookup): damper cannot apply.
	v := Verdict{Kind: "ip", Ranked: true, RankLoaded: true, cats: map[string]bool{CatThreat: true}, threatFeeds: []string{"x"}}
	v.finish()
	if v.Strength != "strong" {
		t.Errorf("ip kind must stay strong: %+v", v)
	}
}

// A ranked single-feed domain must still carry a visible tag at the moderate
// level (WARN rule domain_reputation_moderate) and must NOT trip the
// high-severity domain_reputation_strong rule; an unranked listing still does.
func TestThreatListDamperDownstreamRules(t *testing.T) {
	s := damperService(t, "unranked-bad.com\n", "gravatar.com\n", dampRank)
	core, err := rules.LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	eng, err := rules.NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatal(err)
	}
	send := func(sni string) model.Event {
		ev := model.NewEvent("ebpf.net", model.SeverityInfo)
		ev.Tags["sni"] = sni
		s.EnrichEvent(&ev)
		eng.Eval(context.Background(), ev)
		return ev
	}
	ev := send("gravatar.com")
	if ev.Tags["domain_rep_strength"] != "moderate" || ev.Tags["domain_rep_lists"] != "phishing_database" ||
		!strings.Contains(ev.Tags["domain_rep_reasons"], "ranked in the top N popularity") {
		t.Errorf("ranked single-feed tags: %v", ev.Tags)
	}
	if fired["domain_reputation_strong"] != 0 || fired["domain_reputation_moderate"] != 1 {
		t.Errorf("ranked single-feed rules fired=%v", fired)
	}
	ev = send("unranked-bad.com")
	if ev.Tags["domain_rep_strength"] != "strong" || fired["domain_reputation_strong"] != 1 {
		t.Errorf("unranked: tags=%v fired=%v", ev.Tags, fired)
	}
}
