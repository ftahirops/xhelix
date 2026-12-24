package telemetrycorpus

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/verdict"
)

func TestLookup(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "*.mixpanel.com", Product: "Mixpanel", Category: CatAnalytics})
	if e, ok := c.Lookup("api.mixpanel.com"); !ok || e.Product != "Mixpanel" {
		t.Errorf("subdomain: %+v %v", e, ok)
	}
	for _, h := range []string{"", "notmixpanel.com", "mixpanel.com.evil.io"} {
		if _, ok := c.Lookup(h); ok {
			t.Errorf("%q must not match", h)
		}
	}
	if c.Size() != 1 {
		t.Errorf("size = %d", c.Size())
	}
}

func TestLayerTagsByDefaultAndBlocksOnlyWhenAsked(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "*.mixpanel.com", Product: "Mixpanel", Category: CatAnalytics, Note: "events"})
	conn := verdict.Conn{SNI: "api.mixpanel.com"}

	for name, l := range map[string]Layer{
		"nil BlockFn":   {C: c},
		"BlockFn false": {C: c, BlockFn: func() bool { return false }},
	} {
		dec, act, conf, rs := l.Eval(conn)
		if dec || act != "" || conf != 0 || len(rs) != 1 || !strings.HasPrefix(rs[0].Note, "tagged: ") || rs[0].RuleID != "tlm.analytics.Mixpanel" {
			t.Errorf("%s: %v %v %v %+v", name, dec, act, conf, rs)
		}
	}
	on := true
	l := Layer{C: c, BlockFn: func() bool { return on }}
	dec, act, conf, rs := l.Eval(conn)
	if !dec || act != verdict.ActionDeny || conf != 92 || !strings.HasPrefix(rs[0].Note, "blocked: ") || !strings.Contains(rs[0].Note, "(events)") {
		t.Errorf("block: %v %v %v %+v", dec, act, conf, rs)
	}
	// runtime flip without rebuilding
	on = false
	if dec, _, _, _ := l.Eval(conn); dec {
		t.Error("flip to off ignored")
	}
}

func TestLayerUsesDNSNameAndIgnoresUnknown(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "t.example", Product: "P", Category: CatTelemetry})
	l := Layer{C: c, BlockFn: func() bool { return true }}
	if l.Name() != "telemetry" {
		t.Fatal(l.Name())
	}
	if dec, _, _, _ := l.Eval(verdict.Conn{DNSName: "t.example"}); !dec {
		t.Error("DNSName fallback not used")
	}
	for _, conn := range []verdict.Conn{{}, {SNI: "other.example"}, {DstIP: "1.2.3.4"}} {
		if dec, act, _, rs := l.Eval(conn); dec || act != "" || rs != nil {
			t.Errorf("%+v matched: %v %v %v", conn, dec, act, rs)
		}
	}
}

func TestDefaultCorpusWellFormed(t *testing.T) {
	c := NewDefault()
	if c.Size() < 20 {
		t.Fatalf("default corpus has %d entries", c.Size())
	}
	valid := map[string]bool{CatTelemetry: true, CatAnalytics: true, CatCrash: true, CatAds: true, CatTracker: true}
	seen := map[string]Entry{}
	for _, e := range c.entries {
		if e.Pattern == "" || e.Product == "" || !valid[e.Category] {
			t.Errorf("malformed entry %+v", e)
		}
		if e.Pattern != strings.ToLower(e.Pattern) || strings.ContainsAny(e.Pattern, " /:") {
			t.Errorf("pattern not a bare lowercase host/suffix: %q", e.Pattern)
		}
		if strings.Contains(strings.TrimPrefix(e.Pattern, "*."), "*") {
			t.Errorf("wildcard only supported as leading '*.': %q", e.Pattern)
		}
		if prev, dup := seen[e.Pattern]; dup {
			// First match wins, so a duplicate is shadowed. A duplicate with a
			// different category would silently change the verdict label.
			if prev.Category != e.Category {
				t.Errorf("pattern %q has conflicting categories %q vs %q", e.Pattern, prev.Category, e.Category)
			}
			if prev.Product != e.Product {
				t.Logf("note: pattern %q shadowed: %q hides %q", e.Pattern, prev.Product, e.Product)
			}
			continue
		}
		seen[e.Pattern] = e
	}
	if _, ok := c.Lookup("www.google-analytics.com"); !ok {
		t.Error("google-analytics not catalogued")
	}
}
