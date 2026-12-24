package knowngood

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/verdict"
)

func TestLookupHostSuffixIsNotSpoofable(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "*.ubuntu.com", Category: "os-update", Confidence: "verified"})
	for _, host := range []string{"archive.ubuntu.com", "ARCHIVE.Ubuntu.COM", "ubuntu.com"} {
		if _, ok := c.Lookup(host, 0); !ok {
			t.Errorf("%q should match", host)
		}
	}
	for _, host := range []string{"evilubuntu.com", "ubuntu.com.evil.io", "ubuntu.co", "", "xubuntu.com"} {
		if e, ok := c.Lookup(host, 0); ok {
			t.Errorf("%q must NOT match, got %+v", host, e)
		}
	}
}

func TestLookupHostBeatsASNAndASNFallback(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "a.example", Category: "host", Confidence: "verified"})
	c.Add(Entry{ASN: 64500, Category: "asn", Confidence: "likely"})
	if e, ok := c.Lookup("a.example", 64500); !ok || e.Category != "host" {
		t.Errorf("host should win: %+v %v", e, ok)
	}
	if e, ok := c.Lookup("other.example", 64500); !ok || e.Category != "asn" {
		t.Errorf("asn fallback: %+v %v", e, ok)
	}
	if _, ok := c.Lookup("other.example", 64501); ok {
		t.Error("unknown ASN matched")
	}
	if _, ok := c.Lookup("", 0); ok {
		t.Error("empty lookup matched")
	}
	h, a := c.Size()
	if h != 1 || a != 1 {
		t.Errorf("size = %d,%d", h, a)
	}
}

func TestAddIgnoresEmptyEntry(t *testing.T) {
	c := New()
	c.Add(Entry{})
	if h, a := c.Size(); h != 0 || a != 0 {
		t.Errorf("empty entry stored: %d %d", h, a)
	}
}

func TestCIDRLookupMostSpecific(t *testing.T) {
	c := New()
	c.AddCIDR("10.0.0.0/8", "wide")
	c.AddCIDR("10.1.0.0/16", "narrow")
	if got := c.LookupIP("10.1.2.3"); got != "narrow" {
		t.Errorf("got %q", got)
	}
	if got := c.LookupIP("10.2.2.3"); got != "wide" {
		t.Errorf("got %q", got)
	}
	if got := c.LookupIP("11.0.0.1"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestLayerEval(t *testing.T) {
	c := New()
	c.Add(Entry{Pattern: "*.good.example", Category: "cdn", Confidence: "verified"})
	c.Add(Entry{Pattern: "likely.example", Category: "mail", Confidence: "likely"})
	c.AddCIDR("192.0.2.0/24", "TestNet")
	l := Layer{C: c}
	if l.Name() != "knowngood" {
		t.Fatal(l.Name())
	}
	ok, act, conf, rs := l.Eval(verdict.Conn{SNI: "x.good.example"})
	if !ok || act != verdict.ActionAllow || conf != 10 || len(rs) != 1 || rs[0].RuleID != "kg.cdn" {
		t.Errorf("sni: %v %v %v %+v", ok, act, conf, rs)
	}
	// DNSName used when SNI empty; "likely" confidence is weaker.
	ok, _, conf, _ = l.Eval(verdict.Conn{DNSName: "likely.example"})
	if !ok || conf != 20 {
		t.Errorf("dns: %v %v", ok, conf)
	}
	// IP fallback only when no name matches.
	ok, _, conf, rs = l.Eval(verdict.Conn{DstIP: "192.0.2.9"})
	if !ok || conf != 25 || rs[0].RuleID != "kg.cidr" {
		t.Errorf("cidr: %v %v %+v", ok, conf, rs)
	}
	// A non-matching name does not get rescued by anything else.
	if ok, _, _, _ := l.Eval(verdict.Conn{SNI: "evil.example", DstIP: "198.51.100.1"}); ok {
		t.Error("unknown conn allowed")
	}
}

func TestDefaultCorpusSeeded(t *testing.T) {
	c := NewDefault()
	if h, _ := c.Size(); h < 10 {
		t.Errorf("default host rules = %d", h)
	}
	if _, ok := c.Lookup("archive.ubuntu.com", 0); !ok {
		t.Error("ubuntu archive not known-good")
	}
	if _, ok := c.Lookup("ubuntu.com.attacker.net", 0); ok {
		t.Error("suffix spoof accepted by default corpus")
	}
	if c.LookupIP("104.16.0.1") == "" {
		t.Error("seeded Cloudflare prefix did not match")
	}
	if c.LookupIP("not-an-ip") != "" {
		t.Error("garbage IP matched")
	}
}
