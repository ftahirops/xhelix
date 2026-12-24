package cagepivot

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLocalKind(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":        "loopback",
		"127.0.0.53":       "loopback",
		"::1":              "loopback",
		"::ffff:127.0.0.1": "loopback",
		"169.254.169.254":  "link-local",
		"fe80::1":          "link-local",
		"172.17.0.1":       "docker-bridge",
		"172.17.5.9":       "docker-bridge",
		"10.88.0.1":        "docker-bridge",
		"0.0.0.0":          "unspecified",
		"1.1.1.1":          "",
		"172.18.0.1":       "",
		"2606:4700::1111":  "",
	}
	for in, want := range cases {
		if got := LocalKind(netip.MustParseAddr(in)); got != want {
			t.Errorf("LocalKind(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestWarnings(t *testing.T) {
	dests := []Dest{
		{netip.MustParseAddr("1.1.1.1"), 53, "udp"},
		{netip.MustParseAddr("127.0.0.1"), 5432, "tcp"},
		{netip.MustParseAddr("172.17.0.1"), 2375, "tcp"},
	}
	w := Warnings(dests)
	if len(w) != 2 {
		t.Fatalf("want 2 warnings (loopback, docker bridge), got %d: %v", len(w), w)
	}
	for _, s := range w {
		if !strings.Contains(s, "local pivot risk") || !strings.Contains(s, "not caged") {
			t.Errorf("warning must say what is wrong: %q", s)
		}
	}
	if !strings.Contains(w[0], "127.0.0.1:5432/tcp") {
		t.Errorf("warning must name the tuple: %q", w[0])
	}
	if len(Warnings([]Dest{{netip.MustParseAddr("1.1.1.1"), 443, "tcp"}})) != 0 {
		t.Error("a public destination must not warn")
	}
}
