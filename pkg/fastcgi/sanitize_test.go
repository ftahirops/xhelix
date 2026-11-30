package fastcgi

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeLabel(t *testing.T) {
	cases := []struct{ in, want string }{
		{"site.test", "site.test"},
		{"si\x00te\x07.te\nst\x7f", "site.test"},
		{"a\x1b[31;1mred\x1b[0mb", "aredb"},
		{"a\x1b]0;evil title\x07b", "ab"},
		{"a\x1b]0;x\x1b\\b", "ab"},
		{"a\xc2\x85b\xe2\x80\xaeb", "abb"}, // C1 NEL and a bidi override
		{"a\xffb\xc3", "ab"},               // invalid UTF-8
		{"café", "café"},
		{"\x1b", ""},
	}
	for _, c := range cases {
		if got := SanitizeLabel(c.in, 0); got != c.want {
			t.Errorf("SanitizeLabel(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeLabelTruncatesOnRuneBoundary(t *testing.T) {
	in := strings.Repeat("é", 200) // 2 bytes each
	got := SanitizeLabel(in, 7)
	if len(got) != 6 || !utf8.ValidString(got) {
		t.Fatalf("got %q (%d bytes), want 3 whole runes", got, len(got))
	}
	if g := SanitizeLabel(strings.Repeat("a", 500), MaxHostLen); len(g) != MaxHostLen {
		t.Fatalf("cap %d", len(g))
	}
}

func TestSanitizePathDropsQueryAndFragment(t *testing.T) {
	if got := SanitizePath("/a/b?token=SECRET#frag", 128); got != "/a/b" {
		t.Fatalf("%q", got)
	}
	if got := SanitizePath("?only=query", 128); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestSanitizeMethod(t *testing.T) {
	if SanitizeMethod("GET") != "GET" || SanitizeMethod("GET\n") != "" || SanitizeMethod("") != "" || SanitizeMethod("PROPFINDPROPFINDPROPFIND") != "" || SanitizeMethod("G\x1b[1m") != "" {
		t.Fatal("method sanitiser")
	}
}
