package cageworkload

import (
	"fmt"
	"strings"
	"testing"
)

func withUnix(w Workload, allow ...string) Workload { w.UnixAllow = allow; return w }

func TestUnixAllowValidate(t *testing.T) {
	base := sys("project1", "php-fpm@project1.service")
	good := [][]string{
		nil,
		{"/run/mysqld/mysqld.sock"},
		{"/run/php/php8.3-fpm.sock", "@my-abstract-name"},
	}
	for _, g := range good {
		if err := withUnix(base, g...).Validate(); err != nil {
			t.Errorf("unix_allow %v rejected: %v", g, err)
		}
	}
	bad := map[string][]string{
		"relative path":     {"run/x.sock"},
		"dot dot":           {"/run/../etc/x.sock"},
		"not clean":         {"/run//x.sock"},
		"empty":             {""},
		"bare at":           {"@"},
		"control character": {"/run/x\n.sock"},
		"nul":               {"/run/x\x00.sock"},
		"too long":          {"/" + strings.Repeat("a", 108)},
		"duplicate":         {"/run/a.sock", "/run/a.sock"},
		"too many":          manyPaths(MaxUnixAllow + 1),
	}
	for name, a := range bad {
		if err := withUnix(base, a...).Validate(); err == nil {
			t.Errorf("%s: unix_allow %q accepted", name, a)
		}
	}
}

func manyPaths(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("/run/app/s%d.sock", i))
	}
	return out
}

func TestUnixAllowedLookup(t *testing.T) {
	reg, err := New([]Workload{
		withUnix(sys("a", "a.service"), "/run/a/a.sock", "@abs"),
		sys("b", "b.service"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		w, p string
		want bool
	}{
		{"a", "/run/a/a.sock", true},
		{"a", "/var/run/a/a.sock", true}, // /var/run is /run
		{"a", "@abs", true},
		{"a", "/run/b/b.sock", false},
		{"b", "/run/a/a.sock", false}, // another workload's list does not apply
		{"nope", "/run/a/a.sock", false},
	} {
		if got := reg.UnixAllowed(c.w, c.p); got != c.want {
			t.Errorf("UnixAllowed(%q,%q)=%v want %v", c.w, c.p, got, c.want)
		}
	}
}
