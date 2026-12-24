package top

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
)

func TestReadFileLimitedCapsSize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	os.WriteFile(p, []byte(strings.Repeat("x", 1000)), 0o600)
	b, err := readFileLimited(p, 100)
	if err != nil || len(b) != 100 {
		t.Fatalf("len=%d err=%v (must truncate at the cap)", len(b), err)
	}
	b, err = readFileLimited(p, 5000)
	if err != nil || len(b) != 1000 {
		t.Fatalf("len=%d err=%v", len(b), err)
	}
	if _, err := readFileLimited(filepath.Join(t.TempDir(), "missing"), 10); err == nil || !strings.Contains(err.Error(), "open") {
		t.Errorf("missing file err = %v", err)
	}
}

func TestHumanBytesBoundaries(t *testing.T) {
	cases := map[uint64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 1536: "1.5 KB",
		1<<20 - 1: "1024.0 KB", 1 << 20: "1.0 MB", 1 << 30: "1.0 GB", 5 << 30: "5.0 GB",
	}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
	if humanBytesAny(float64(2048)) != "2.0 KB" || humanBytesAny(int(1024)) != "1.0 KB" ||
		humanBytesAny(int64(1<<20)) != "1.0 MB" || humanBytesAny(uint64(7)) != "7 B" || humanBytesAny("zz") != "zz" {
		t.Error("humanBytesAny dispatch")
	}
}

func TestSparkLine(t *testing.T) {
	if got := sparkLine([]uint64{1, 2}, 0); got != "  " {
		t.Errorf("max=0 -> %q", got)
	}
	got := sparkLine([]uint64{0, 5, 10, 999}, 10)
	r := []rune(got)
	if len(r) != 4 || r[0] != ' ' || r[2] != '█' || r[3] != '█' || r[1] == ' ' || r[1] == '█' {
		t.Errorf("sparkLine = %q (values above max must clamp, zero is blank)", got)
	}
	if utf8.RuneCountInString(sparkLine(make([]uint64, 30), 5)) != 30 {
		t.Error("width must equal input length")
	}
}

func TestIsShellApp(t *testing.T) {
	for _, a := range []string{"bash", "sh", "zsh", "bash:script.sh", "dash", "fish", "ksh"} {
		if !isShellApp(a) {
			t.Errorf("%q should be a shell", a)
		}
	}
	for _, a := range []string{"", "bashful", "python", "shadowd", "xsh", "(unidentified)"} {
		if isShellApp(a) {
			t.Errorf("%q must not be a shell", a)
		}
	}
}

func TestAnyConverters(t *testing.T) {
	if intOf(float64(3.9)) != 3 || intOf(7) != 7 || intOf(int64(9)) != 9 || intOf("5") != 0 || intOf(nil) != 0 {
		t.Error("intOf")
	}
	if int64Of(float64(3.9)) != 3 || int64Of(7) != 7 || int64Of(int64(9)) != 9 || int64Of("5") != 0 {
		t.Error("int64Of")
	}
	if strOf("a") != "a" || strOf(5) != "" || strOf(nil) != "" {
		t.Error("strOf")
	}
	long := make([]any, 0)
	for i := 0; i < 100; i++ {
		long = append(long, "abcdef")
	}
	if got := joinAny(long); !strings.HasSuffix(got, "…") || len(got) > 130 {
		t.Errorf("joinAny not bounded: len=%d", len(got))
	}
	if joinAny([]any{"a", 1, true}) != "a 1 true" {
		t.Error("joinAny format")
	}
}

func TestRenderTable(t *testing.T) {
	if !strings.Contains(renderTable([]string{"A"}, nil, 0), "no rows") {
		t.Error("empty table")
	}
	rows := [][]string{{"x", "1"}, {"longer", "22"}, {"short"}} // ragged row must not panic
	for _, cur := range []int{-5, 0, 1, 2, 99} {
		out := renderTable([]string{"NAME", "N"}, rows, cur)
		if got := strings.Count(out, "\n"); got != 4 { // header + 3 rows
			t.Errorf("cursor=%d: %d lines", cur, got)
		}
		if !strings.Contains(out, "▶") {
			t.Errorf("cursor=%d: no cursor marker (must clamp into range)", cur)
		}
	}
	if padRight("ab", 5) != "ab   " || padRight("abcdef", 3) != "abcdef" {
		t.Error("padRight")
	}
	if lipgloss.Width(padRight("日本", 6)) != 6 {
		t.Error("padRight must pad by display width")
	}
}

func TestViewModeAndSeverityLabels(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range allViews {
		n := v.Name()
		if n == "" || n == "?" || seen[n] {
			t.Errorf("view %d has bad or duplicate name %q", v, n)
		}
		seen[n] = true
	}
	if viewMode(99).Name() != "?" {
		t.Error("unknown view must render as ?")
	}
	for _, s := range []string{"critical", "high", "warn", "notice", "weird"} {
		if !strings.Contains(colorSeverity(s), strings.TrimSpace(map[string]string{
			"critical": "CRIT", "high": "HIGH", "warn": "WARN", "notice": "notice", "weird": "weird"}[s])) {
			t.Errorf("colorSeverity(%q) = %q", s, colorSeverity(s))
		}
	}
}
