package doctor

import (
	"strings"
	"testing"
)

// sshd uses the FIRST value it obtains for a keyword. A later contradictory
// line is ignored by sshd, so the audit must not report it.
func TestParseSSHConfigFirstOccurrenceWins(t *testing.T) {
	cfg := "PermitRootLogin yes\nPermitRootLogin no\n"
	v, present, err := parseSSHConfigKey(strings.NewReader(cfg), "PermitRootLogin")
	if err != nil || !present || v != "yes" {
		t.Fatalf("got %q present=%v err=%v: sshd would use the first value (yes)", v, present, err)
	}
	// the safe-first / unsafe-later ordering must not be reported as unsafe
	v, _, _ = parseSSHConfigKey(strings.NewReader("PermitRootLogin no\nPermitRootLogin yes\n"), "PermitRootLogin")
	if v != "no" {
		t.Fatalf("got %q, want no", v)
	}
}

func TestParseSSHConfigSyntax(t *testing.T) {
	cases := []struct {
		name, cfg, key, want string
		present              bool
	}{
		{"comment ignored", "# PermitRootLogin yes\n", "PermitRootLogin", "", false},
		{"case-insensitive key", "permitrootlogin no\n", "PermitRootLogin", "no", true},
		{"equals separator", "PermitRootLogin=no\n", "PermitRootLogin", "no", true},
		{"equals with spaces", "PermitRootLogin = no\n", "PermitRootLogin", "no", true},
		{"quoted value", "PermitRootLogin \"no\"\n", "PermitRootLogin", "no", true},
		{"tab separated", "PermitRootLogin\tno\n", "PermitRootLogin", "no", true},
		{"Match block not global", "Match User bob\nPermitRootLogin yes\n", "PermitRootLogin", "", false},
		{"match tab", "Match\tUser bob\nPermitRootLogin yes\n", "PermitRootLogin", "", false},
		{"global before match", "PermitRootLogin no\nMatch User bob\nPermitRootLogin yes\n", "PermitRootLogin", "no", true},
		{"prefix keys are distinct", "PermitRootLoginX yes\n", "PermitRootLogin", "", false},
		{"bare key no value", "PermitRootLogin\n", "PermitRootLogin", "", false},
	}
	for _, c := range cases {
		v, present, err := parseSSHConfigKey(strings.NewReader(c.cfg), c.key)
		if err != nil || v != c.want || present != c.present {
			t.Errorf("%s: got (%q,%v,%v) want (%q,%v)", c.name, v, present, err, c.want, c.present)
		}
	}
}

// LoginGraceTime: title promises <= 60s. 0 means no limit in sshd.
func TestLoginGraceTimeSeconds(t *testing.T) {
	ok := map[string]bool{"60": true, "30": true, "1m": true, "60s": true, "120": false, "2m": false, "0": false, "abc": false, "": false, "61": false}
	for in, want := range ok {
		if got := loginGraceOK(in); got != want {
			t.Errorf("loginGraceOK(%q) = %v, want %v", in, got, want)
		}
	}
}

// The injection guard must stop a newline-smuggled directive before any
// write happens (it returns before touching /proc or /etc).
func TestApplySysctlRejectsInjection(t *testing.T) {
	for _, c := range [][2]string{
		{"net.ipv4.ip_forward", "0\nnet.ipv4.conf.all.rp_filter = 0"},
		{"net.ipv4.ip_forward\nx", "0"},
		{"a", "0\r1"},
		{"a", "0\x001"},
	} {
		if err := applySysctl(c[0], c[1]); err == nil || !strings.Contains(err.Error(), "invalid character") {
			t.Errorf("applySysctl(%q,%q) = %v", c[0], c[1], err)
		}
	}
}
