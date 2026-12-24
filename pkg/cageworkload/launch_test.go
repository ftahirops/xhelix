package cageworkload

import (
	"strings"
	"testing"
)

func TestLaunchArgs(t *testing.T) {
	w := launch("app2", "app2user")
	got, err := LaunchArgs(w, 1001, 1001, []string{"/usr/bin/python3", "/opt/app2/run.py", "--flag"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"systemd-run", "--quiet", "--collect", "--slice=xhelix-app2.slice", "--uid=1001", "--gid=1001",
		"--property=Description=xhelix workload app2", "--pipe", "--wait", "--", "/usr/bin/python3", "/opt/app2/run.py", "--flag"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv\n got %q\nwant %q", got, want)
	}
	// detach: no --pipe/--wait, so the launcher returns once the unit is started
	got, _ = LaunchArgs(w, 1001, 1001, []string{"/bin/true"}, false, true)
	if strings.Contains(strings.Join(got, " "), "--wait") {
		t.Errorf("detach still waits: %q", got)
	}
	// hardened: every profile line is passed as a property, before "--"
	got, _ = LaunchArgs(w, 1001, 1001, []string{"/bin/true"}, true, false)
	joined := strings.Join(got, " ")
	for _, d := range HardeningDirectives() {
		if !strings.Contains(joined, "--property="+d) {
			t.Errorf("hardened launch lacks %s", d)
		}
	}
	if strings.Index(joined, "--property=NoNewPrivileges=yes") > strings.Index(joined, " -- ") {
		t.Error("hardening properties must precede the -- separator")
	}
	// the command is always after "--": an argument that looks like an option cannot become one
	got, _ = LaunchArgs(w, 1001, 1001, []string{"/bin/echo", "--uid=0", "--slice=-.slice"}, false, false)
	sep := -1
	for i, a := range got {
		if a == "--" {
			sep = i
		}
	}
	if sep < 0 || got[sep+1] != "/bin/echo" || got[len(got)-1] != "--slice=-.slice" {
		t.Errorf("user arguments must follow --: %q", got)
	}
}

func TestLaunchArgsRefusals(t *testing.T) {
	app := launch("app2", "app2user")
	sysd := sys("project1", "php-fpm@project1.service")
	cases := []struct {
		name     string
		w        Workload
		uid, gid uint32
		argv     []string
		want     string
	}{
		{"systemd workload", sysd, 1001, 1001, []string{"/bin/true"}, "systemd unit"},
		{"root uid", app, 0, 1001, []string{"/bin/true"}, "must not run as root"},
		{"root gid", app, 1001, 0, []string{"/bin/true"}, "must not run as root"},
		{"no command", app, 1001, 1001, nil, "no command"},
		{"empty command", app, 1001, 1001, []string{""}, "no command"},
		{"relative command", app, 1001, 1001, []string{"python3", "x.py"}, "absolute path"},
		{"dot-relative command", app, 1001, 1001, []string{"./run"}, "absolute path"},
		{"NUL in argument", app, 1001, 1001, []string{"/bin/true", "a\x00b"}, "NUL"},
	}
	for _, c := range cases {
		if got, err := LaunchArgs(c.w, c.uid, c.gid, c.argv, false, false); err == nil || !strings.Contains(err.Error(), c.want) || got != nil {
			t.Errorf("%s: got %q err=%v, want an error containing %q and no argv", c.name, got, err, c.want)
		}
	}
}
