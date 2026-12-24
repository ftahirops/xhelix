package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The packaged copy of runtime_categories.yaml must never drift from the
// source: a stale copy that lacks verdict.campaign would classify it as the
// default weak_signal and feed synthesized verdicts back into chains/campaigns.
func TestPackagedRuntimeCategoriesInSync(t *testing.T) {
	src, err := os.ReadFile("../ruleset/runtime_categories.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := os.ReadFile("../packaging/deb/usr/share/xhelix/ruleset/runtime_categories.yaml")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_.\-]+):\s*(hard_deny|incident|weak_signal|fact)\b`)
	ids := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(string(pkg), -1) {
		ids[m[1]] = m[2]
	}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		id := m[1]
		if strings.HasPrefix(id, "verdict.") || strings.HasPrefix(id, "filechain") || strings.HasPrefix(id, "identity.") {
			if got, ok := ids[id]; !ok || got != m[2] {
				t.Errorf("packaged runtime_categories.yaml: %s = %q, source says %q", id, got, m[2])
			}
		}
	}
	for _, must := range []string{"verdict.incident", "verdict.campaign"} {
		if ids[must] != "hard_deny" {
			t.Errorf("%s must be hard_deny in the packaged copy (never re-scored), got %q", must, ids[must])
		}
	}
	if string(src) != string(pkg) {
		t.Error("packaging/deb/.../runtime_categories.yaml differs from ruleset/runtime_categories.yaml: re-sync it")
	}
}

// release.py must build the package's ruleset from ruleset/, never from the
// (ignored, possibly stale) packaging copy.
func TestReleaseBuildsRulesetFromSource(t *testing.T) {
	b, err := os.ReadFile("release.py")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "ignore_patterns('ruleset'") || !strings.Contains(s, "shutil.copytree(ROOT / 'ruleset', stage / 'usr/share/xhelix/ruleset')") {
		t.Fatal("release.py must skip the packaging ruleset copy and copy ROOT/ruleset into the payload")
	}
}

// Every /run path a shipped unit needs at start must exist at BOOT. /run is a
// tmpfs and the package's postinst only runs at install time, so a path named in
// ReadWritePaths=/ReadOnlyPaths= (no leading '-') that nothing recreates makes
// the unit fail with status=226/NAMESPACE after every reboot: the daemon
// crash-looped forever on the test VM (2026-12-24). A path is covered by
// RuntimeDirectory= in the same unit or a d/D line in the shipped tmpfiles.d.
func TestShippedUnitsRunPathsExistAtBoot(t *testing.T) {
	units, err := filepath.Glob("../packaging/deb/etc/systemd/system/*.service")
	if err != nil || len(units) == 0 {
		t.Fatalf("no shipped units found: %v", err)
	}
	covered := map[string]bool{}
	confs, _ := filepath.Glob("../packaging/deb/etc/tmpfiles.d/*.conf")
	for _, c := range confs {
		raw, err := os.ReadFile(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && (f[0] == "d" || f[0] == "D" || f[0] == "d!") && strings.HasPrefix(f[1], "/run/") {
				covered[strings.TrimRight(f[1], "/")] = true
			}
		}
	}
	for _, u := range units {
		raw, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		local := map[string]bool{}
		for k := range covered {
			local[k] = true
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "RuntimeDirectory="); ok {
				for _, d := range strings.Fields(v) {
					local["/run/"+d] = true
				}
			}
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			for _, key := range []string{"ReadWritePaths=", "ReadOnlyPaths=", "InaccessiblePaths="} {
				v, ok := strings.CutPrefix(line, key)
				if !ok {
					continue
				}
				for _, p := range strings.Fields(v) {
					if strings.HasPrefix(p, "-") || !strings.HasPrefix(p, "/run/") { // '-' = optional
						continue
					}
					if !local[strings.TrimRight(p, "/")] {
						t.Errorf("%s: %s%s does not exist after a reboot (/run is a tmpfs): add it to packaging/deb/etc/tmpfiles.d/xhelix.conf or RuntimeDirectory=", filepath.Base(u), key, p)
					}
				}
			}
		}
	}
}

// An upgrade must not switch the daemon off. The prerm used to run
// `systemctl disable` for "upgrade" as well as "remove", so every package
// upgrade left the security agent disabled (found on the test VM, 2026-12-24).
// Disable belongs to the remove branch only, and postinst must restart an
// enabled daemon after an upgrade.
func TestPrermDoesNotDisableOnUpgrade(t *testing.T) {
	raw, err := os.ReadFile("../packaging/deb/DEBIAN/prerm")
	if err != nil {
		t.Fatal(err)
	}
	branch := ""
	for _, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimSpace(line)
		switch {
		case l == "remove)" || l == "remove|purge)":
			branch = "remove"
		case strings.HasSuffix(l, ")") && !strings.Contains(l, " ") && l != "esac":
			branch = l // upgrade|deconfigure) and any other
		case l == ";;":
			branch = ""
		}
		if strings.Contains(l, "systemctl disable") && branch != "remove" {
			t.Errorf("prerm runs %q outside the remove branch (branch=%q): an upgrade would disable the daemon", l, branch)
		}
	}
	post, err := os.ReadFile("../packaging/deb/DEBIAN/postinst")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(post), `[ -n "$2" ]`) || !strings.Contains(string(post), "systemctl restart xhelix.service") {
		t.Error("postinst must restart an enabled daemon after an upgrade (configure with a previous version)")
	}
}

// The egress guard's dedicated cgroup root is /sys/fs/cgroup/xhelix.slice and
// exists only while a slice unit of that name is active. Without one ordered
// before the daemon, a fresh boot has no such directory, the guard falls back
// to observe mode and no cage can be re-armed (found by the reboot proof on
// 2026-12-24). The daemon unit must want and follow it.
func TestDaemonUnitOrdersAfterTheCageRootSlice(t *testing.T) {
	raw, err := os.ReadFile("../packaging/deb/etc/systemd/system/xhelix.service")
	if err != nil {
		t.Fatal(err)
	}
	var after, wants bool
	for _, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(l, "After="); ok && strings.Contains(" "+v+" ", " xhelix.slice ") {
			after = true
		}
		if v, ok := strings.CutPrefix(l, "Wants="); ok && strings.Contains(" "+v+" ", " xhelix.slice ") {
			wants = true
		}
	}
	if !after || !wants {
		t.Errorf("xhelix.service must have After=xhelix.slice and Wants=xhelix.slice (after=%v wants=%v)", after, wants)
	}
	if _, err := os.Stat("../packaging/deb/etc/systemd/system/xhelix.slice"); err != nil {
		t.Errorf("the xhelix.slice unit is not shipped: %v", err)
	}
}
