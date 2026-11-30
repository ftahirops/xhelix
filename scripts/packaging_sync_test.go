package main

import (
	"os"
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
