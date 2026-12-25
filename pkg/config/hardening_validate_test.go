package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, body string) (Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// F9: a typo in a hardening mode used to disable the filter silently.
func TestHardeningModeTyposAreRefusedAtLoad(t *testing.T) {
	for _, c := range []struct{ yaml, want string }{
		{"hardening:\n  seccomp:\n    mode: enfroce\n", "seccomp"},
		{"hardening:\n  landlock:\n    mode: enforced\n", "landlock"},
		{"hardening:\n  seccomp:\n    mode: dry-run\n", "seccomp"},
	} {
		if _, err := loadYAML(t, c.yaml); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want a refusal naming %s", c.yaml, err, c.want)
		}
	}
	for _, ok := range []string{
		"hardening:\n  seccomp:\n    mode: ' Enforce '\n  landlock:\n    mode: DRY-RUN\n",
		"hardening:\n  seccomp:\n    mode: audit\n  landlock:\n    mode: enforce\n",
		"hardening:\n  seccomp:\n    mode: off\n",
	} {
		if _, err := loadYAML(t, ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}

func TestHardeningFailClosedDefaultsOffAndLoads(t *testing.T) {
	if Default().Hardening.FailClosed {
		t.Fatal("hardening.fail_closed must default to false")
	}
	cfg, err := loadYAML(t, "hardening:\n  fail_closed: true\n")
	if err != nil || !cfg.Hardening.FailClosed {
		t.Fatalf("fail_closed did not load: %v %+v", err, cfg.Hardening)
	}
}
