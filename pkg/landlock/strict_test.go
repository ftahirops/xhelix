package landlock

import "testing"

func TestParseModeStrictRefusesTypos(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeOff, "off": ModeOff, " Enforce ": ModeEnforce, "ENFORCE": ModeEnforce, "Dry-Run": ModeDryRun, "audit": ModeDryRun} {
		if got, err := ParseModeStrict(in); err != nil || got != want {
			t.Errorf("ParseModeStrict(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"enfroce", "on", "true", "enforced", "dry run"} {
		if _, err := ParseModeStrict(in); err == nil {
			t.Errorf("ParseModeStrict(%q) accepted a typo", in)
		}
	}
	if ParseMode("Enforce") != ModeEnforce {
		t.Error("ParseMode must be case-insensitive")
	}
}

// World-writable scratch space is read-write but never executable.
func TestDefaultPolicyTmpIsNoExec(t *testing.T) {
	p := DefaultPolicy()
	for _, d := range []string{"/tmp", "/var/tmp"} {
		for _, rw := range p.ReadWrite {
			if rw == d {
				t.Errorf("%s is in ReadWrite (executable); it must be NoExec", d)
			}
		}
		found := false
		for _, ne := range p.NoExec {
			found = found || ne == d
		}
		if !found {
			t.Errorf("%s missing from NoExec", d)
		}
	}
}
