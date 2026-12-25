package selfseccomp

import "testing"

func TestParseModeStrictRefusesTypos(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeOff, "off": ModeOff, " Enforce ": ModeEnforce, "Audit": ModeAudit, "ENFORCE": ModeEnforce} {
		if got, err := ParseModeStrict(in); err != nil || got != want {
			t.Errorf("ParseModeStrict(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"enfroce", "on", "true", "enforced", "dry-run"} {
		if _, err := ParseModeStrict(in); err == nil {
			t.Errorf("ParseModeStrict(%q) accepted a typo", in)
		}
	}
	if ParseMode("Enforce") != ModeEnforce {
		t.Error("ParseMode must be case-insensitive and trimmed")
	}
}
