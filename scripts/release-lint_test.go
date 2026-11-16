package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecursiveCorrelatorLint(t *testing.T) {
	for _, tc := range []struct{ name, expression, want string }{
		{"valid", "true", ""},
		{"nested bad CEL", "unknown_field == 1", "unknown_field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, family := range []string{"correlator", "correlations"} {
				dir := filepath.Join(root, family, "nested")
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
				yaml := "id: " + family + "\nwindow: 1m\nsteps:\n  - select: '" + tc.expression + "'\n    within: 1m\n"
				if err := os.WriteFile(filepath.Join(dir, "rules.yml"), []byte(yaml), 0644); err != nil {
					t.Fatal(err)
				}
			}
			err := lintCorrelations(root)
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

func TestMissingCorrelatorFamilyFails(t *testing.T) {
	if err := lintCorrelations(t.TempDir()); err == nil {
		t.Fatal("missing family passed")
	}
}
