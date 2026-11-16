package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeReleaseRequiresExplicitIndependentProvisioning(t *testing.T) {
	if Default().NativeRelease.Enabled {
		t.Fatal("native release unexpectedly enabled")
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"disabled", "native_release:\n  enabled: false\n", ""},
		{"identity-disabled", "native_release:\n  enabled: true\n  policy_path: /etc/xhelix/native.json\n", "workload_identity"},
		{"baseline-disabled", "workload_identity:\n  enabled: true\nnative_release:\n  enabled: true\n  policy_path: /etc/xhelix/native.json\n", "baseline.enabled"},
		{"missing-policy", "workload_identity:\n  enabled: true\nbaseline:\n  enabled: true\nnative_release:\n  enabled: true\n", "policy_path"},
		{"relative-policy", "workload_identity:\n  enabled: true\nbaseline:\n  enabled: true\nnative_release:\n  enabled: true\n  policy_path: native.json\n", "policy_path"},
		{"unclean-policy", "workload_identity:\n  enabled: true\nbaseline:\n  enabled: true\nnative_release:\n  enabled: true\n  policy_path: /etc/../native.json\n", "policy_path"},
		{"explicit", "workload_identity:\n  enabled: true\nbaseline:\n  enabled: true\nnative_release:\n  enabled: true\n  policy_path: /etc/xhelix/native.json\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("load error %v, expected %q", err, tc.want)
			}
		})
	}
}
