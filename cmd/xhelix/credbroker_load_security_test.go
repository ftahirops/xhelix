package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/credbroker"
)

func TestCredentialPolicyLoadFailuresDisableRelease(t *testing.T) {
	for _, kind := range []string{"key", "primary", "application"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			policy := filepath.Join(dir, "policy.yaml")
			apps := filepath.Join(dir, "apps")
			if err := os.Mkdir(apps, 0700); err != nil {
				t.Fatal(err)
			}
			valid := "version: 1\nrules:\n - name: fixture\n   image_regex: '^fixture$'\n   allowed_classes: [api_key]\n"
			if err := os.WriteFile(policy, []byte(valid), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "key":
				if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
					t.Fatal(err)
				}
			case "primary":
				if err := os.WriteFile(policy, []byte("version: [broken"), 0600); err != nil {
					t.Fatal(err)
				}
			case "application":
				if err := os.WriteFile(filepath.Join(apps, "broken.yaml"), []byte("version: [broken"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			b := loadCredBrokerPaths(slog.New(slog.NewTextHandler(io.Discard, nil)), key, policy, apps)
			if _, err := b.Seal([]byte("fixture"), credbroker.Meta{Class: credbroker.ClassAPIKey}); err == nil {
				t.Fatal("failed policy retained usable broker")
			}
			if b.Decide(nil, credbroker.Request{}).Outcome != credbroker.OutcomeDeny {
				t.Fatal("disabled broker permitted release")
			}
		})
	}
}
