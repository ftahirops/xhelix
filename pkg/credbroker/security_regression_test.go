package credbroker

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMetadataAuthenticationAndLegacyRecovery(t *testing.T) {
	b := newTestBroker(t)
	sf, err := b.Seal([]byte("fixture-secret"), Meta{Class: ClassAPIKey, Purpose: "read", Issuer: "operator", OrigPath: "/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*Meta){
		"class":     func(m *Meta) { m.Class = ClassBackup },
		"purpose":   func(m *Meta) { m.Purpose = "admin" },
		"issuer":    func(m *Meta) { m.Issuer = "attacker" },
		"path":      func(m *Meta) { m.OrigPath = "/other" },
		"created":   func(m *Meta) { m.Created = m.Created.Add(time.Second) },
		"key":       func(m *Meta) { m.KeyID = "other" },
		"downgrade": func(m *Meta) { m.Version = 1 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			changed := *sf
			change(&changed.Meta)
			if pt, err := b.Unseal(&changed); err == nil || len(pt) != 0 {
				t.Fatal("unauthenticated metadata released plaintext")
			}
			result := b.Decide(&changed, Request{})
			if result.Outcome != OutcomeDeny || len(result.Plaintext) != 0 || result.Audit.MetadataVerified {
				t.Fatal("tampered metadata authorized")
			}
			if name == "downgrade" {
				if _, err := b.RecoverLegacy(&changed); err == nil {
					t.Fatal("v2 downgrade recovered")
				}
			}
		})
	}
	ct, err := b.sealer.Seal([]byte("legacy-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := &SealedFile{Meta: Meta{Version: 1, Class: ClassAPIKey}, Ciphertext: ct}
	if _, err := b.Unseal(legacy); err == nil {
		t.Fatal("legacy object accepted by normal path")
	}
	pt, err := b.RecoverLegacy(legacy)
	if err != nil || string(pt) != "legacy-fixture" {
		t.Fatal("explicit recovery failed", err)
	}
	upgraded, err := b.Seal(pt, legacy.Meta)
	if err != nil || upgraded.Meta.Version != 2 {
		t.Fatal("migration failed", err)
	}
	if _, err := b.Unseal(upgraded); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizationUnsupportedGatesDeny(t *testing.T) {
	b := newTestBroker(t)
	sf, err := b.Seal([]byte("fixture"), Meta{Class: ClassAPIKey})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Lineage: []LineageNode{{Image: "/fixture/app"}}}
	rule := ContractRule{Name: "fixture", ImageRegex: "^/fixture/app$", AllowedClasses: []string{string(ClassAPIKey)}, re: regexp.MustCompile("^/fixture/app$")}
	cases := []struct {
		name  string
		c     *Contract
		allow bool
	}{
		{"missing", nil, false},
		{"legacy-default-allow", &Contract{DefaultDeny: false}, false},
		{"explicit", &Contract{Rules: []ContractRule{rule}}, true},
	}
	attest := rule
	attest.AttestRequired = true
	fresh := rule
	fresh.MaxFreshnessSeconds = 60
	cases = append(cases, struct {
		name  string
		c     *Contract
		allow bool
	}{"attestation", &Contract{Rules: []ContractRule{attest}}, false}, struct {
		name  string
		c     *Contract
		allow bool
	}{"freshness", &Contract{Rules: []ContractRule{fresh}}, false})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := b.WithContract(tc.c).Decide(sf, req)
			if (result.Outcome == OutcomeAllow) != tc.allow || (!tc.allow && len(result.Plaintext) != 0) {
				t.Fatal("unexpected authorization")
			}
			if !result.Audit.MetadataVerified {
				t.Fatal("authenticated metadata not identified")
			}
		})
	}
	if NewBroker(nil, 0).Decide(sf, req).Outcome != OutcomeDeny {
		t.Fatal("unavailable broker allowed")
	}
	if b.Decide(nil, req).Outcome != OutcomeDeny {
		t.Fatal("missing object allowed")
	}
	// Neither request/result mutation nor history readers can mutate stored evidence.
	result := b.Decide(sf, req)
	result.Audit.Lineage[0].Image = "mutated"
	req.Lineage[0].Image = "mutated"
	h := b.History()
	if h[len(h)-1].Lineage[0].Image != "/fixture/app" {
		t.Fatal("aliased audit")
	}
	h[len(h)-1].Lineage[0].Image = "reader-mutated"
	if b.History()[len(h)-1].Lineage[0].Image != "/fixture/app" {
		t.Fatal("aliased history")
	}
}

func TestSealedAtomicWriteAndBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.sealed")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	b := newTestBroker(t)
	sf, err := b.Seal([]byte("fixture"), Meta{Class: ClassAPIKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.Write(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(victim)
	if err != nil || string(raw) != "untouched" {
		t.Fatal("predictable temporary symlink followed")
	}
	recovered, err := ReadSealed(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unseal(recovered); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := bytes.Replace(raw, []byte(sealHeader), []byte(legacySealHeader), 1)
	if _, err := ParseSealed(mismatch); err == nil {
		t.Fatal("header version mismatch accepted")
	}
	unknown := bytes.Replace(raw, []byte(`"version": 2`), []byte(`"unknown": true, "version": 2`), 1)
	if _, err := ParseSealed(unknown); err == nil {
		t.Fatal("unknown metadata accepted")
	}
	sf.Meta.Purpose = strings.Repeat("x", 17<<10)
	if err := sf.Write(path); err == nil {
		t.Fatal("oversized metadata written")
	}
}

func TestContractMalformedAuthorizationRejected(t *testing.T) {
	for name, body := range map[string]string{
		"unknown":        "version: 1\nrules:\n - image_regex: app\n   attest_require: true\n",
		"future":         "version: 2\nrules: []\n",
		"negative":       "version: 1\nrules:\n - image_regex: app\n   max_freshness_seconds: -1\n",
		"empty-regex":    "version: 1\nrules:\n - name: broken\n",
		"extra-document": "version: 1\n---\nversion: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadContract(path); err == nil {
				t.Fatal("malformed authorization accepted")
			}
		})
	}
}
