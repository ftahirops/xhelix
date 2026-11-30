package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// F6: the attestation key is never silently regenerated over an existing path.
func TestAttestKeyFailsClosedAndNeverOverwrites(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	cases := []struct {
		name  string
		setup func(p string)
		want  string
	}{
		{"short file", func(p string) { os.WriteFile(p, []byte("short"), 0o600) }, "length"},
		{"long file", func(p string) { os.WriteFile(p, bytes.Repeat([]byte{1}, 100), 0o600) }, "length"},
		{"group/world writable", func(p string) { os.WriteFile(p, priv, 0o600); os.Chmod(p, 0o666) }, "mode"},
		{"world readable", func(p string) { os.WriteFile(p, priv, 0o600); os.Chmod(p, 0o644) }, "mode"},
		{"corrupt key halves", func(p string) {
			b := append([]byte(nil), priv...)
			b[40] ^= 0xff
			os.WriteFile(p, b, 0o600)
		}, "does not match"},
		{"wrong owner", func(p string) {
			os.WriteFile(p, priv, 0o600)
			if err := os.Chown(p, 12345, 12345); err != nil {
				t.Skip("cannot chown (not root)")
			}
		}, "owner"},
		{"directory", func(p string) { os.Mkdir(p, 0o700) }, "regular"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "k")
			c.setup(p)
			before, _ := os.ReadFile(p)
			_, err := loadOrCreateAttestKey(p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
			after, _ := os.ReadFile(p)
			if !bytes.Equal(before, after) {
				t.Fatal("an existing key path was overwritten")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		os.WriteFile(target, []byte("precious"), 0o600)
		p := filepath.Join(dir, "k")
		os.Symlink(target, p)
		if _, err := loadOrCreateAttestKey(p); err == nil {
			t.Fatal("symlink accepted")
		}
		if b, _ := os.ReadFile(target); string(b) != "precious" {
			t.Fatal("symlink target overwritten")
		}
	})
	t.Run("dangling symlink", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "k")
		os.Symlink(filepath.Join(dir, "nowhere"), p)
		if _, err := loadOrCreateAttestKey(p); err == nil {
			t.Fatal("dangling symlink accepted")
		}
		if _, err := os.Stat(filepath.Join(dir, "nowhere")); err == nil {
			t.Fatal("created a file through a symlink")
		}
	})
}

func TestAttestKeyCreatedOnceAtomically0600(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "k")
	a, err := loadOrCreateAttestKey(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 || st.Size() != ed25519.PrivateKeySize {
		t.Fatalf("%v %v", st, err)
	}
	b, err := loadOrCreateAttestKey(p)
	if err != nil || !a.Equal(b) {
		t.Fatalf("not stable: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

// F6: a key that cannot be loaded leaves the gate on RefuseGate.
func TestUnloadableAttestKeyRefusesGate(t *testing.T) {
	old := daemonStateDir
	daemonStateDir = t.TempDir()
	defer func() { daemonStateDir = old }()
	os.WriteFile(filepath.Join(daemonStateDir, shadowAttestKey), []byte("garbage"), 0o600)
	signer, err := shadowAttestSigner()
	if err == nil {
		t.Fatal("garbage key accepted")
	}
	var s cagepolicy.GateSigner
	if err == nil {
		s = signer
	}
	g, att := shadowGateFor(nil, s, "m", err)
	if _, ok := g.(cagepolicy.RefuseGate); !ok || att != nil {
		t.Fatalf("gate %T", g)
	}
}
