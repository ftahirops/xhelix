//go:build linux

package taskprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

func TestTaskProbeArtifactCustody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe.o")
	raw := []byte("fixture artifact, never loaded")
	hash := sha256.Sum256(raw)
	cfg := Config{ObjectPath: path, ObjectSHA256: hex.EncodeToString(hash[:])}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readObject(cfg)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("protected artifact read failed", err)
	}
	cfg.ObjectSHA256 = string(bytes.Repeat([]byte{'0'}, 64))
	if _, err := readObject(cfg); err == nil {
		t.Fatal("wrong object digest accepted")
	}
	cfg.ObjectSHA256 = hex.EncodeToString(hash[:])
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := readObject(cfg); err == nil {
		t.Fatal("writable object accepted")
	}
	os.Chmod(path, 0600)
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	cfg.ObjectPath = link
	if _, err := readObject(cfg); err == nil {
		t.Fatal("symlink artifact accepted")
	}
}
func TestCompiledTaskProbeSchema(t *testing.T) {
	path := os.Getenv("XHELIX_TASKPROBE_OBJECT")
	if path == "" {
		t.Skip("offline object path not supplied; compile with clang then set XHELIX_TASKPROBE_OBJECT")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSpec(spec); err != nil {
		t.Fatal(err)
	}
	spec.Maps["xh_probe_results"].MaxEntries++
	if validateSpec(spec) == nil {
		t.Fatal("modified object resource schema accepted")
	}
}
