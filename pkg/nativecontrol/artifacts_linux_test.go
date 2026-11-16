//go:build linux

package nativecontrol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestArtifactLoadersRequirePrivateBoundedOrdinaryFiles(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.json")
	raw, _ := json.Marshal(f.cfg)
	for _, mode := range []string{"valid", "mode", "symlink", "fifo", "hardlink", "oversize", "unknown", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			_ = os.Remove(path)
			_ = os.Remove(path + ".link")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "mode":
				os.Chmod(path, 0644)
			case "symlink":
				os.Remove(path)
				if err := os.Symlink("/dev/null", path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				os.Remove(path)
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".link"); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.Truncate(path, (256<<10)+1); err != nil {
					t.Fatal(err)
				}
			case "unknown":
				if err := os.WriteFile(path, append([]byte("{\"unexpected\":true,"), raw[1:]...), 0600); err != nil {
					t.Fatal(err)
				}
			case "trailing":
				if err := os.WriteFile(path, append(append([]byte(nil), raw...), []byte(" {}")...), 0600); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { _, err := LoadConfig(path); done <- err }()
			select {
			case err := <-done:
				if mode == "valid" && err != nil || mode != "valid" && err == nil {
					t.Fatalf("mode %s error %v", mode, err)
				}
			case <-time.After(time.Second):
				t.Fatal("artifact reader blocked on special file")
			}
		})
	}
}

func TestRecoveryPrivateKeyLoaderRejectsMalformedAndUnsafeKeys(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "key")
	for _, mode := range []string{"valid", "malformed", "inconsistent", "permissions", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			key := append([]byte(nil), f.recovery...)
			if mode == "inconsistent" {
				key[len(key)-1] ^= 1
			}
			raw := []byte(base64.StdEncoding.EncodeToString(key))
			if mode == "malformed" {
				raw = []byte("invalid")
			}
			if mode == "oversize" {
				raw = bytes.Repeat([]byte("x"), 4097)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "permissions" {
				os.Chmod(path, 0644)
			}
			loaded, err := LoadRecoveryPrivateKey(path)
			defer clear(loaded)
			if mode == "valid" {
				if err != nil || !bytes.Equal(loaded, f.recovery) {
					t.Fatal("valid private key rejected", err)
				}
			} else if err == nil {
				t.Fatal("unsafe key accepted", mode)
			}
		})
	}
}

func TestSessionReviewBindsNonceAndEpochHistory(t *testing.T) {
	f := newFixture(t)
	f.claim(t)
	f.crash(t)
	v := f.inspectSession(t)
	if err := ValidateSessionInspection(f.cfg, v); err != nil {
		t.Fatal(err)
	}
	modified := v
	session := *v.Session
	session.Nonce = "ffffffffffffffffffffffffffffffff"
	modified.Session = &session
	if err := ValidateSessionInspection(f.cfg, modified); err == nil {
		t.Fatal("session nonce changed without hash change")
	}
	modified = v
	modified.State.Epoch = 1
	modified.State.Hash = hashState(modified.State)
	if err := ValidateSessionInspection(f.cfg, modified); err == nil {
		t.Fatal("epoch accepted without signed recovery history")
	}
}
