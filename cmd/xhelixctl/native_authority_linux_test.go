//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
)

type nativeCLIFixture struct {
	cfg              nativecontrol.Config
	dir, policy, key string
	private          ed25519.PrivateKey
	store            *nativecontrol.Store
}

func newNativeCLIFixture(t *testing.T) *nativeCLIFixture {
	t.Helper()
	op, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rp, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &nativeCLIFixture{dir: dir, policy: filepath.Join(dir, "policy.json"), key: filepath.Join(dir, "recovery.key"), private: key, cfg: nativecontrol.Config{Directory: stateDir, Target: "node", BootID: "11111111-1111-1111-1111-111111111111", OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: op, Resources: []string{"secret"}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": rp}}}
	raw, err := json.Marshal(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.policy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.key, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	f.store, err = nativecontrol.Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close(context.Background()) })
	return f
}
func (f *nativeCLIFixture) dirty(t *testing.T) {
	t.Helper()
	if _, err := f.store.OpenHold(nativecontrol.Scope{Kind: "host"}, "detector", "existing incident", "original-evidence"); err != nil {
		t.Fatal(err)
	}
	// An actual custody fault followed by joined close retains the session.
	marker := filepath.Join(f.cfg.Directory, ".native-authority.initialized")
	if err := os.Chmod(marker, 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Snapshot(); err == nil {
		t.Fatal("custody fault not detected")
	}
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(marker, 0600); err != nil {
		t.Fatal(err)
	}
}
func nativeCLI(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	cmd := newNativeAuthorityCmd()
	var out, diagnostic bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostic)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.Bytes(), err
}

func TestNativeSessionCLIInspectApproveRecoverPreservesRestrictions(t *testing.T) {
	f := newNativeCLIFixture(t)
	if _, err := nativeCLI(t, "session", "inspect", "--policy", f.policy); err == nil {
		t.Fatal("CLI inspected live writer")
	}
	f.dirty(t)
	raw, err := nativeCLI(t, "session", "inspect", "--policy", f.policy)
	if err != nil {
		t.Fatal(err)
	}
	var v nativecontrol.SessionInspection
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	reviewPath := filepath.Join(f.dir, "review.json")
	if err := os.WriteFile(reviewPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"session", "approve", "--policy", f.policy, "--review", reviewPath, "--review-revision", strconv.FormatUint(v.State.Revision, 10), "--review-hash", v.State.Hash, "--review-session", v.SessionHash, "--key", f.key, "--signer", "recovery", "--reason", "reviewed native session failure"}
	for _, flag := range []string{"--review-revision", "--review-hash", "--review-session"} {
		bad := append([]string(nil), base...)
		for i := range bad {
			if bad[i] == flag {
				if flag == "--review-revision" {
					bad[i+1] = "999"
				} else {
					bad[i+1] = strings.Repeat("f", 64)
				}
			}
		}
		if _, err := nativeCLI(t, bad...); err == nil {
			t.Fatal("CLI signed changed review", flag)
		}
	}
	approval, err := nativeCLI(t, base...)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(approval, []byte(base64.StdEncoding.EncodeToString(f.private))) {
		t.Fatal("private key leaked into approval")
	}
	var a nativecontrol.SessionAuthorization
	if err := json.Unmarshal(approval, &a); err != nil {
		t.Fatal(err)
	}
	if err := nativecontrol.VerifySessionRecovery(f.cfg, a); err != nil {
		t.Fatal(err)
	}
	before, err := nativecontrol.InspectSession(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if before.State.Hash != v.State.Hash || before.SessionHash != v.SessionHash {
		t.Fatal("approval step mutated target state")
	}
	approvalPath := filepath.Join(f.dir, "approval.json")
	if err := os.WriteFile(approvalPath, approval, 0600); err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := nativeCLI(t, "session", "recover", "--policy", f.policy, "--approval", approvalPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt nativecontrol.SessionReceipt
	if err := json.Unmarshal(receiptRaw, &receipt); err != nil {
		t.Fatal(err)
	}
	final, err := nativecontrol.InspectSession(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if final.Session != nil || final.State.Epoch != 1 || len(final.State.Holds) != 2 || final.State.Holds[0].Recovery != nil || final.State.Holds[1].Recovery != nil || final.State.Holds[1].ID != receipt.HoldID {
		t.Fatal("CLI repair released or omitted restrictions")
	}
	if _, err := nativeCLI(t, "session", "recover", "--policy", f.policy, "--approval", approvalPath); err != nil {
		t.Fatal("CLI lost-confirmation retry failed", err)
	}
}

type failedNativeWriter struct{}

func (failedNativeWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }
func TestNativeSessionCLIPropagatesOutputAndArtifactErrors(t *testing.T) {
	f := newNativeCLIFixture(t)
	f.dirty(t)
	cmd := newNativeAuthorityCmd()
	cmd.SetOut(failedNativeWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"session", "inspect", "--policy", f.policy})
	if err := cmd.Execute(); err == nil {
		t.Fatal("failed output hidden")
	}
	if err := os.Chmod(f.policy, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeCLI(t, "session", "inspect", "--policy", f.policy); err == nil {
		t.Fatal("unsafe policy accepted")
	}
}
