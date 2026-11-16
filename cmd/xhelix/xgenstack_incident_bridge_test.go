//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func startIncidentBridgeTestServer(t *testing.T, scorer *baseline.Scorer, target string, allowUID uint32) (*localapi.Client, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bridge.sock")
	server := localapi.NewServer(path, localapi.OptionAllowUIDs(allowUID))
	registerXGenStackIncidentBridge(server, scorer, target)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	client, err := localapi.Dial(path)
	if err != nil {
		_ = server.Shutdown(context.Background())
		t.Fatal(err)
	}
	return client, func() {
		_ = client.Close()
		_ = server.Shutdown(context.Background())
	}
}

func TestXGenStackIncidentBridgeReturnsVersionedExactScopeAndRevisions(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseline.ScorerConfig{
		BaselineDir: filepath.Join(t.TempDir(), "baseline"), ApprovalTarget: "machine:test",
		ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub},
	}
	if err := os.Mkdir(cfg.BaselineDir, 0700); err != nil {
		t.Fatal(err)
	}
	scorer := baseline.NewScorer(cfg)
	scope := baseline.IncidentScope{Organization: "org-a", Kind: "application", Tenant: "tenant-a", Application: "payments-nginx"}
	opened, err := scorer.OpenLearningIncident(scope, "reviewer", "detected account abuse", "alert:opaque-id")
	if err != nil {
		t.Fatal(err)
	}
	client, stop := startIncidentBridgeTestServer(t, scorer, cfg.ApprovalTarget, uint32(os.Geteuid()))
	defer stop()
	var first xgenStackIncidentSnapshot
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &first); err != nil {
		t.Fatal(err)
	}
	state, err := scorer.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	if first.Schema != xgenStackIncidentSchema || first.Target != cfg.ApprovalTarget || first.Revision != state.Revision || first.StateHash != state.Hash || len(first.SnapshotHash) != 64 || first.ObservedAt.IsZero() {
		t.Fatalf("snapshot metadata not bound to durable state: %+v state=%+v", first, state)
	}
	computedHash, err := xgenStackIncidentSnapshotHash(first)
	if err != nil || computedHash != first.SnapshotHash {
		t.Fatalf("snapshot content hash does not bind target/revision/content: computed=%s err=%v", computedHash, err)
	}
	if len(first.Restrictions) != 1 || first.Restrictions[0].ID != opened.ID || first.Restrictions[0].State != "active" || first.Restrictions[0].Scope != scope || first.Restrictions[0].ReleasedAt != nil {
		t.Fatalf("active exact scope missing: %+v", first.Restrictions)
	}
	encoded, _ := json.Marshal(first)
	for _, forbidden := range []string{"detected account abuse", "alert:opaque-id", "reviewer", "signature"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("bridge leaked private incident field %q: %s", forbidden, encoded)
		}
	}
	var rejected xgenStackIncidentSnapshot
	if err := client.Call(xgenStackIncidentMethod, map[string]any{"actor": "caller-controlled"}, &rejected); err == nil {
		t.Fatal("bridge accepted caller-controlled or mutation-like field")
	}

	now := time.Now().UTC()
	authorization, err := baseline.SignIncidentRelease(baseline.IncidentRelease{
		Target: cfg.ApprovalTarget, IncidentID: opened.ID, Revision: state.Revision, Signer: "reviewer",
		Reason: "reviewed recovery", IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := scorer.ReleaseLearningIncident(authorization); err != nil {
		t.Fatal(err)
	}
	var second xgenStackIncidentSnapshot
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &second); err != nil {
		t.Fatal(err)
	}
	state, err = scorer.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	if second.Revision != 2 || second.StateHash != state.Hash || len(second.SnapshotHash) != 64 || second.Restrictions[0].State != "released" || second.Restrictions[0].ReleasedAt == nil || second.Restrictions[0].ReleasedAt.IsZero() {
		t.Fatalf("release/revision not reflected: snapshot=%+v state=%+v", second, state)
	}
}

func TestXGenStackIncidentBridgeRequiresAuthenticatedPeerUID(t *testing.T) {
	current := uint32(os.Geteuid())
	if current == ^uint32(0) {
		t.Skip("cannot construct a distinct peer UID")
	}
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test"})
	client, stop := startIncidentBridgeTestServer(t, scorer, "machine:test", current+1)
	defer stop()
	var response xgenStackIncidentSnapshot
	err := client.Call(xgenStackIncidentMethod, map[string]any{}, &response)
	if err == nil || !strings.Contains(err.Error(), "unauthorized_peer_uid") {
		t.Fatalf("unauthorized Unix peer reached bridge: %v", err)
	}
}

func TestXGenStackIncidentBridgeFailsClosedOnUnavailableOrCorruptStore(t *testing.T) {
	for name, scorer := range map[string]*baseline.Scorer{
		"unconfigured": baseline.NewScorer(baseline.ScorerConfig{ApprovalTarget: "machine:test"}),
		"unavailable":  baseline.NewScorer(baseline.ScorerConfig{BaselineDir: filepath.Join(t.TempDir(), "missing"), ApprovalTarget: "machine:test"}),
	} {
		t.Run(name, func(t *testing.T) {
			client, stop := startIncidentBridgeTestServer(t, scorer, "machine:test", uint32(os.Geteuid()))
			defer stop()
			var response xgenStackIncidentSnapshot
			if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &response); err == nil {
				t.Fatal("unavailable durable incident state was returned as empty")
			}
		})
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "learning-incidents.json"), []byte("{truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: dir, ApprovalTarget: "machine:test"})
	client, stop := startIncidentBridgeTestServer(t, scorer, "machine:test", uint32(os.Geteuid()))
	defer stop()
	var response xgenStackIncidentSnapshot
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &response); err == nil {
		t.Fatal("corrupt incident store was returned as a valid snapshot")
	}
}

func TestXGenStackIncidentBridgeSocketParentMustBeSecure(t *testing.T) {
	unsafe := t.TempDir()
	if err := os.Chmod(unsafe, 0777); err != nil {
		t.Fatal(err)
	}
	if err := validateRootOwnedSocketDirectory(unsafe); err == nil {
		t.Fatal("world-writable bridge directory accepted")
	}
	if err := validateXGenStackIncidentSocketParent(filepath.Join(unsafe, "xhelix-xgenstack-incidents.sock")); err == nil {
		t.Fatal("non-dedicated parent directory accepted")
	}
}
