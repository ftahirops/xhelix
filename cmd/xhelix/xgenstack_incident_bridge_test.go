//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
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
	incidentPath := filepath.Join(cfg.BaselineDir, "learning-incidents.json")
	firstRevisionBytes, err := os.ReadFile(incidentPath)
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
	if err := os.WriteFile(incidentPath, firstRevisionBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &second); err == nil {
		t.Fatal("bridge served a lower previously valid revision after a rollback")
	}
}

func TestXGenStackIncidentBridgeAcceptsOnlyBoundedEmptyObjectRequests(t *testing.T) {
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test"})
	client, stop := startIncidentBridgeTestServer(t, scorer, "machine:test", uint32(os.Geteuid()))
	defer stop()
	var response xgenStackIncidentSnapshot
	for name, params := range map[string]any{
		"null":              nil,
		"actor field":       map[string]any{"actor": "caller"},
		"oversized request": map[string]any{"padding": strings.Repeat("x", maxXGenStackIncidentRequest)},
	} {
		t.Run(name, func(t *testing.T) {
			if err := client.Call(xgenStackIncidentMethod, params, &response); err == nil {
				t.Fatal("bridge accepted a non-empty, null, or oversized request")
			}
		})
	}
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &response); err != nil {
		t.Fatalf("empty object request rejected: %v", err)
	}
	if err := client.Call(xgenStackIncidentMethodV2, map[string]any{"actor": "caller"}, &response); err == nil {
		t.Fatal("v2 bridge accepted caller-controlled fields")
	}
}

func TestXGenStackIncidentBridgeV2BindsFreshnessWithoutChangingV1(t *testing.T) {
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test"})
	client, stop := startIncidentBridgeTestServer(t, scorer, "machine:test", uint32(os.Geteuid()))
	defer stop()
	var v1, v2 xgenStackIncidentSnapshot
	if err := client.Call(xgenStackIncidentMethod, map[string]any{}, &v1); err != nil {
		t.Fatal(err)
	}
	if err := client.Call(xgenStackIncidentMethodV2, map[string]any{}, &v2); err != nil {
		t.Fatal(err)
	}
	if v1.Schema != xgenStackIncidentSchema || v1.ValidUntil != nil {
		t.Fatalf("v1 response contract changed: %+v", v1)
	}
	legacyCanonical, err := json.Marshal(struct {
		Domain       string                         `json:"domain"`
		Schema       string                         `json:"schema"`
		Target       string                         `json:"target"`
		Revision     uint64                         `json:"revision"`
		StateHash    string                         `json:"state_hash"`
		ObservedAt   time.Time                      `json:"observed_at"`
		Restrictions []xgenStackIncidentRestriction `json:"restrictions"`
	}{"xhelix.xgenstack.incident-snapshot.v1", v1.Schema, v1.Target, v1.Revision, v1.StateHash, v1.ObservedAt, append([]xgenStackIncidentRestriction(nil), v1.Restrictions...)})
	if err != nil {
		t.Fatal(err)
	}
	legacyDigest := sha256.Sum256(legacyCanonical)
	if v1.SnapshotHash != hex.EncodeToString(legacyDigest[:]) {
		t.Fatalf("v1 hash changed from its pre-v2 contract: got=%s legacy=%s canonical=%s", v1.SnapshotHash, hex.EncodeToString(legacyDigest[:]), legacyCanonical)
	}
	if v2.Schema != xgenStackIncidentSchemaV2 || v2.ValidUntil == nil || v2.ValidUntil.Sub(v2.ObservedAt) != xgenStackIncidentFreshness {
		t.Fatalf("v2 freshness contract invalid: %+v", v2)
	}
	computed, err := xgenStackIncidentSnapshotHash(v2)
	if err != nil || computed != v2.SnapshotHash {
		t.Fatalf("v2 hash did not bind freshness: computed=%s snapshot=%s err=%v", computed, v2.SnapshotHash, err)
	}
	changed := *v2.ValidUntil
	changed = changed.Add(time.Second)
	v2.ValidUntil = &changed
	if _, err := xgenStackIncidentSnapshotHash(v2); err == nil {
		t.Fatal("v2 hash accepted a deadline that violates its freshness contract")
	}
	v2.ValidUntil = nil
	if _, err := xgenStackIncidentSnapshotHash(v2); err == nil {
		t.Fatal("v2 hash accepted a missing freshness deadline")
	}
	v2.Schema = "xhelix.behavior.incidents.v3"
	if _, err := xgenStackIncidentSnapshotHash(v2); err == nil {
		t.Fatal("snapshot hash silently accepted an unsupported schema")
	}
}

func TestXGenStackIncidentBridgeV2ConcurrentSocketReadsRemainBoundedAndConsistent(t *testing.T) {
	baselineDir := t.TempDir()
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: baselineDir, ApprovalTarget: "machine:test"})
	path := filepath.Join(t.TempDir(), "bridge.sock")
	server := localapi.NewServer(path,
		localapi.OptionAllowUIDs(uint32(os.Geteuid())),
		localapi.OptionMaxConnections(8),
		localapi.OptionIOTimeout(2*time.Second),
		localapi.OptionMaxFrameSize(maxXGenStackIncidentFrame),
	)
	registerXGenStackIncidentBridge(server, scorer, "machine:test")
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	type result struct {
		snapshot xgenStackIncidentSnapshot
		err      error
	}
	results := make(chan result, 4)
	for i := 0; i < cap(results); i++ {
		go func() {
			client, err := localapi.Dial(path)
			if err != nil {
				results <- result{err: err}
				return
			}
			defer client.Close()
			var snapshot xgenStackIncidentSnapshot
			err = client.Call(xgenStackIncidentMethodV2, map[string]any{}, &snapshot)
			results <- result{snapshot: snapshot, err: err}
		}()
	}
	for i := 0; i < cap(results); i++ {
		got := <-results
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.snapshot.Target != "machine:test" || got.snapshot.Revision != 0 || got.snapshot.ValidUntil == nil {
			t.Fatalf("concurrent response lost target/revision/freshness: %+v", got.snapshot)
		}
		hash, err := xgenStackIncidentSnapshotHash(got.snapshot)
		if err != nil || hash != got.snapshot.SnapshotHash {
			t.Fatalf("concurrent response hash mismatch: %v", err)
		}
	}
}

func TestXGenStackIncidentBridgeRejectsOversizedFramePrefixWithoutBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bridge.sock")
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test"})
	server := localapi.NewServer(path,
		localapi.OptionAllowUIDs(uint32(os.Geteuid())),
		localapi.OptionMaxFrameSize(maxXGenStackIncidentFrame),
	)
	registerXGenStackIncidentBridge(server, scorer, "machine:test")
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], maxXGenStackIncidentFrame+1)
	if _, err := conn.Write(prefix[:]); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	_, err = conn.Read(one[:])
	if err != io.EOF {
		t.Fatalf("oversized prefixed frame was not rejected before body: read err=%v", err)
	}
}

func TestXGenStackIncidentSnapshotHashCanonicalizesRestrictionOrderAndBindsTargetRevision(t *testing.T) {
	observed := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	snapshot := xgenStackIncidentSnapshot{
		Schema: xgenStackIncidentSchema, Target: "machine:a", Revision: 7,
		StateHash: strings.Repeat("a", 64), ObservedAt: observed,
		Restrictions: []xgenStackIncidentRestriction{
			{ID: "z", Scope: baseline.IncidentScope{Kind: "host"}, State: "active", OpenedAt: observed},
			{ID: "a", Scope: baseline.IncidentScope{Kind: "application", Application: "payments"}, State: "released", OpenedAt: observed},
		},
	}
	hash, err := xgenStackIncidentSnapshotHash(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Restrictions[0], snapshot.Restrictions[1] = snapshot.Restrictions[1], snapshot.Restrictions[0]
	reorderedHash, err := xgenStackIncidentSnapshotHash(snapshot)
	if err != nil || reorderedHash != hash {
		t.Fatalf("restriction ordering changed canonical digest: %s != %s, err=%v", reorderedHash, hash, err)
	}
	snapshot.Target = "machine:b"
	targetHash, _ := xgenStackIncidentSnapshotHash(snapshot)
	snapshot.Target = "machine:a"
	snapshot.Revision++
	revisionHash, _ := xgenStackIncidentSnapshotHash(snapshot)
	if targetHash == hash || revisionHash == hash {
		t.Fatal("snapshot digest did not bind exact target and revision")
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
	if err == nil {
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
