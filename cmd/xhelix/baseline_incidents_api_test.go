//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestIncidentAPIRequiresSignatureAndRejectsCallerActor(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "machine:test", ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub}}
	s := baseline.NewScorer(cfg)
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerBehaviorBaselineAPI(server, s, func() error { return nil }, nil, nil, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var response struct {
		Target string                 `json:"target"`
		State  baseline.IncidentState `json:"state"`
	}
	req := map[string]any{"scope": baseline.IncidentScope{Kind: "application", Application: "app"}, "reason": "confirmed abuse", "evidence_id": "alert:1", "actor": "forged"}
	if client.Call("behavior.incident.open", req, &response) == nil {
		t.Fatal("caller actor accepted")
	}
	delete(req, "actor")
	if err := client.Call("behavior.incident.open", req, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.State.Records) != 1 || response.State.Records[0].Actor != "local-root" {
		t.Fatal("missing persisted restriction/authority")
	}
	if client.Call("behavior.incident.release", map[string]any{"incident_id": response.State.Records[0].ID}, &response) == nil {
		t.Fatal("unsigned release accepted")
	}
	now := time.Now().UTC()
	a, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: response.Target, IncidentID: response.State.Records[0].ID, Revision: response.State.Revision, Signer: "reviewer", Reason: "reviewed clean recovery", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("behavior.incident.release", map[string]any{"authorization": a}, &response); err != nil {
		t.Fatal(err)
	}
	if response.State.Revision != 2 || response.State.Records[0].ReleasedAt.IsZero() {
		t.Fatal("release missing from durable store")
	}
	restarted := baseline.NewScorer(cfg)
	if err := restarted.LearningAllowed(&baseline.Subject{Application: "app"}, time.Now()); err != nil {
		t.Fatal(err)
	}
}
