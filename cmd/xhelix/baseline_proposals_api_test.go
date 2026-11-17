//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestProposalAPIKeepsObservationSeparateFromSignedAdmission(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: dir, RequireSignedApprovals: true, ApprovalTarget: "node", ApprovalKeys: map[string]ed25519.PublicKey{"operator": pub}, WarmupHours: 1})
	now := time.Now().UTC().Truncate(time.Hour)
	subject := &baseline.Subject{Application: "nginx", Version: "release2", IdentitySource: "declaration"}
	var profileID string
	for i := 3; i >= 2; i-- {
		w := baseline.Window{Binary: "nginx", Subject: subject, Hour: now.Add(-time.Duration(i) * time.Hour), Events: 10, Peers: map[string]uint64{"tcp://127.0.0.1:8080": 10}}
		profileID = baseline.ProfileKey(&w)
		f, err := os.OpenFile(filepath.Join(dir, w.Hour.Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(f).Encode(w); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerBehaviorBaselineAPI(server, s, func() error { return nil }, nil, func(fn func() error) error { return fn() }, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req := map[string]any{"profile_id": profileID, "from": now.Add(-3 * time.Hour), "until": now.Add(-time.Hour), "reason": "new release", "evidence_id": "recording:test", "actor": "forged"}
	var proposal baseline.Proposal
	if client.Call("behavior.proposal.create", req, &proposal) == nil {
		t.Fatal("caller supplied actor accepted")
	}
	delete(req, "actor")
	if err := client.Call("behavior.proposal.create", req, &proposal); err != nil {
		t.Fatal(err)
	}
	if proposal.Actor != "local-root" || s.Stats(now).Binaries != 0 {
		t.Fatal("proposal changed active permissions or actor")
	}
	var review baseline.Review
	if err := client.Call("behavior.review", map[string]any{"proposal_ids": []string{proposal.ID}}, &review); err != nil {
		t.Fatal(err)
	}
	if !review.Ready || len(review.Binaries) != 1 {
		t.Fatalf("new workload not reviewable: %+v", review)
	}
	at := time.Now().UTC()
	a, err := baseline.SignAuthorization(baseline.Authorization{ProposalIDs: []string{proposal.ID}, Target: review.Target, Hash: review.Hash, Signer: "operator", Reason: "reviewed release workflows", Workflows: []string{"startup", "request"}, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("behavior.seal", map[string]any{"authorization": a}, &review); err != nil {
		t.Fatal(err)
	}
	var listing struct {
		Proposals []baseline.ProposalStatus `json:"proposals"`
	}
	if err := client.Call("behavior.proposals", nil, &listing); err != nil {
		t.Fatal(err)
	}
	if len(listing.Proposals) != 1 || listing.Proposals[0].Status != "admitted" {
		t.Fatal("signed admission receipt missing")
	}
}
