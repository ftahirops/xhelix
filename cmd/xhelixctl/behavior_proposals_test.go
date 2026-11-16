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
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestProposalCLIAdmissionAndSignedRejection(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "operator.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	s := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: dir, RequireSignedApprovals: true, ApprovalTarget: "node", ApprovalKeys: map[string]ed25519.PublicKey{"operator": pub}, WarmupHours: 1})
	now := time.Now().UTC().Truncate(time.Hour)
	subject := &baseline.Subject{Application: "app", Version: "r2", IdentitySource: "declaration"}
	profileID := ""
	for i := 3; i >= 2; i-- {
		w := baseline.Window{Binary: "php", Subject: subject, Hour: now.Add(-time.Duration(i) * time.Hour), Events: 10, Peers: map[string]uint64{"tcp://127.0.0.1:5432": 1}}
		profileID = baseline.ProfileKey(&w)
		f, err := os.OpenFile(filepath.Join(dir, w.Hour.Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(f).Encode(w); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	path := filepath.Join(dir, "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("behavior.proposal.create", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var req baseline.ProposalRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		return s.BuildProposal(ctx, req, "local-root")
	})
	server.RegisterHandler("behavior.proposals", func(context.Context, json.RawMessage) (any, error) {
		rev, ps, err := s.Proposals()
		return behaviorProposalResponse{Target: "node", Revision: rev, Proposals: ps}, err
	})
	server.RegisterHandler("behavior.proposal.reject", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Authorization baseline.ProposalRejection `json:"authorization"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if err := s.RejectProposal(req.Authorization); err != nil {
			return nil, err
		}
		rev, ps, err := s.Proposals()
		return behaviorProposalResponse{Target: "node", Revision: rev, Proposals: ps}, err
	})
	server.RegisterHandler("behavior.review", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Changes     []baseline.PermissionChange `json:"changes"`
			ProposalIDs []string                    `json:"proposal_ids"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		return s.ReviewAdmissions(req.Changes, req.ProposalIDs)
	})
	server.RegisterHandler("behavior.seal", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Authorization baseline.Authorization `json:"authorization"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if err := s.SealAuthorized(req.Authorization); err != nil {
			return nil, err
		}
		return s.Review(), nil
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	run := func(args ...string) []byte {
		t.Helper()
		cmd := newBehaviorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(args, "--sock", path))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("CLI error: %v output=%s", err, &out)
		}
		return out.Bytes()
	}
	create := func() baseline.Proposal {
		t.Helper()
		raw := run("proposal", "create", "--profile-id", profileID, "--from", now.Add(-3*time.Hour).Format(time.RFC3339), "--until", now.Add(-time.Hour).Format(time.RFC3339), "--reason", "review new release", "--evidence-id", "recording:test")
		var p baseline.Proposal
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := create()
	var review baseline.Review
	if err := json.Unmarshal(run("review", "--proposal", p.ID), &review); err != nil {
		t.Fatal(err)
	}
	run("seal", "--proposal", p.ID, "--review-hash", review.Hash, "--reason", "reviewed workflows", "--workflow", "startup,request", "--key", keyPath, "--signer", "operator")
	_, statuses, err := s.Proposals()
	if err != nil || statuses[0].Status != "admitted" {
		t.Fatal("CLI did not admit exact proposal", err)
	}
	second := create()
	// Revision 2 is the second immutable proposal; admission needs no second status write.
	run("proposal", "reject", "--proposal-id", second.ID, "--review-revision", "2", "--reason", "unexplained broad access", "--key", keyPath, "--signer", "operator")
	_, statuses, err = s.Proposals()
	if err != nil || len(statuses) != 2 || statuses[1].Status != "rejected" {
		t.Fatal("CLI did not persist signed rejection", err)
	}
}
