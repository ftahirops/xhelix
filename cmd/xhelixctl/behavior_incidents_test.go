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
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestIncidentCLISignsExactReviewedRevision(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "reviewer.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	s := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: dir, ApprovalTarget: "node", ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub}})
	r, err := s.OpenLearningIncident(baseline.IncidentScope{Kind: "host"}, "root", "incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("behavior.incidents", func(context.Context, json.RawMessage) (any, error) {
		state, err := s.IncidentState()
		return behaviorIncidentResponse{Target: "node", State: state}, err
	})
	calls := 0
	server.RegisterHandler("behavior.incident.release", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Authorization baseline.IncidentRelease `json:"authorization"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Error("private key sent to daemon")
		}
		if err := s.ReleaseLearningIncident(req.Authorization); err != nil {
			return nil, err
		}
		calls++
		state, err := s.IncidentState()
		return behaviorIncidentResponse{Target: "node", State: state}, err
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	for _, revision := range []uint64{99, 1} {
		cmd := newBehaviorCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs([]string{"incident", "release", "--sock", path, "--incident-id", r.ID, "--review-revision", strconv.FormatUint(revision, 10), "--key", keyPath, "--signer", "reviewer", "--reason", "reviewed recovery"})
		err := cmd.Execute()
		if revision == 99 && err == nil {
			t.Fatal("CLI silently signed changed revision")
		}
		if revision == 1 && (err != nil || !json.Valid(output.Bytes())) {
			t.Fatalf("signed release failed: %v output=%s", err, &output)
		}
	}
	if calls != 1 || s.LearningAllowed(nil, time.Now()) != nil {
		t.Fatal("signed release did not clear active learning freeze")
	}
}
