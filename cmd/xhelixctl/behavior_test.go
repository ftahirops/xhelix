package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func TestBehaviorCLIProducesBoundSignedApproval(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "operator.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv)), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("behavior.review", func(context.Context, json.RawMessage) (any, error) {
		return baseline.Review{Hash: "reviewed", Target: "node", Ready: true, RequiresSignature: true}, nil
	})
	received := make(chan baseline.Authorization, 1)
	server.RegisterHandler("behavior.seal", func(_ context.Context, raw json.RawMessage) (any, error) {
		var request struct {
			Authorization baseline.Authorization `json:"authorization"`
		}
		if err := json.Unmarshal(raw, &request); err != nil {
			return nil, err
		}
		if err := baseline.VerifyAuthorization(request.Authorization, map[string]ed25519.PublicKey{"operator": pub}, "node", time.Now()); err != nil {
			return nil, err
		}
		if request.Authorization.Hash != "reviewed" {
			return nil, fmt.Errorf("wrong candidate")
		}
		received <- request.Authorization
		return baseline.Review{Revision: 1, ApprovedHash: "sealed"}, nil
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	cmd := newBehaviorCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"seal", "--sock", path, "--review-hash", "reviewed", "--reason", "tested workflow", "--workflow", "startup,request", "--key", keyPath, "--signer", "operator"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	select {
	case auth := <-received:
		if len(auth.Workflows) != 2 || auth.Reason != "tested workflow" {
			t.Fatal("review metadata changed")
		}
	default:
		t.Fatal("approval not delivered")
	}
	if !json.Valid(output.Bytes()) {
		t.Fatalf("invalid output: %s", &output)
	}
}

func TestBehaviorIntelligenceCLIShowsReadiness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("behavior.intelligence", func(context.Context, json.RawMessage) (any, error) {
		return map[string]any{"required": true, "ready": false, "blockers": []string{"required intelligence missing: static:operator"}}, nil
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	cmd := newBehaviorCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"intelligence", "--sock", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Required, Ready bool
		Blockers        []string
	}
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Required || got.Ready || len(got.Blockers) != 1 {
		t.Fatal("readiness details lost", output.String())
	}
}

func TestBehaviorLearningCLIReportsMandatoryAttribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("behavior.learning", func(context.Context, json.RawMessage) (any, error) {
		return map[string]any{"authenticated_attribution_required": true, "legacy_familiarity_authorized": false}, nil
	})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	cmd := newBehaviorCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"learning", "--sock", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Required bool `json:"authenticated_attribution_required"`
		Legacy   bool `json:"legacy_familiarity_authorized"`
	}
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Required || got.Legacy {
		t.Fatal("CLI lost attribution policy", output.String())
	}
}
