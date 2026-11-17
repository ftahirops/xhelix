package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/secrettaint"
)

func TestBehaviorSealRequiresHealthAndExactReview(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1})
	scorer.Score(&baseline.Window{Binary: "app", Hour: now.Add(-2 * time.Hour)}, now)
	scorer.Score(&baseline.Window{Binary: "app", Hour: now}, now)
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	var healthy atomic.Bool
	audits := make(chan model.Alert, 4)
	registerBehaviorBaselineAPI(server, scorer, func() error {
		if !healthy.Load() {
			return fmt.Errorf("loss observed")
		}
		return nil
	}, func(a model.Alert) { audits <- a }, func(fn func() error) error { return fn() }, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var review baseline.Review
	if err := client.Call("behavior.review", nil, &review); err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"hash": review.Hash, "reason": "reviewed workflows", "workflows": []string{"startup"}}
	var result baseline.Review
	if err := client.Call("behavior.seal", req, &result); err == nil {
		t.Fatal("unhealthy promotion accepted")
	}
	healthy.Store(true)
	req["actor"] = "forged-root"
	if err := client.Call("behavior.seal", req, &result); err == nil {
		t.Fatal("caller actor accepted")
	}
	delete(req, "actor")
	if err := client.Call("behavior.seal", req, &result); err != nil {
		t.Fatal(err)
	}
	if result.Revision != 1 || result.ApprovedHash == "" || result.ApprovalReceipt == nil || len(audits) != 1 {
		t.Fatal("seal state or audit missing")
	}
	if result.ApprovalReceipt.Hash == "" {
		t.Fatal("seal response omitted durable receipt hash")
	}
}

func TestSecretTaintAdmissionLossBlocksReviewAndSeal(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1})
	scorer.Score(&baseline.Window{Binary: "app", Hour: now.Add(-2 * time.Hour)}, now)
	scorer.Score(&baseline.Window{Binary: "app", Hour: now}, now)

	taintStore := secrettaint.NewStoreWithCapacity(0, 1)
	taintStore.ObserveTouch(secrettaint.Touch{LineageID: 1, SecretClass: secrettaint.SecretMetadata})
	if taintStore.ObserveTouch(secrettaint.Touch{LineageID: 2, SecretClass: secrettaint.SecretCloudCreds}) {
		t.Fatal("expected test fixture to produce secret-taint admission loss")
	}
	foundation := &foundationContext{SecretTaint: taintStore}
	health := func() error {
		for _, counter := range runtimeLossCounters(nil, nil, nil, foundation) {
			if counter.Lost > 0 {
				return fmt.Errorf("recorded telemetry loss: %s", counter.Name)
			}
		}
		return nil
	}
	barrier := func(fn func() error) error { return secrettaint.AsMemStore(taintStore).WithAdmissionBarrier(fn) }
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerBehaviorBaselineAPI(server, scorer, health, nil, barrier, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var review baseline.Review
	if err := client.Call("behavior.review", nil, &review); err != nil {
		t.Fatal(err)
	}
	if review.Ready || !strings.Contains(strings.Join(review.Blockers, ";"), "secret-taint:lineages") {
		t.Fatalf("secret-taint loss did not make review unready: %+v", review)
	}
	req := map[string]any{"hash": review.Hash, "reason": "reviewed", "workflows": []string{"startup"}}
	if err := client.Call("behavior.seal", req, &review); err == nil || !strings.Contains(err.Error(), "secret-taint:lineages") {
		t.Fatalf("secret-taint loss did not block seal: err=%v", err)
	}
}

func TestBehaviorSealFailsClosedWithoutAdmissionBarrier(t *testing.T) {
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir()})
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerBehaviorBaselineAPI(server, scorer, func() error { return nil }, nil, nil, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var review baseline.Review
	err = client.Call("behavior.seal", map[string]any{"hash": "candidate", "reason": "test"}, &review)
	if err == nil || !strings.Contains(err.Error(), "admission barrier unavailable") {
		t.Fatalf("seal without secret-taint barrier was not rejected: %v", err)
	}
}

func TestBehaviorSealRequiresExactRemoteAnchorBeforeActivation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	baselineDir := t.TempDir()
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: baselineDir, WarmupHours: 1, RequireRemoteApprovalAnchor: true})
	scorer.Score(&baseline.Window{Binary: "app", Hour: now.Add(-2 * time.Hour)}, now)
	scorer.Score(&baseline.Window{Binary: "app", Hour: now}, now)
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	var barrierDepth atomic.Int32
	anchorAvailable := atomic.Bool{}
	anchor := func(_ context.Context, candidateHash, actor, reason, signature string) (baseline.RemoteApprovalAnchor, error) {
		if barrierDepth.Load() != 0 {
			return baseline.RemoteApprovalAnchor{}, fmt.Errorf("anchor ran inside admission barrier")
		}
		if candidateHash == "" || actor != "local-root" || reason != "reviewed workflows" || signature != "" {
			return baseline.RemoteApprovalAnchor{}, fmt.Errorf("wrong approval anchor binding")
		}
		if !anchorAvailable.Load() {
			return baseline.RemoteApprovalAnchor{}, fmt.Errorf("mirror unavailable")
		}
		return baseline.RemoteApprovalAnchor{Version: 1, HostID: "mirror-host", Sequence: 17, TailHashHex: strings.Repeat("a", 64), StoredAt: time.Now().UTC()}, nil
	}
	registerBehaviorBaselineAPI(server, scorer, func() error { return nil }, nil, func(fn func() error) error {
		barrierDepth.Add(1)
		defer barrierDepth.Add(-1)
		return fn()
	}, anchor)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var review baseline.Review
	if err := client.Call("behavior.review", nil, &review); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{"hash": review.Hash, "reason": "reviewed workflows", "workflows": []string{"startup"}}
	if err := client.Call("behavior.seal", request, &review); err == nil || !strings.Contains(err.Error(), "remote behavior approval anchor failed") {
		t.Fatalf("seal without remote receipt succeeded: %v", err)
	}
	if current := scorer.Review(); current.Revision != 0 || current.ApprovalReceipt != nil {
		t.Fatal("failed remote anchor changed the active profile")
	}
	anchorAvailable.Store(true)
	if err := client.Call("behavior.seal", request, &review); err != nil {
		t.Fatal(err)
	}
	if review.Revision != 1 || review.ApprovalReceipt == nil || review.ApprovalReceipt.RemoteApprovalAnchor == nil {
		t.Fatalf("anchored approval receipt missing: %+v", review)
	}
	remote := review.ApprovalReceipt.RemoteApprovalAnchor
	if remote.HostID != "mirror-host" || remote.Sequence != 17 || remote.TailHashHex != strings.Repeat("a", 64) || remote.WarningGap != 0 {
		t.Fatalf("wrong remote receipt was persisted: %+v", remote)
	}
	if audit := scorer.Review(); audit.ApprovalReceipt == nil || audit.ApprovalReceipt.RemoteApprovalAnchor == nil || audit.ApprovalReceipt.RemoteApprovalAnchor.Sequence != remote.Sequence {
		t.Fatal("active profile does not expose durable remote anchor")
	}
}
