package main

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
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
	}, func(a model.Alert) { audits <- a })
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
	if result.Revision != 1 || result.ApprovedHash == "" || len(audits) != 1 {
		t.Fatal("seal state or audit missing")
	}
}
