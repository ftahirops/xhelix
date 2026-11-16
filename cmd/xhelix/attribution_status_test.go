package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestLearningStatusReportsUnknownExclusionsWithoutClaimingCoverage(t *testing.T) {
	a := baseline.NewAggregator(baseline.Config{RequireAuthenticatedAttribution: true})
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Image = "app"
	a.Observe(e)
	legacy, err := autobaseline.New(autobaseline.Options{ObservationOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	registerLearningAttributionAPI(server, a, legacy, false)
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
		Required   bool           `json:"authenticated_attribution_required"`
		Configured bool           `json:"identity_configured"`
		Legacy     bool           `json:"legacy_familiarity_authorized"`
		Mode       string         `json:"legacy_mode"`
		Stats      baseline.Stats `json:"aggregation"`
	}
	if err := client.Call("behavior.learning", nil, &response); err != nil {
		t.Fatal(err)
	}
	if !response.Required || response.Configured || response.Legacy || response.Mode != "record" || response.Stats.AttributionExcluded != 1 {
		raw, _ := json.Marshal(response)
		t.Fatal(string(raw))
	}
}
func TestUnattributedWindowsDoNotEmitBehavioralDeviationAlerts(t *testing.T) {
	s := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), RequireAuthenticatedIdentity: true})
	w := &baseline.Window{Binary: "unbound", Hour: time.Now().UTC(), Events: 1, Endpoints: map[string]uint64{"observed": 1}}
	emitted := 0
	scoreOneWindow(slog.New(slog.NewTextHandler(io.Discard, nil)), s, nil, w, func(model.Alert) { emitted++ })
	if emitted != 0 {
		t.Fatal("unknown attribution was labeled behavioral deviation")
	}
	if len(s.Review().Binaries) != 0 {
		t.Fatal("unknown window created trusted baseline")
	}
}
