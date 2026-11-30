package main

import (
	"context"
	"strings"

	"github.com/xhelix/xhelix/pkg/incidentgraph"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/store"
)

// incidentStatsReport builds the `incident.stats` payload (P2b-H).
func incidentStatsReport(eng *lineagescore.Engine, graph incidentgraph.Engine, takeoverStats func() (chain, fallback int64, ok bool), loss map[string]uint64) lineagescore.Report {
	var r lineagescore.Report
	r.Scorer = eng.Stats()
	if takeoverStats != nil {
		c, f, ok := takeoverStats()
		r.Takeover.Present, r.Takeover.KeyedByChain, r.Takeover.KeyedByFallback = ok, c, f
	}
	if graph != nil {
		for _, inc := range graph.Snapshot() {
			r.IncidentGraph.Open++
			if inc.ChainKey != "" {
				r.IncidentGraph.ChainKeyedOpen++
			} else {
				r.IncidentGraph.FallbackKeyOpen++
			}
		}
	}
	r.LossBeside = loss
	r.Claims = lineagescore.ClaimsText
	return r
}

// incidentShow resolves `incident show <chain_id|key>`.
func incidentShow(ctx context.Context, eng *lineagescore.Engine, graph incidentgraph.Engine, hot *store.HotStore, req lineagescore.ShowRequest) lineagescore.ShowReport {
	key := strings.TrimSpace(req.Key)
	out := lineagescore.ShowReport{Key: key}
	if len(key) > 200 {
		out.Notes = append(out.Notes, "key too long")
		return out
	}
	chainID := ""
	if !strings.Contains(key, ":") {
		chainID = key
		key = "c:" + key
		out.Key = key
	} else if strings.HasPrefix(key, "c:") {
		chainID = strings.TrimPrefix(key, "c:")
	}
	lim := req.Limit
	if lim <= 0 || lim > 50 {
		lim = 50
	}
	if n, ok := eng.Narrative(key); ok {
		if len(n.Steps) > lim {
			n.StepOffset = len(n.Steps) - lim
			n.Steps = n.Steps[n.StepOffset:]
		}
		out.Scorer = &n
	} else {
		out.Notes = append(out.Notes, "scorer holds no live state for this key (outside the 1h window, evicted, or never scored)")
	}
	if graph != nil {
		for _, inc := range graph.Snapshot() {
			if inc.ChainKey == key {
				out.Graph = &lineagescore.GraphView{ID: inc.ID, Severity: string(inc.Severity), Intent: string(inc.Intent), Summary: inc.Summary, Evidence: len(inc.Evidence), KeyKind: inc.KeyKind}
				break
			}
		}
	}
	if hot != nil && chainID != "" {
		evs, err := hot.RecentByChain(ctx, chainID, lim)
		if err != nil {
			out.HotNote = "hot store query failed: " + err.Error()
		}
		for _, e := range evs {
			out.Hot = append(out.Hot, lineagescore.HotRow{Time: e.Time, Sensor: e.Sensor, Kind: e.Tags["kind"], PID: e.PID, Comm: e.Comm, Rule: e.Rule})
		}
		if len(evs) == 0 && err == nil {
			out.HotNote = "no stored events carry this chain_id (rows older than the v2 schema or past retention are not returned)"
		}
	} else if chainID == "" {
		out.HotNote = "not a chain key: no per-chain event view"
	}
	return out
}
