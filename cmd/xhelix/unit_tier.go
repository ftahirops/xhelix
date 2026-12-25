package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/assetclass"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/brandcheck"
	"github.com/xhelix/xhelix/pkg/cdndetect"
	"github.com/xhelix/xhelix/pkg/cloudmeta"
	"github.com/xhelix/xhelix/pkg/destclass"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/knowngood"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L3 wiring: the tier engine runs over the unit-learning history on
// its own goroutine (never on the event path, never blocking loss sampling)
// and logs first sight / tier changes to <units>/tier/items-*.jsonl.

const (
	tierRunInterval     = time.Hour
	tierFirstRunDelay   = 5 * time.Minute
	tierItemLogSubdir   = "tier"
	tierItemLogMaxBytes = 64 << 20
)

// unitSNICaptureActive is set when the dpi ClientHello sniffer started,
// read when the pipeline is built (same pattern as unitLearningAgg).
var unitSNICaptureActive atomic.Bool

// unitSNICaptureSince is the dpi sniffer start (unix nanos): only flows whose
// connect row was created after it count as SNI-observed.
var unitSNICaptureSince atomic.Int64

func unitSNICaptureSinceTime() time.Time {
	if n := unitSNICaptureSince.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

// newTierEnv builds the offline signal hooks. rep may return nil (reputation
// disabled), which the rubric reports as "signal unavailable".
func newTierEnv(rep func() *domainrep.Service) *baseline.TierEnv {
	dc := destclass.New()
	kg := knowngood.NewDefault()
	ac := assetclass.NewStaticResolver()
	brand := brandcheck.NewDetector(brandcheck.Config{}, nil)
	owner := &tier.DpkgOwnership{}
	return &baseline.TierEnv{
		Reputation: func(ip string, names []string) *tier.Reputation {
			if rep == nil {
				return nil
			}
			svc := rep()
			if svc == nil {
				return nil
			}
			return mergeReputation(svc, ip, names)
		},
		DestClass: func(ip net.IP, host string, port uint16) (string, string) {
			if ip == nil {
				return "", ""
			}
			d := dc.Classify(ip, host, port)
			return string(d.Class), d.Source
		},
		KnownGood: func(host string) (string, string, bool) {
			e, ok := kg.Lookup(host, 0)
			return e.Confidence, e.Category, ok
		},
		HostClass: func(ip, sni string, port uint16) string {
			return string(ac.ClassifyHost(ip, sni, port))
		},
		CDNProvider: func(ip string) string {
			if p := cdndetect.LookupProviderString(ip); p != cdndetect.ProviderUnknown {
				return string(p)
			}
			return ""
		},
		Brand: func(name string) (bool, string) {
			m := brand.Classify(name)
			if m.Family != brandcheck.FamilyNone && m.Severity >= brandcheck.SeverityHigh {
				return true, string(m.Family) + " of " + m.Brand
			}
			return false, ""
		},
		IsMetadata: func(ip string) bool {
			_, ok := cloudmeta.IsMetadataIP(ip)
			return ok
		},
		PackageOwned:      owner.Owned,
		PrefetchOwnership: owner.Prefetch,
	}
}

// mergeReputation merges offline verdicts (Lookup: feeds, DGA, cached
// oracle results; it never queries an oracle) for the IP and every name.
func mergeReputation(svc *domainrep.Service, ip string, names []string) *tier.Reputation {
	r := &tier.Reputation{Ranked: true}
	lists, cats, oracles := map[string]bool{}, map[string]bool{}, map[string]bool{}
	rank := 0
	domains := 0
	for _, q := range append([]string{ip}, names...) {
		v := svc.Lookup(q)
		for _, l := range v.Lists {
			lists[l] = true
		}
		for _, c := range v.Categories() {
			cats[c] = true
		}
		blocked := 0
		for _, o := range v.Oracle {
			if o.Blocked {
				blocked++
				oracles[o.Oracle] = true
			}
		}
		if blocked > r.OracleBlocked {
			r.OracleBlocked = blocked
		}
		if v.DGAScore > r.DGAScore && v.Kind == "domain" {
			r.DGAScore = v.DGAScore
		}
		r.NRD = r.NRD || v.NRD
		if v.Kind == "domain" {
			domains++
			r.RankLoaded = r.RankLoaded || v.RankLoaded
			r.Ranked = r.Ranked && v.Ranked
		}
		if s := map[string]int{"weak": 1, "moderate": 2, "strong": 3}[v.Strength]; s > rank {
			rank, r.Strength = s, v.Strength
		}
	}
	if domains == 0 {
		r.Ranked = false
	}
	r.Lists, r.Categories, r.OracleBy = sortedKeys(lists), sortedKeys(cats), sortedKeys(oracles)
	if r.Strength == "" {
		r.Strength = "none"
	}
	return r
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// newTierRunner opens the item log (fail closed on a chain that does not
// verify) and builds the runner. emit should publish to the alert bus only
// (never the response engine: tiering is evidence, not enforcement).
func newTierRunner(u *unitLearning, env *baseline.TierEnv, incidents *baseline.Scorer, emit func(model.Alert), log *slog.Logger) *baseline.TierRunner {
	if u == nil {
		return nil
	}
	r := &baseline.TierRunner{Dir: u.dir, Days: clampDays(baseline.UnitDefaultLookbackDays, u.retention), Env: env, Emit: emit}
	if incidents != nil {
		r.Incidents = incidents
	}
	l, err := tier.OpenItemLog(filepath.Join(u.dir, tierItemLogSubdir), tier.LogOptions{
		MaxTotalBytes: tierItemLogMaxBytes,
		Retention:     time.Duration(u.retention) * 24 * time.Hour,
	})
	if err != nil {
		r.LogErr = err
		if log != nil {
			log.Error("tier item log unavailable; tiering continues without appending (fail closed)", "err", err)
		}
	} else {
		r.Log = l
	}
	return r
}

// runTiers runs the tier engine hourly (first run after a short delay so the
// first flushed windows are on disk).
func runTiers(ctx context.Context, r *baseline.TierRunner, log *slog.Logger) {
	if r == nil {
		return
	}
	t := time.NewTimer(tierFirstRunDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			st := r.Run(now.UTC())
			if log != nil {
				log.Info("tier run", "units", st.Units, "profiles", st.Profiles, "items", st.Items, "records", st.Records,
					"new_critical", st.NewCritical, "incident_errors", st.IncidentErrors, "duration_ms", st.DurationMS, "errors", len(st.Errors))
			}
			t.Reset(tierRunInterval)
		}
	}
}

// unitTiering hands the runner/env to the behavior.* handlers.
type unitTiering struct {
	runner *baseline.TierRunner
	env    *baseline.TierEnv
	dir    string
}

var unitTierState atomic.Pointer[unitTiering]

// currentTierEnv returns the env with the item log's sticky-CRITICAL state,
// or nil when tiering is not running (dossier stays untiered).
func currentTierEnv() *baseline.TierEnv {
	t := unitTierState.Load()
	if t == nil || t.env == nil {
		return nil
	}
	env := *t.env
	env.Sticky = t.runner.Sticky
	return &env
}

// fillTierCounts stamps the last periodic run's tier counts into a units
// report (cheap: no history walk).
func fillTierCounts(rep *baseline.UnitsReport) {
	t := unitTierState.Load()
	if t == nil || rep == nil {
		return
	}
	last := t.runner.Last()
	if last.At.IsZero() {
		return
	}
	for _, u := range rep.Units {
		for _, p := range u.Profiles {
			p.TierCounts, p.TieredAt = t.runner.Counts(u.Unit, p.SHA256), last.At
		}
	}
}

type unitItemsResponse struct {
	Enabled  bool                   `json:"enabled"`
	Reason   string                 `json:"reason,omitempty"`
	Unit     string                 `json:"unit,omitempty"`
	Rubric   string                 `json:"rubric,omitempty"`
	Filter   string                 `json:"tier_filter,omitempty"`
	Counts   map[string]int         `json:"counts,omitempty"`
	Items    []*baseline.TieredItem `json:"items"`
	Log      *tier.LogStats         `json:"item_log,omitempty"`
	LogError string                 `json:"item_log_error,omitempty"`
	LastRun  *baseline.TierRunStats `json:"last_run,omitempty"`
	History  []string               `json:"history_errors,omitempty"`
}

type itemLogVerifyResponse struct {
	Enabled bool                   `json:"enabled"`
	Reason  string                 `json:"reason,omitempty"`
	Verify  *tier.VerifyResult     `json:"verify,omitempty"`
	Log     *tier.LogStats         `json:"item_log,omitempty"`
	LastRun *baseline.TierRunStats `json:"last_run,omitempty"`
}

func (t *unitTiering) logInfo() (*tier.LogStats, string, *baseline.TierRunStats) {
	var ls *tier.LogStats
	errStr := ""
	if t.runner.Log != nil {
		s := t.runner.Log.Stats()
		ls = &s
	}
	if t.runner.LogErr != nil {
		errStr = t.runner.LogErr.Error()
	}
	last := t.runner.Last()
	if last.At.IsZero() {
		return ls, errStr, nil
	}
	return ls, errStr, &last
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// normalizeUnitArg applies the behavior.dossier unit/sha validation.
func normalizeUnitArg(unit, sha string) (string, error) {
	unit = strings.TrimSpace(unit)
	if baseline.IsWorkloadKey(unit) { // registered workload: not a unit name
		if sha != "" && !shaPattern.MatchString(sha) {
			return "", fmt.Errorf("sha must be 64 lowercase hex characters")
		}
		return unit, nil
	}
	if !strings.HasSuffix(unit, ".service") && unit != "" && !strings.Contains(unit, ".") {
		unit += ".service"
	}
	if !unitNamePattern.MatchString(unit) {
		return "", fmt.Errorf("invalid unit name (want <name>.service or workload:<name>)")
	}
	if sha != "" && !shaPattern.MatchString(sha) {
		return "", fmt.Errorf("sha must be 64 lowercase hex characters")
	}
	return baseline.UnitTemplate(unit), nil
}

// registerUnitTierAPI exposes behavior.items and behavior.itemlog.verify on
// the root-only daemon socket. Both share the behavior history limiter.
func registerUnitTierAPI(server *localapi.Server, u *unitLearning, lookup baseline.IncidentLookup, acquire func(context.Context) (func(), error), disabledReason string) {
	disabled := func(reason string) unitItemsResponse {
		return unitItemsResponse{Enabled: false, Reason: reason, Items: []*baseline.TieredItem{}}
	}
	server.RegisterHandler("behavior.items", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if u == nil {
			return disabled(disabledReason), nil
		}
		t := unitTierState.Load()
		if t == nil {
			return disabled("tier engine not running"), nil
		}
		release, err := acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		var req struct {
			Unit string `json:"unit"`
			SHA  string `json:"sha"`
			Days int    `json:"days"`
			Tier string `json:"tier"`
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		unit, err := normalizeUnitArg(req.Unit, req.SHA)
		if err != nil {
			return nil, err
		}
		var filter tier.Tier
		if req.Tier != "" {
			if filter, err = tier.ParseTier(req.Tier); err != nil {
				return nil, err
			}
		}
		d, err := baseline.BuildUnitDossier(baseline.DossierOptions{Dir: u.dir, Unit: unit, SHA256: req.SHA, Days: clampDays(req.Days, u.retention), Incidents: lookup, Tier: currentTierEnv(), Now: vclockNow()})
		if err != nil {
			return nil, err
		}
		resp := unitItemsResponse{Enabled: true, Unit: unit, Rubric: tier.RubricVersion, Counts: map[string]int{}, Items: []*baseline.TieredItem{}, History: d.HistoryErrors}
		if filter != tier.Untiered {
			resp.Filter = filter.String()
		}
		for _, p := range d.Profiles {
			for _, it := range p.Items {
				resp.Counts[it.Tier.String()]++
				if filter == tier.Untiered || it.Tier == filter {
					resp.Items = append(resp.Items, it)
				}
			}
		}
		sort.SliceStable(resp.Items, func(i, j int) bool {
			a, b := resp.Items[i], resp.Items[j]
			if a.Tier != b.Tier {
				return a.Tier > b.Tier
			}
			if a.SHA256 != b.SHA256 {
				return a.SHA256 < b.SHA256
			}
			return a.Key < b.Key
		})
		resp.Log, resp.LogError, resp.LastRun = t.logInfo()
		return resp, nil
	})
	server.RegisterHandler("behavior.itemlog.verify", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if u == nil {
			return itemLogVerifyResponse{Enabled: false, Reason: disabledReason}, nil
		}
		t := unitTierState.Load()
		if t == nil {
			return itemLogVerifyResponse{Enabled: false, Reason: "tier engine not running"}, nil
		}
		release, err := acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		res, err := tier.Verify(filepath.Join(t.dir, tierItemLogSubdir))
		if err != nil {
			return nil, err
		}
		resp := itemLogVerifyResponse{Enabled: true, Verify: &res}
		resp.Log, _, resp.LastRun = t.logInfo()
		return resp, nil
	})
}
