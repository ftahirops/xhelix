package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/sensors"
)

// Phase L1 unit learning wiring: a separate baseline.Aggregator in
// UnitLearning mode, its own JSONL store (<baseline>/units), periodic
// clean-window loss sampling, and the behavior.units / behavior.dossier
// LocalAPI methods.

// unitLearningAgg hands the unit aggregator to dispatch's pipeline without
// widening dispatch's signature (same pattern as reputationService).
var unitLearningAgg atomic.Pointer[baseline.Aggregator]

const (
	unitLearningMinRetentionDays = 14
	unitLearningDefaultRetention = 30
	unitLearningDefaultDayBytes  = 48 << 20 // below the 64 MiB evidence read budget
	unitLossSampleInterval       = 30 * time.Second
	unitFlushInterval            = 2 * time.Minute
	unitLearningKeepHours        = 2
	// unitAPIConcurrency bounds behavior.units/behavior.dossier: each call
	// walks up to 90 days of history (twice for a dossier).
	unitAPIConcurrency = 2
)

var unitLearningAuditKeys = []string{
	"baseline.unit_learning.enabled", "baseline.unit_learning.store_dir", "baseline.unit_learning.retention_days",
	"baseline.unit_learning.max_day_bytes", "baseline.unit_learning.max_windows", "baseline.unit_learning.max_bytes",
}

type unitLearning struct {
	agg       *baseline.Aggregator
	store     *baseline.Store
	dir       string
	retention int
}

func unitLearningRetention(days int) int {
	if days <= 0 {
		return unitLearningDefaultRetention
	}
	if days < unitLearningMinRetentionDays {
		return unitLearningMinRetentionDays
	}
	return days
}

// newUnitLearning builds the unit aggregator + store. gate is the intelligence
// gate shared with the signed-intent aggregator; incidents is the persistent
// learning-incident control (nil blocks readiness, not observation).
func newUnitLearning(cfg config.BaselineUnitLearningConfig, baselineDir string, ignore map[string]bool, gate *baselineIntelligenceGate, incidents *baseline.Scorer, log *slog.Logger) (*unitLearning, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	dir := cfg.StoreDir
	if dir == "" {
		dir = filepath.Join(baselineDir, "units")
	}
	if incidents == nil && log != nil {
		log.Warn("unit learning enabled without persistent learning-incident control: every unit window will be excluded and no profile can become ready")
	}
	acfg := baseline.Config{
		UnitLearning: true,
		MaxWindows:   cfg.MaxWindows,
		MaxBytes:     cfg.MaxBytes,
		// Keep the previous hour open until it is two hours old so events
		// still in flight at the boundary land in their window, and the
		// closing loss sample is well past hourEnd+UnitCloseGrace.
		KeepHours:        unitLearningKeepHours,
		IgnoreBinaries:   ignore,
		SubjectGate:      unitSubjectGate(incidents),
		SubjectRangeGate: unitSubjectRangeGate(incidents),
		WorkloadResolver: cageWorkloadResolver(log),
		DenyJudge:        cageDenyJudge, // drop destinations the cage only denied (pkg/cagedeny)
	}
	if gate != nil {
		acfg.RequiredEvidencePolicy = gate.PolicyHash()
		acfg.Evidence = gate.ForEvent
	}
	store, err := baseline.NewStore(dir, log)
	if err != nil {
		return nil, fmt.Errorf("unit learning store: %w", err)
	}
	dayBytes := cfg.MaxDayBytes
	if dayBytes <= 0 {
		dayBytes = unitLearningDefaultDayBytes
	}
	store.SetMaxDayBytes(dayBytes)
	return &unitLearning{agg: baseline.NewAggregator(acfg), store: store, dir: dir, retention: unitLearningRetention(cfg.RetentionDays)}, nil
}

func unitSubjectRangeGate(incidents *baseline.Scorer) func(*baseline.Subject, time.Time, time.Time) error {
	return func(s *baseline.Subject, from, to time.Time) error {
		if incidents == nil {
			return fmt.Errorf("incident admission unavailable without persistent behavior control")
		}
		return incidents.UnitLearningAllowedRange(s, from, to)
	}
}

func unitSubjectGate(incidents *baseline.Scorer) func(*baseline.Subject, time.Time) error {
	return func(s *baseline.Subject, at time.Time) error {
		if incidents == nil {
			return fmt.Errorf("incident admission unavailable without persistent behavior control")
		}
		return incidents.UnitLearningAllowed(s, at)
	}
}

// unitLossSample snapshots every cumulative loss counter relevant to whether
// an observation could have been missed. Output-side counters (alert bus,
// hot/cold store) are excluded: they do not drop events before learning.
func unitLossSample(at time.Time, members []sensors.Sensor, foundation *foundationContext, connTable *connstate.Table, store *baseline.Store) baseline.LossSample {
	s := baseline.LossSample{At: at, Counters: map[string]uint64{}}
	for _, c := range runtimeLossCounters(members, nil, nil, foundation) {
		s.Counters[c.Name] = c.Lost
	}
	for _, m := range members {
		h := m.Health()
		name := "sensor:" + m.Name()
		s.Counters[name+":kernel"] = h.DropKernel
		s.Counters[name+":ringbuf"] = h.DropRingbuf
		s.Counters[name+":consumer"] = h.DropConsumerFull
		s.Counters[name+":decode"] = h.DropDecode
		s.Counters[name+":fork_rate_limited"] = h.DropForkRateLimited
		if h.AttachedPrograms > 0 && !h.KernelLossKnown {
			s.Degraded = append(s.Degraded, name+":kernel_loss_unknown")
		}
		if !h.Healthy {
			s.Degraded = append(s.Degraded, name+":unhealthy")
		}
	}
	if foundation != nil && foundation.FileTaint != nil && !foundation.FileTaint.Stats().Health.Healthy {
		s.Degraded = append(s.Degraded, "attribution:file-taint:unhealthy")
	}
	if connTable != nil {
		s.Counters["connstate:dropped"] = connTable.Stats().Dropped
	}
	if store != nil {
		st := store.Stats()
		s.Counters["baseline-unit:store_dropped"] = st.Dropped
		s.Counters["baseline-unit:store_write_errors"] = st.WriteErr
	}
	return s
}

// run samples loss every 30s and flushes completed windows every 2 min; the
// sample taken immediately before each flush closes those windows' checks.
func (u *unitLearning) run(ctx context.Context, sample func(time.Time) baseline.LossSample, log *slog.Logger) {
	if u == nil {
		return
	}
	u.agg.RecordLossSample(sample(vclockNow()))
	lossT := time.NewTicker(vclockInterval(unitLossSampleInterval))
	flushT := time.NewTicker(vclockInterval(unitFlushInterval))
	pruneT := time.NewTicker(time.Hour)
	defer lossT.Stop()
	defer flushT.Stop()
	defer pruneT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-lossT.C:
			u.agg.RecordLossSample(sample(vclockNow()))
		case <-flushT.C:
			now := vclockNow()
			u.agg.RecordLossSample(sample(now))
			if ready := u.agg.FlushReady(now); len(ready) > 0 {
				u.store.Push(ready)
			}
		case <-pruneT.C:
			if n, _ := u.store.PruneOlderThan(time.Now().UTC().AddDate(0, 0, -u.retention)); n > 0 {
				log.Info("unit learning pruned old files", "count", n)
			}
		}
	}
}

// shutdown persists in-memory windows; the current hour is marked
// incomplete ("flushed_before_window_end").
func (u *unitLearning) shutdown(sample func(time.Time) baseline.LossSample) {
	if u == nil {
		return
	}
	u.agg.RecordLossSample(sample(vclockNow()))
	u.store.WriteSync(u.agg.FlushAll())
	u.store.Stop()
}

var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9:_.@\\-]{1,256}\.service$`)

func reputationNotes(svc *domainrep.Service) baseline.Reputation {
	if svc == nil {
		return nil
	}
	return func(q string) *baseline.ReputationNote {
		v := svc.Lookup(q) // offline feeds only; never contacts an oracle
		if v.Kind != "ip" && v.Kind != "domain" {
			return nil
		}
		if len(v.Lists) == 0 && v.Strength == "none" && !v.NRD && v.DGAScore < domainrep.DGAHigh {
			return nil
		}
		return &baseline.ReputationNote{Query: q, Strength: v.Strength, Lists: v.Lists, Reasons: v.Reasons, DGAScore: v.DGAScore, NRD: v.NRD, Ranked: v.Ranked}
	}
}

type unitAPIResponse struct {
	Enabled bool                  `json:"enabled"`
	Reason  string                `json:"reason,omitempty"`
	Live    *baseline.Stats       `json:"live,omitempty"`
	Store   *baseline.StoreStats  `json:"store,omitempty"`
	Units   *baseline.UnitsReport `json:"units,omitempty"`
	Dossier *baseline.UnitDossier `json:"dossier,omitempty"`
	// UnitNoDigest: this unit's events (since daemon start) that could not
	// be learned because no verified executable digest was available.
	UnitNoDigest uint64 `json:"unit_no_digest,omitempty"`
}

// registerUnitLearningAPI exposes behavior.units and behavior.dossier on the
// root-only daemon socket. Reads are bounded by the lookback (max 90 days)
// and the per-file evidence read budget.
func registerUnitLearningAPI(server *localapi.Server, u *unitLearning, incidents *baseline.Scorer, rep func() *domainrep.Service, disabledReason string) {
	var lookup baseline.IncidentLookup
	if incidents != nil {
		lookup = incidents.OpenLearningIncidentIDs
	}
	disabled := func() (any, error) {
		return unitAPIResponse{Enabled: false, Reason: disabledReason}, nil
	}
	acquire := newUnitAPILimiter(unitAPIConcurrency)
	live := func(r *unitAPIResponse) {
		st := u.agg.Stats()
		ss := u.store.Stats()
		r.Live, r.Store = &st, &ss
	}
	server.RegisterHandler("behavior.units", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if u == nil {
			return disabled()
		}
		release, err := acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		var req struct {
			Days int `json:"days"`
		}
		if len(raw) > 0 && string(raw) != "null" {
			if err := decodeBehaviorRequest(raw, &req); err != nil {
				return nil, err
			}
		}
		report, err := baseline.BuildUnitsReport(baseline.DossierOptions{Dir: u.dir, Days: clampDays(req.Days, u.retention), Incidents: lookup, Now: vclockNow()})
		if err != nil {
			return nil, err
		}
		fillTierCounts(report)
		resp := unitAPIResponse{Enabled: true, Units: report}
		live(&resp)
		return resp, nil
	})
	server.RegisterHandler("behavior.dossier", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if u == nil {
			return disabled()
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
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		req.Unit = strings.TrimSpace(req.Unit)
		if !baseline.IsWorkloadKey(req.Unit) { // a registered workload key is used as is
			if !strings.HasSuffix(req.Unit, ".service") && req.Unit != "" && !strings.Contains(req.Unit, ".") {
				req.Unit += ".service"
			}
			if !unitNamePattern.MatchString(req.Unit) {
				return nil, fmt.Errorf("invalid unit name (want <name>.service or workload:<name>)")
			}
			req.Unit = baseline.UnitTemplate(req.Unit) // instances are learned as their template
		}
		if req.SHA != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(req.SHA) {
			return nil, fmt.Errorf("sha must be 64 lowercase hex characters")
		}
		var svc *domainrep.Service
		if rep != nil {
			svc = rep()
		}
		d, err := baseline.BuildUnitDossier(baseline.DossierOptions{Dir: u.dir, Unit: req.Unit, SHA256: req.SHA, Days: clampDays(req.Days, u.retention), Incidents: lookup, Reputation: reputationNotes(svc), Tier: currentTierEnv(), Now: vclockNow()})
		if err != nil {
			return nil, err
		}
		resp := unitAPIResponse{Enabled: true, Dossier: d}
		live(&resp)
		resp.UnitNoDigest = resp.Live.UnitNoDigest[req.Unit]
		return resp, nil
	})
	registerUnitTierAPI(server, u, lookup, acquire, disabledReason)
	registerReviewAPI(server, u, lookup, acquire, disabledReason)
	registerPolicyAPI(server, u, acquire, disabledReason)
}

// newUnitAPILimiter bounds concurrent history walks; excess calls are
// rejected immediately (never queued) so a client loop cannot pile up IO.
func newUnitAPILimiter(n int) func(context.Context) (func(), error) {
	sem := make(chan struct{}, n)
	return func(ctx context.Context) (func(), error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case sem <- struct{}{}:
			return func() { <-sem }, nil
		default:
			return nil, fmt.Errorf("behavior history query busy (%d in flight); retry", n)
		}
	}
}

func clampDays(days, retention int) int {
	if days <= 0 {
		days = baseline.UnitDefaultLookbackDays
	}
	if days > retention {
		days = retention
	}
	return days
}

func (u *unitLearning) aggregator() *baseline.Aggregator {
	if u == nil {
		return nil
	}
	return u.agg
}
