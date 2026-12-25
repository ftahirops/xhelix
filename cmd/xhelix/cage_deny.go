package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedeny"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
)

// The cage deny marker's userspace half (pkg/cagedeny): the daemon polls the
// kernel's verdict counters, reports denials as events attributed to the
// workload (rate limited per workload), and tells the learner which
// destinations the cage only ever denied so a compromised workload's blocked
// attempts are not learned as normal behaviour.

const cageDenyPollInterval = 2 * time.Second

// cageDenyLedger is set when the ledger starts (an enforcing eBPF cage
// backend). The learner's judge reads it late, so the order in which the
// aggregator and the cage are built does not matter.
var cageDenyLedger atomic.Pointer[cagedeny.Ledger]

// cageDenyJudge is baseline.Config.DenyJudge. It returns an untyped nil
// interface when no ledger runs, so "no judge" is never a typed nil.
func cageDenyJudge() baseline.DenyJudge {
	if l := cageDenyLedger.Load(); l != nil {
		return l
	}
	return nil
}

// startCageDeny starts the poller. guard may not be enforcing: then nothing
// can be denied by the cage and no ledger runs (stated in the API reply).
func startCageDeny(ctx context.Context, srv *localapi.Server, guard func() egressguard.Guard, armer *cagearm.Armer, events chan<- model.Event, host string, cc config.CageConfig, log *slog.Logger) {
	srv.RegisterHandler("cage.denied", func(context.Context, json.RawMessage) (any, error) {
		l := cageDenyLedger.Load()
		if l == nil {
			return nil, errors.New("the cage deny ledger is not running (no enforcing eBPF egress backend in this daemon)")
		}
		return l.Status(), nil
	})
	g := guard()
	if g == nil || g.Mode() != egressguard.ModeEnforce {
		log.Info("cage deny ledger not started: the egress guard is not in enforce mode")
		return
	}
	src, ok := g.(cagedeny.Source)
	if !ok {
		log.Warn("cage deny ledger not started: the egress guard cannot report verdicts")
		return
	}
	l := cagedeny.New(cagedeny.Config{
		Source:    src,
		Owners:    armer.SliceOwners,
		StatePath: filepath.Join(cagearm.DefaultDir, "denyledger.state"),
		BootID:    hostBootID,
		// UDP twin refusal alert threshold (cage.twin_threshold / _window_seconds).
		TwinThreshold: cc.TwinThreshold,
		TwinWindow:    time.Duration(cc.TwinWindowSeconds) * time.Second,
	})
	cageDenyLedger.Store(l)
	go func() {
		defer l.Flush()
		t := time.NewTicker(cageDenyPollInterval)
		defer t.Stop()
		lastErr := ""
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			evs, err := l.Poll()
			if err != nil {
				// Visible in `cage denied`/health; logged once per distinct error.
				if msg := err.Error(); msg != lastErr {
					log.Warn("cage deny ledger: cannot read the kernel verdict counters", "err", err)
					lastErr = msg
				}
				continue
			}
			lastErr = ""
			for _, e := range evs {
				select {
				case events <- cagedeny.ToModel(e, host):
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	log.Info("cage deny ledger started", "poll", cageDenyPollInterval)
}

// isCageDenyAlert reports the repeated-denials alert. It bypasses the
// per-lineage verdict scoring (like the telemetry-health alerts): the ledger
// event has no process or lineage (it is the kernel's account of what a whole
// workload was refused), so a weak_signal weight could never accumulate to a
// verdict and the operator would never see it. The ledger already rate limits
// the event per workload and the rule has its own per-workload limit.
func isCageDenyAlert(a model.Alert) bool {
	return a.Event.Sensor == cagedeny.Sensor && (a.RuleID == "workload_cage_repeated_denials" || a.RuleID == "workload_cage_twin_refusals")
}

// addCageDenialHealth adds the per-workload denial counters to telemetry.health.
func addCageDenialHealth(out map[string]any) {
	if l := cageDenyLedger.Load(); l != nil {
		out["cage_denials"] = l.Status()
	}
}

// cagePivotForHealth is the pipeline's pivot detector, for telemetry.health.
var cagePivotForHealth atomic.Pointer[pipeline.CagePivot]

// newWiredCagePivot builds the pivot detectors and remembers them for health.
func newWiredCagePivot() *pipeline.CagePivot {
	cp := pipeline.NewCagePivot()
	cagePivotForHealth.Store(cp)
	return cp
}

// addCagePivotHealth adds the relay detector's shed counters.
func addCagePivotHealth(out map[string]any) {
	if st, ok := cagePivotForHealth.Load().RelayStats(); ok {
		out["cage_relay"] = st
	}
}
