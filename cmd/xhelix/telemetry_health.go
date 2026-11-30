package main

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/store"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/sensors"
)

// runtimeLossCounters uses each layer's own counters: loss at one layer must
// not be mistaken for proof that every durable copy of the event was lost.
func runtimeLossCounters(members []sensors.Sensor, bus *alert.Bus, hot *store.HotStore, foundation *foundationContext, aggregators ...*baseline.Aggregator) []telemetryhealth.Counter {
	out := make([]telemetryhealth.Counter, 0, len(members)+4)
	for _, member := range members {
		h := member.Health()
		delivered := h.EventsReceived
		if delivered >= h.DropConsumerFull+h.DropDecode {
			delivered -= h.DropConsumerFull + h.DropDecode
		} else {
			delivered = 0
		}
		out = append(out, telemetryhealth.Counter{Name: "sensor:" + member.Name(), Total: delivered, Lost: h.DropCount})
	}
	if bus != nil {
		s := bus.Stats()
		out = append(out,
			telemetryhealth.Counter{Name: "alert:ingress", Total: s.Accepted, Lost: s.Dropped, QueueDepth: s.QueueDepth, QueueCapacity: s.QueueCapacity},
			telemetryhealth.Counter{Name: "alert:sinks", Total: s.SinkSucceeded, Lost: s.SinkDropped + s.SinkFailed},
		)
	}
	if hot != nil {
		_, written, dropped := hot.WriteStats()
		depth, capacity := hot.QueueStats()
		out = append(out, telemetryhealth.Counter{Name: "store:hot", Total: written, Lost: dropped, QueueDepth: depth, QueueCapacity: capacity})
	}
	if foundation != nil {
		if foundation.ColdStore != nil {
			s := foundation.ColdStore.Stats()
			out = append(out, telemetryhealth.Counter{Name: "store:cold", Total: s.Written, Lost: s.Dropped, QueueDepth: s.QueueSize, QueueCapacity: s.QueueCap})
		}
		if foundation.EAC != nil {
			s := foundation.EAC.Stats()
			out = append(out, telemetryhealth.Counter{Name: "admission", Total: s.Admitted, Lost: s.Drops, QueueDepth: s.BufferSize})
		}
		if mem := secrettaint.AsMemStore(foundation.SecretTaint); mem != nil {
			s := mem.Stats()
			out = append(out, telemetryhealth.Counter{
				Name: "secret-taint:lineages", Total: s.AdmissionAttempts,
				Lost: s.DroppedAdmissions, QueueDepth: s.TrackedLineages,
				QueueCapacity: s.MaxLineages,
			})
		}
		if foundation.FileTaint != nil {
			s := foundation.FileTaint.Stats()
			lost := s.Evictions
			if ^uint64(0)-lost < s.RejectedWrites {
				lost = ^uint64(0)
			} else {
				lost += s.RejectedWrites
			}
			// A shared attribution-budget fault can invalidate provenance
			// without a FileTaint-local eviction/rejection counter.
			if !s.Health.Healthy && lost == 0 {
				lost = 1
			}
			out = append(out, telemetryhealth.Counter{Name: "attribution:file-taint", Total: s.WriteAttempts, Lost: lost, QueueDepth: s.TrackedPaths, QueueCapacity: s.MaxPaths})
		}
	}
	for _, aggregator := range aggregators {
		if aggregator == nil {
			continue
		}
		stats := aggregator.Stats()
		events, features := uint64(0), uint64(0)
		if stats.ObservedEvents >= stats.DroppedEvents {
			events = stats.ObservedEvents - stats.DroppedEvents
		}
		if stats.ObservedFeatures >= stats.DroppedFeatures {
			features = stats.ObservedFeatures - stats.DroppedFeatures
		}
		out = append(out, telemetryhealth.Counter{Name: "baseline:runtime-executions", Total: stats.RuntimeCompleted, Lost: stats.RuntimeDropped}, telemetryhealth.Counter{Name: "baseline:events", Total: events, Lost: stats.DroppedEvents}, telemetryhealth.Counter{Name: "baseline:features", Total: features, Lost: stats.DroppedFeatures})
	}
	return out
}

func lossTransitionAlert(t telemetryhealth.Transition) model.Alert {
	severity := model.SeverityHigh
	rule := "selfcheck.telemetry_loss"
	reason := fmt.Sprintf("%s lost %d events in %s (%.2f/s; %.2f%%); detection visibility reduced",
		t.Name, t.DeltaLost, t.Window, t.LostRate, 100*t.LossFraction)
	if t.Kind == telemetryhealth.Recovered {
		severity = model.SeverityNotice
		rule = "selfcheck.telemetry_recovered"
		reason = fmt.Sprintf("%s had no new telemetry loss in %s", t.Name, t.Window)
	}
	ev := model.NewEvent("selfcheck.telemetry", severity)
	ev.Time = t.ObservedAt
	ev.Tags = map[string]string{
		"operational": "true", "source": t.Name, "state": string(t.Kind),
		"lost":            strconv.FormatUint(t.DeltaLost, 10),
		"lost_per_second": strconv.FormatFloat(t.LostRate, 'f', 6, 64),
		"loss_fraction":   strconv.FormatFloat(t.LossFraction, 'f', 6, 64),
	}
	return model.Alert{Event: ev, RuleID: rule, Reason: reason, Mode: model.ModeDetect, Action: "log", Class: 3}
}

func isTelemetryHealthAlert(a model.Alert) bool {
	return a.Event.Sensor == "selfcheck.telemetry" &&
		(a.RuleID == "selfcheck.telemetry_loss" || a.RuleID == "selfcheck.telemetry_recovered" || a.RuleID == floodShedRule)
}

func rateDetectorHealth(rate *baseline.RateDetector) baseline.RateDetectorStats {
	if rate == nil {
		return baseline.RateDetectorStats{}
	}
	return rate.Stats()
}

func rateDetectorLossCounter(rate *baseline.RateDetector) telemetryhealth.Counter {
	if rate == nil {
		return telemetryhealth.Counter{Name: "baseline:rate-windows"}
	}
	s := rate.Stats()
	lost := s.StaleWindows
	for _, n := range []uint64{s.DroppedProfiles, s.RejectedWindows, s.PersistenceErrors} {
		if ^uint64(0)-lost < n {
			lost = ^uint64(0)
		} else {
			lost += n
		}
	}
	if s.PersistenceBlocked && lost < ^uint64(0) {
		lost++
	}
	if s.SharedBudgetBlocked && lost < ^uint64(0) {
		lost++
	}
	return telemetryhealth.Counter{Name: "baseline:rate-windows", Total: s.WindowsObserved, Lost: lost, QueueDepth: s.Binaries}
}

func scorerTelemetryHealth(scorer *baseline.Scorer) map[string]any {
	if scorer == nil {
		return map[string]any{"enabled": false}
	}
	return map[string]any{"enabled": true, "stats": scorer.Stats(time.Now().UTC())}
}

func pollTelemetryHealth(ctx context.Context, interval time.Duration, monitor *telemetryhealth.Monitor, sample func() []telemetryhealth.Counter, bus *alert.Bus, record func(model.Event) error, log *slog.Logger) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	poll := func(at time.Time) {
		for _, transition := range monitor.Observe(at, sample()) {
			a := lossTransitionAlert(transition)
			if record != nil {
				if err := record(a.Event); err != nil {
					log.Error("record telemetry health evidence", "err", err)
				}
			}
			// Operational alarms bypass behavioral scoring and response.
			// Log independently: a saturated alert bus must not hide itself.
			if transition.Kind == telemetryhealth.Degraded {
				log.Error(a.Reason, "source", transition.Name, "lost", transition.DeltaLost)
			} else {
				log.Info(a.Reason, "source", transition.Name)
			}
			bus.Send(a)
		}
	}
	poll(time.Now().UTC())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			poll(at.UTC())
		}
	}
}
