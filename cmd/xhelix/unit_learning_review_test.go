package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/model"
)

// The previous hour must stay open past its boundary (KeepHours 2) so events
// in flight at the boundary land in their window instead of re-opening it.
func TestUnitLearningKeepsPreviousHourOpen(t *testing.T) {
	base := t.TempDir()
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, base, nil, nil, baseline.NewScorer(baseline.ScorerConfig{BaselineDir: base}), nil)
	if err != nil || ul == nil {
		t.Fatalf("init %v", err)
	}
	defer ul.store.Stop()
	hour := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Time = 9, hour.Add(59*time.Minute)
	ev.Tags["kind"], ev.Tags["dst_port"] = "net_bind", "80"
	obs := baseline.UnitObservation{CGroupClass: "system", CGroupPath: "/system.slice/web.service", ExeSHA256: strings.Repeat("ab", 32)}
	ul.agg.ObserveUnit(ev, obs)
	if got := ul.agg.FlushReady(hour.Add(time.Hour + 3*time.Minute)); len(got) != 0 {
		t.Fatalf("previous hour flushed %v after its end", time.Duration(3)*time.Minute)
	}
	if got := ul.agg.FlushReady(hour.Add(2*time.Hour + 3*time.Minute)); len(got) != 1 {
		t.Fatalf("window not flushed once two hours old: %d", len(got))
	}
}

func TestUnitLearningWarnsWithoutIncidentControl(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, t.TempDir(), nil, nil, nil, log)
	if err != nil || ul == nil {
		t.Fatalf("init %v", err)
	}
	ul.store.Stop()
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "learning-incident control") {
		t.Fatalf("no startup warning: %q", out)
	}
}

func TestUnitAPILimiterBoundsConcurrency(t *testing.T) {
	acquire := newUnitAPILimiter(2)
	r1, err1 := acquire(context.Background())
	r2, err2 := acquire(context.Background())
	if err1 != nil || err2 != nil {
		t.Fatalf("%v %v", err1, err2)
	}
	if _, err := acquire(context.Background()); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("third concurrent query admitted: %v", err)
	}
	r1()
	r3, err := acquire(context.Background())
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	r2()
	r3()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := acquire(ctx); err == nil {
		t.Fatal("cancelled request admitted")
	}
}
