package main

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// floodShedRule is the alert raised when a sensor shed bulk (LOW priority)
// events in a burst: a possible "flood, then exec" evasion attempt, or just a
// very busy host. The sensor rate-limits the alarm itself (one per cooldown,
// suppressed ones are counted); this poller only relays new alarms.
const floodShedRule = "sensor.flood_shed"

// floodShedAlert builds the operational alert for one sensor alarm.
func floodShedAlert(name string, h sensors.Health, f sensors.FloodHealth) model.Alert {
	sev := model.SeverityWarn
	if h.HighPriorityDropsTotal > 0 {
		sev = model.SeverityHigh // high-value events were lost too: the evasion worked at least partly
	}
	l := f.Last
	reason := fmt.Sprintf("%s shed %d low-priority events in %.1fs (kernel %d, consumer %d) while the ring/queue was overloaded; high_priority_drops_total=%d; a flood can precede a real payload, review recent process/network activity",
		name, l.ShedLow, l.WindowSeconds, l.ShedKernelLow, l.ShedConsumerLow, h.HighPriorityDropsTotal)
	ev := model.NewEvent("selfcheck.telemetry", sev)
	ev.Time = l.At
	ev.Tags = map[string]string{
		"operational": "true", "source": "sensor:" + name, "state": "flood_shed",
		"shed_low":                  strconv.FormatUint(l.ShedLow, 10),
		"shed_kernel_low":           strconv.FormatUint(l.ShedKernelLow, 10),
		"shed_consumer_low":         strconv.FormatUint(l.ShedConsumerLow, 10),
		"window_seconds":            strconv.FormatFloat(l.WindowSeconds, 'f', 1, 64),
		"high_priority_drops_total": strconv.FormatUint(h.HighPriorityDropsTotal, 10),
		"alarms_suppressed":         strconv.FormatUint(f.Suppressed, 10),
	}
	return model.Alert{Event: ev, RuleID: floodShedRule, Reason: reason, Mode: model.ModeDetect, Action: "log", Class: 3}
}

// pollFloodShed relays each new sensor flood alarm exactly once.
func pollFloodShed(ctx context.Context, interval time.Duration, members []sensors.Sensor, bus *alert.Bus, record func(model.Event) error, log *slog.Logger) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	seen := map[string]uint64{}
	poll := func() {
		for _, m := range members {
			h := m.Health()
			if h.Flood == nil || h.Flood.Alarms <= seen[m.Name()] {
				continue
			}
			seen[m.Name()] = h.Flood.Alarms
			a := floodShedAlert(m.Name(), h, *h.Flood)
			if record != nil {
				if err := record(a.Event); err != nil {
					log.Error("record flood alarm evidence", "err", err)
				}
			}
			log.Error(a.Reason, "sensor", m.Name(), "shed_low", h.Flood.Last.ShedLow, "high_priority_drops_total", h.HighPriorityDropsTotal)
			bus.Send(a)
		}
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			poll()
		}
	}
}
