package main

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/sensors"
)

// Phase L2.5 wiring: the PID-attributed DNS capture tracker shared by the
// eBPF sensor's ebpf.dns events (consumed in the pipeline), the
// dns_attribution source bit, the loss monitor and telemetry.

// dnsCaptureTracker hands the tracker to dispatch's pipeline without widening
// dispatch's signature (same pattern as unitLearningAgg). nil: capture off.
var dnsCaptureTracker atomic.Pointer[dnscapture.Tracker]

// dnsCaptureSensor is the eBPF sensor whose kernel counters carry DNS
// capture loss (nil until the sensor is configured).
var dnsCaptureSensor atomic.Pointer[sensors.Sensor]

const dnsLossPollInterval = time.Second

func newDNSCaptureTracker(c config.DNSCaptureConfig) *dnscapture.Tracker {
	return dnscapture.New(dnscapture.Config{
		MaxPending:        c.MaxPending,
		MaxPendingPerProc: c.MaxPendingPerProc,
		MaxProcesses:      c.MaxProcesses,
		Horizon:           c.AttributionHorizon,
		Grace:             c.TTLGrace,
		MaxTTL:            c.MaxTTL,
	})
}

// dnsAttributionHook is Pipeline.UnitDNSAttribution: the event's process
// generation had ≥1 attributed DNS response within the horizon and no
// capture loss was recorded in the blanking window. nil when capture is off.
func dnsAttributionHook(tr *dnscapture.Tracker) func(model.Event) bool {
	if tr == nil {
		return nil
	}
	return func(ev model.Event) bool {
		if ev.KernelIdentity == nil {
			return false
		}
		return tr.Observed(dnscapture.Process{PID: ev.PID, StartBootNS: ev.KernelIdentity.StartBootNS}, ev.Time)
	}
}

// dnsCaptureLossTotal is every counter whose increase can hide an
// attributable DNS response: all eBPF event loss (a lost ring record may be
// a DNS answer), the kernel DNS rate guard / admission failures, an
// unhealthy / attribution-broken sensor, tracker pending/stream eviction
// under global pressure, and connstate name hints evicted by the cap.
func dnsCaptureLossTotal(h sensors.Health, conns *connstate.Table, tr *dnscapture.Tracker) (total uint64, degraded bool) {
	total = h.DropCount + h.DropDNSRateLimited + h.DropDNSAdmission
	if tr != nil {
		// Global pressure only (NOT Stats.Lost(): LossEvents would feed
		// back; per-process quota overflows are not global loss).
		st := tr.Stats()
		total += st.PendingEvicted + st.StreamsDropped
	}
	if conns != nil {
		total += conns.Stats().DNSHintEvicted
	}
	return total, !h.Healthy || !h.DNSCapture || h.DNSAttrBroken
}

// runDNSCaptureMonitor polls loss every second (any increase blanks
// dns_attribution for the tracker's LossBlank, back-dated by one poll
// interval) and sweeps expired tracker state every 30s.
func runDNSCaptureMonitor(ctx context.Context, tr *dnscapture.Tracker, conns *connstate.Table) {
	poll := time.NewTicker(dnsLossPollInterval)
	sweep := time.NewTicker(30 * time.Second)
	defer poll.Stop()
	defer sweep.Stop()
	var last uint64
	first := true
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-sweep.C:
			tr.Sweep(now.UTC())
		case now := <-poll.C:
			sp := dnsCaptureSensor.Load()
			if sp == nil {
				continue
			}
			total, degraded := dnsCaptureLossTotal((*sp).Health(), conns, tr)
			if degraded || (!first && total > last) {
				tr.NoteLoss(now.UTC().Add(-dnsLossPollInterval))
			}
			last, first = total, false
		}
	}
}

// dnsCaptureTelemetryCounter is the telemetry-health view of the capture.
// It is reported to telemetry only (not to the unit-learning loss sample):
// DNS loss blanks dns_attribution instead of marking behaviour windows
// incomplete.
func dnsCaptureTelemetryCounter(tr *dnscapture.Tracker, conns *connstate.Table) telemetryhealth.Counter {
	st := tr.Stats()
	lost := st.PendingEvicted + st.StreamsDropped
	if sp := dnsCaptureSensor.Load(); sp != nil {
		h := (*sp).Health()
		lost += h.DropDNSRateLimited + h.DropDNSAdmission
	}
	if conns != nil {
		lost += conns.Stats().DNSHintEvicted
	}
	return telemetryhealth.Counter{Name: "attribution:dns-capture", Total: st.Queries + st.Answers, Lost: lost, QueueDepth: st.Pending, QueueCapacity: tr.Config().MaxPending}
}
