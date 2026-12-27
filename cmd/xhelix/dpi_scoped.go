package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/sensors/dpiscoped"
)

// scopedDPIState is what telemetry.health reports: the running sensor, or why
// there is none while scoped mode is on (nothing is captured then).
var (
	scopedDPISensor atomic.Pointer[dpiscoped.Sensor]
	scopedDPIFailed atomic.Pointer[error]
)

// addDPIScopedHealth adds the scoped TLS capture's counters and WARN verdict to
// the telemetry.health reply (nothing in host mode, where this sensor is off).
func addDPIScopedHealth(out map[string]any) {
	if s := scopedDPISensor.Load(); s != nil {
		out["dpi_scoped"] = s.HealthReport()
	} else if e := scopedDPIFailed.Load(); e != nil {
		out["dpi_scoped"] = dpiscoped.BuildHealth(dpiscoped.Stats{}, *e)
	}
}

// startScopedDPI starts the scoped TLS ClientHello capture when
// sensors.ebpf.scope is "workloads" and reports whether it owns TLS capture:
// the caller must then NOT start the host-wide AF_PACKET reader (scoped mode
// exists so that nothing outside a registered workload costs anything). In
// host mode it does nothing and returns false.
//
// The returned stop func is nil when scoped capture is not in use.
func startScopedDPI(ctx context.Context, cfg config.Config, log *slog.Logger, tab *connstate.Table) (bool, func(context.Context) error) {
	if cfg.Sensors.EBPF.Scope != "workloads" {
		return false, nil
	}
	slices, err := ebpfScopeSlices(cfg.Sensors.EBPF.Scope, log)
	if err != nil {
		log.Error("dpi-scoped disabled: nothing is captured", "err", err)
		scopedDPIFailed.Store(&err)
		return true, nil // scoped mode: never fall back to host-wide capture
	}
	s := dpiscoped.New(dpiscoped.Config{ScopeSlices: slices, Logger: log}, tab)
	if err := s.Start(ctx); err != nil {
		log.Error("dpi-scoped disabled: nothing is captured", "err", err)
		scopedDPIFailed.Store(&err)
		return true, nil
	}
	scopedDPISensor.Store(s)
	// Same flags the AF_PACKET reader sets once it runs. The kernel program is
	// loaded in the background once the eBPF sensor has created its scope
	// maps; if that fails dpi-scoped logs an error and Health() reports it.
	unitSNICaptureSince.Store(time.Now().UnixNano())
	unitSNICaptureActive.Store(true)
	log.Info("dpi-scoped capture configured (TLS ClientHello -> SNI, registered workloads only)")
	return true, s.Shutdown
}
