package main

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/connstate"
)

func TestScopedDPIOnlyInWorkloadsMode(t *testing.T) {
	tab := connstate.New(8)
	for _, scope := range []string{"", "host"} {
		var cfg config.Config
		cfg.Sensors.EBPF.Scope = scope
		if owns, stop := startScopedDPI(context.Background(), cfg, slog.Default(), tab); owns || stop != nil {
			t.Fatalf("scope %q: scoped DPI must not own TLS capture (owns=%v)", scope, owns)
		}
	}
}

func TestScopedDPIOwnsCaptureEvenWhenItCannotLoad(t *testing.T) {
	// Scoped mode must never fall back to the host-wide reader: even when the
	// object is missing the caller is told scoped mode owns capture.
	var cfg config.Config
	cfg.Sensors.EBPF.Scope = "workloads"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	owns, stop := startScopedDPI(ctx, cfg, slog.Default(), connstate.New(8))
	if !owns {
		t.Fatal("scoped mode must own TLS capture")
	}
	if stop != nil {
		sctx, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		if err := stop(sctx); err != nil {
			t.Fatal(err)
		}
	}
}
