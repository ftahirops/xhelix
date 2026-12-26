// Package dpi (sensor) sniffs TLS handshakes off the host's network
// interfaces and attaches the SNI to the matching connstate flow.
//
// Implementation strategy: one AF_PACKET RX-only socket (all interfaces,
// loopback excluded by the filter unless Config.IncludeLoopback), with a kernel BPF filter that selects only
// TCP packets carrying a TLS handshake (record type 0x16) in the
// first byte of payload. Userspace parses the ClientHello and calls
// connstate.AttachSNI on the matching tuple.
//
// Linux-only. On other GOOS the package returns a no-op sensor.
// Requires CAP_NET_RAW at runtime. The Start path gracefully
// degrades to a no-op if AF_PACKET socket creation is denied.
package dpi

import (
	"context"
	"log/slog"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// Config tunes the sensor.
type Config struct {
	// IncludeLoopback also captures the loopback interface. Off by default:
	// loopback carries every local packet twice and is not where an external
	// TLS server name is learned.
	IncludeLoopback bool

	// MaxBytes caps the slice passed to the parser. 1024 is plenty
	// for any sane ClientHello; larger wastes memory per packet.
	MaxBytes int

	Logger *slog.Logger
}

// Sensor is the public handle. Use New + Start + Stop.
type Sensor struct {
	cfg     Config
	connTab *connstate.Table
	impl    impl
}

// New returns a Sensor. The actual capture backend is wired in
// sniffer_<goos>.go; on non-Linux the backend is a no-op.
func New(cfg Config, tab *connstate.Table) *Sensor {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 1024
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Sensor{cfg: cfg, connTab: tab, impl: newImpl()}
}

// Name satisfies sensors.Sensor.
func (s *Sensor) Name() string { return "dpi" }

// Start opens the sniffer. If CAP_NET_RAW is missing or the kernel
// refuses, Start returns the error; callers should log-and-continue
// — xhelix never refuses to start over one optional sensor.
func (s *Sensor) Start(ctx context.Context) error {
	return s.impl.start(ctx, s.cfg, s.connTab)
}

// Stop cancels and joins the sniffer with a five-second budget.
func (s *Sensor) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

// Shutdown cancels and joins all sniffer work before its descriptor is closed.
// On a context error, processing may still use connTab; retain dependencies
// and retry Shutdown. Restart is allowed only after the old generation exits.
func (s *Sensor) Shutdown(ctx context.Context) error { return s.impl.stop(ctx) }

// Health returns nil when the sniffer is running.
func (s *Sensor) Health() error { return s.impl.health() }
