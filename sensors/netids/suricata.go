package netids

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"
)

// SuricataSupervisor manages a Suricata subprocess.
//
// xhelix does not embed Suricata's GPL source; we run it as a child
// and consume its EVE JSON. This package abstracts the subprocess
// lifecycle behind a Sensor-shaped surface that the daemon can
// register alongside its native sensors.
//
// Phase 4 implements the subprocess + restart-on-crash story. The
// EVE JSON ingest path lives next to it (suricata_eve.go).
type SuricataSupervisor struct {
	// BinaryPath is the suricata executable. Default "suricata".
	BinaryPath string
	// ConfigPath is suricata's yaml config; xhelix renders one
	// from operator config and points here.
	ConfigPath string
	// Interface is the AF_PACKET interface to capture from.
	Interface string
	// EveOutPath is the file Suricata writes EVE JSON to.
	EveOutPath string
	// PIDFile is where Suricata writes its pid.
	PIDFile string
	// MinRestartDelay is the minimum backoff between restarts.
	MinRestartDelay time.Duration
	// Logger is the slog or stdlib logger; nil disables logging.
	Logger Logger

	life        lifecycle
	runOnceFunc func(context.Context) error // optional test backend, set before Start
	healthy     atomic.Bool
}

// Logger is the minimal logging interface Phase 4 needs.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// Start launches Suricata if the binary is available. If it isn't,
// Start returns nil (no-op) so a v0.2 build that targets a host
// without Suricata installed still boots; Healthy() reports false.
func (s *SuricataSupervisor) Start(parent context.Context) error {
	return s.life.start(parent, "suricata", func(ctx context.Context) (func(), error) {
		if s.BinaryPath == "" {
			s.BinaryPath = "suricata"
		}
		if _, err := exec.LookPath(s.BinaryPath); err != nil && s.runOnceFunc == nil {
			s.logf(s.Logger, "info", "suricata binary not found; netids disabled",
				"err", err.Error())
			return nil, nil
		}
		if s.MinRestartDelay <= 0 {
			s.MinRestartDelay = 2 * time.Second
		}

		return func() { defer s.healthy.Store(false); s.supervise(ctx) }, nil
	})
}

// Stop cancels the child process and joins the supervisor (including cmd.Wait).
// A context error means reaping or other owned work is still pending.
func (s *SuricataSupervisor) Stop(ctx context.Context) error {
	return s.life.stop(ctx)
}

// Healthy reports whether the Suricata subprocess is alive.
func (s *SuricataSupervisor) Healthy() bool { return s.healthy.Load() }

func (s *SuricataSupervisor) supervise(ctx context.Context) {
	delay := s.MinRestartDelay
	run := s.runOnceFunc
	if run == nil {
		run = s.runOnce
	}
	for ctx.Err() == nil {
		if err := run(ctx); err != nil {
			s.logf(s.Logger, "warn", "suricata exited", "err", err.Error())
		}
		s.healthy.Store(false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay *= 2
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}

func (s *SuricataSupervisor) runOnce(ctx context.Context) error {
	args := []string{
		"-c", s.ConfigPath,
		"--af-packet=" + s.Interface,
		"--runmode=workers",
	}
	if s.PIDFile != "" {
		args = append(args, "--pidfile", s.PIDFile)
		_ = os.MkdirAll(filepath.Dir(s.PIDFile), 0o750)
	}
	cmd := exec.CommandContext(ctx, s.BinaryPath, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	s.healthy.Store(true)
	s.logf(s.Logger, "info", "suricata started", "pid", cmd.Process.Pid)

	return cmd.Wait()
}

func (s *SuricataSupervisor) logf(l Logger, level, msg string, args ...any) {
	if l == nil {
		return
	}
	switch level {
	case "info":
		l.Info(msg, args...)
	case "warn":
		l.Warn(msg, args...)
	default:
		l.Error(msg, args...)
	}
}
