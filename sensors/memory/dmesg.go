// Package memory implements xhelix's memory-exploit-primitives plane.
//
// Phase 6 ships:
//
//   - DmesgWatcher tails kernel messages via journald or /dev/kmsg
//     and classifies oops/BUG/KASAN/LKRG events as Critical.
//   - SegfaultBurst counter detects spikes in SIGSEGV per pid.
//   - mprotect-RWX detection lives in the eBPF C source under
//     sensors/ebpf/progs/memory/.
//
// LKRG integration consists of recognising its dmesg prefix and
// forwarding the body as a Critical event.
package memory

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/boundedline"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// DmesgWatcher tails kernel log messages.
//
// Default source is /dev/kmsg; operators on hosts with journald may
// point at a fifo fed from `journalctl -kf`. Each line is classified
// and unrecognised messages are silently ignored.
type DmesgWatcher struct {
	Path string // default /dev/kmsg
	Host string
	open func(string) (*os.File, error) // optional source injection, set before Start

	mu      sync.Mutex
	out     chan<- model.Event
	life    lifecycle
	dropped atomic.Uint64
}

const (
	maxDmesgRecordBytes = 64 * 1024
	dmesgReaderBytes    = 4 * 1024
)

// NewDmesgWatcher constructs a watcher.
func NewDmesgWatcher(path, host string) *DmesgWatcher {
	if path == "" {
		path = "/dev/kmsg"
	}
	return &DmesgWatcher{Path: path, Host: host}
}

// Name implements sensors.Sensor.
func (d *DmesgWatcher) Name() string { return "memory.dmesg" }

// Start opens the source and begins a goroutine tailer.
func (d *DmesgWatcher) Start(parent context.Context, out chan<- model.Event) error {
	return d.life.start(parent, "dmesg", func(ctx context.Context) (func(), error) {
		d.mu.Lock()
		d.out = out
		d.mu.Unlock()
		return func() { d.run(ctx) }, nil
	})
}

// Stop cancels and joins the tailer and its reader cleanup. On a context
// error the generation is still stopping; Stop can be retried.
func (d *DmesgWatcher) Stop(ctx context.Context) error {
	return d.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (d *DmesgWatcher) Health() sensors.Health {
	dropped := d.dropped.Load()
	health := sensors.Health{Healthy: d.life.running.Load(), DropCount: dropped}
	if dropped > 0 {
		health.Reason = "kernel log input or event delivery was dropped"
	}
	return health
}

func (d *DmesgWatcher) run(ctx context.Context) {
	open := d.open
	if open == nil {
		open = func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) }
	}
	for ctx.Err() == nil {
		f, err := open(d.Path)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		_, _ = f.Seek(0, io.SeekEnd)
		tailOwnedFile(ctx, f, func() { d.tail(ctx, f) })
	}
}

func (d *DmesgWatcher) tail(ctx context.Context, f *os.File) {
	r := bufio.NewReaderSize(f, dmesgReaderBytes)
	var pending []byte
	discarding := false
	for ctx.Err() == nil {
		line, complete, nextDiscarding, oversized, err := boundedline.Read(r, pending, discarding, maxDmesgRecordBytes)
		if oversized {
			d.dropped.Add(1)
		}
		pending, discarding = line, nextDiscarding
		if complete && !discarding {
			if ev, ok := classify(string(line), d.Host); ok {
				d.deliver(ctx, ev)
			}
			pending = nil
		}
		if errors.Is(err, io.EOF) {
			// Re-arm the buffered reader after EOF so appended journal/FIFO
			// records remain visible; pending retains a bounded partial line.
			r.Reset(f)
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return
		}
	}
}

func (d *DmesgWatcher) deliver(ctx context.Context, ev model.Event) {
	d.mu.Lock()
	out := d.out
	d.mu.Unlock()
	if out == nil {
		d.dropped.Add(1)
		return
	}
	select {
	case out <- ev:
	case <-ctx.Done():
	default:
		d.dropped.Add(1)
	}
}

// Classify returns the classification token for msg, or "" when the
// message is not interesting.
//
// Exported so the rule engine and tests can call it directly.
func Classify(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.HasPrefix(strings.TrimSpace(msg), "[lkrg]") ||
		strings.Contains(msg, "[lkrg]"):
		return classifyLKRG(msg)
	case strings.Contains(low, "general protection fault"):
		return "gpf"
	case strings.Contains(msg, "kernel BUG at "):
		return "bug"
	case strings.Contains(msg, "BUG: KASAN"):
		return "kasan"
	case strings.Contains(low, "bug: kernel null pointer"):
		return "nullderef"
	case strings.Contains(msg, "Code: Bad RIP value"):
		return "bad_rip"
	case strings.Contains(msg, "WARNING: CPU:"):
		return "warn"
	case strings.Contains(low, "kernel: oops"):
		return "oops"
	case strings.Contains(msg, "Slab corruption"):
		return "slab_corruption"
	case strings.Contains(msg, "list_del corruption"):
		return "list_corruption"
	case strings.Contains(msg, "kernel stack guard page"):
		return "guard_page_hit"
	}
	return ""
}

func classifyLKRG(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "cred"):
		return "lkrg_cred"
	case strings.Contains(low, "selinux"):
		return "lkrg_selinux"
	case strings.Contains(low, "kaslr"):
		return "lkrg_kaslr"
	case strings.Contains(low, "function pointer"):
		return "lkrg_fnptr"
	}
	return "lkrg_other"
}

func classify(line, host string) (model.Event, bool) {
	cls := Classify(line)
	if cls == "" {
		return model.Event{}, false
	}
	ev := model.NewEvent("memory.dmesg", model.SeverityCritical)
	ev.Host = host
	ev.Tags["class"] = cls
	ev.Tags["raw"] = strings.TrimSpace(line)
	return ev, true
}
