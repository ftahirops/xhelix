package secretrelease

import (
	"context"
	"fmt"
	"sync"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/taskprobe"
)

// Synthetic producer only. It never attaches or claims real kernel collection.
type socketTestProbe struct {
	mu           sync.Mutex
	boot         string
	snapshot     taskprobe.Snapshot
	mode         string
	arms, closes int
}
type socketTestWatch struct {
	probe  *socketTestProbe
	after  uint64
	closed bool
}

func (p *socketTestProbe) BootID() string { return p.boot }
func (p *socketTestProbe) Check() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == "source-loss" {
		return fmt.Errorf("fixture kernel source lost")
	}
	return nil
}
func (p *socketTestProbe) Arm(ctx context.Context, pid uint32, after uint64) (taskprobe.Watch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.arms++
	return &socketTestWatch{probe: p, after: after}, nil
}
func (w *socketTestWatch) Sample(ctx context.Context) (taskprobe.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return taskprobe.Snapshot{}, err
	}
	p := w.probe
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.snapshot
	at, err := runtimecontext.BootNS()
	if err != nil {
		return taskprobe.Snapshot{}, err
	}
	s.EventBootNS = at
	switch p.mode {
	case "source-loss":
		return taskprobe.Snapshot{}, fmt.Errorf("fixture measurement unavailable")
	case "source-old":
		s.EventBootNS = w.after
	case "source-uid":
		s.UID++
	case "source-birth":
		s.StartBootNS++
	}
	return s, nil
}
func (w *socketTestWatch) Close() error {
	p := w.probe
	p.mu.Lock()
	defer p.mu.Unlock()
	if !w.closed {
		w.closed = true
		p.closes++
	}
	return nil
}
func (p *socketTestProbe) setMode(mode string) { p.mu.Lock(); defer p.mu.Unlock(); p.mode = mode }
