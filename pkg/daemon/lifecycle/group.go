package lifecycle

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Group owns named background functions and joins them during shutdown.
// Construct it with NewGroup; a Group must not be copied.
type Group struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	stopping bool
	next     uint64
	pending  map[uint64]string
	done     chan struct{}
}

func NewGroup(parent context.Context) *Group {
	ctx, cancel := context.WithCancel(parent)
	return &Group{ctx: ctx, cancel: cancel, pending: make(map[uint64]string), done: make(chan struct{})}
}

// Go registers and starts run atomically with respect to Stop. It rejects
// new work after shutdown starts or the parent context is canceled.
func (g *Group) Go(name string, run func(context.Context)) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopping || g.ctx.Err() != nil {
		return false
	}
	id := g.next
	g.next++
	g.pending[id] = name
	go func() {
		defer func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.pending, id)
			if g.stopping && len(g.pending) == 0 {
				close(g.done)
			}
		}()
		run(g.ctx)
	}()
	return true
}

// Stop cancels every function and waits for completion. Concurrent callers
// may use independent deadlines; a timed-out Stop can be retried. Errors
// wrap ctx.Err() and identify the functions still pending at that instant.
func (g *Group) Stop(ctx context.Context) error {
	g.mu.Lock()
	if !g.stopping {
		g.stopping = true
		if len(g.pending) == 0 {
			close(g.done)
		}
	}
	g.mu.Unlock()
	g.cancel()
	select {
	case <-g.done:
		return nil
	case <-ctx.Done():
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.pending) == 0 {
			return nil
		}
		names := make([]string, 0, len(g.pending))
		for _, name := range g.pending {
			names = append(names, name)
		}
		sort.Strings(names)
		return fmt.Errorf("background group stop: %w (pending: %s)", ctx.Err(), strings.Join(names, ", "))
	}
}
