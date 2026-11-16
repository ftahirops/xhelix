package nativecontrol

import (
	"context"
	"fmt"
)

const maxDependencies = 16

// Dependency joins a trusted controller's asynchronous work to store shutdown.
// Closing the store cancels its context, but retains custody until Close releases
// the dependency. The controller must join all work before releasing this handle.
type Dependency struct {
	store  *Store
	name   string
	ctx    context.Context
	cancel context.CancelFunc
	closed bool // guarded by store.mu
}

var unavailableDependencyContext = func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }()

func (d *Dependency) Context() context.Context {
	if d == nil || d.ctx == nil {
		return unavailableDependencyContext
	}
	return d.ctx
}

func (s *Store) RegisterDependency(name string) (*Dependency, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.readyLocked(); err != nil {
		return nil, err
	}
	if !text(name, 128) || len(s.dependencies) >= maxDependencies {
		return nil, fmt.Errorf("invalid or exhausted native dependency registration")
	}
	for d := range s.dependencies {
		if d.name == name {
			return nil, fmt.Errorf("native dependency already owns this name")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dependency{store: s, name: name, ctx: ctx, cancel: cancel}
	if len(s.dependencies)+len(s.active) == 0 {
		s.idle = make(chan struct{})
	}
	s.dependencies[d] = struct{}{}
	return d, nil
}

// MarkUnclean retains the durable session marker even during closing. Use when
// a pending safety restriction could not be recorded before shutdown. This is a
// trusted controller operation, never an application-facing recovery bypass.
func (d *Dependency) MarkUnclean(reason string) error {
	if d == nil || d.store == nil || !text(reason, 512) {
		return fmt.Errorf("active native dependency and bounded failure reason required")
	}
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.closed || s.closed {
		return fmt.Errorf("native dependency no longer owns custody")
	}
	return s.failLocked(fmt.Errorf("native dependency %s failed: %s", d.name, reason))
}

func (d *Dependency) Close() error {
	if d == nil || d.store == nil {
		return nil
	}
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	d.cancel()
	delete(s.dependencies, d)
	if len(s.active)+len(s.dependencies) == 0 {
		close(s.idle)
	}
	return nil
}
