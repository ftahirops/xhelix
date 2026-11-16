package identity

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// lifecycle serializes setup and keeps a stopping generation alive until all
// of its owned work and cleanup finish. A timed-out stop can be retried.
type lifecycle struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	running atomic.Bool
}

func (l *lifecycle) start(parent context.Context, name string, prepare func(context.Context) (func(), error)) error {
	l.mu.Lock()
	if l.done != nil {
		select {
		case <-l.done:
		default:
			l.mu.Unlock()
			return errors.New(name + ": already started")
		}
	}
	if err := parent.Err(); err != nil {
		l.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	l.cancel, l.done = cancel, done
	l.running.Store(true)
	l.mu.Unlock()
	finish := func() {
		cancel()
		l.mu.Lock()
		l.running.Store(false)
		close(done)
		l.mu.Unlock()
	}
	// Publish cancellation before setup. Stop's deadline must also bound its
	// wait for an opener that is still acquiring this generation's resources.
	work, err := prepare(ctx)
	if err != nil || work == nil {
		finish()
		return err
	}
	go func() {
		defer finish()
		work()
	}()
	return nil
}

func (l *lifecycle) stop(ctx context.Context) error {
	l.mu.Lock()
	done := l.done
	if l.cancel != nil {
		l.cancel()
	}
	l.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
