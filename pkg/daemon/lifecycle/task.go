package lifecycle

import "context"

// Task owns one background function and its cancellation and completion.
// Stop joins the function before its dependencies can be released.
type Task struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func StartTask(parent context.Context, run func(context.Context)) *Task {
	ctx, cancel := context.WithCancel(parent)
	t := &Task{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(t.done)
		defer cancel()
		run(ctx)
	}()
	return t
}

// Stop is safe concurrently and repeatedly. A deadline reports incomplete
// cleanup; it never pretends that an uncooperative function has exited.
func (t *Task) Stop(ctx context.Context) error {
	t.cancel()
	select {
	case <-t.done:
		return nil
	default:
	}
	select {
	case <-t.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *Task) Done() <-chan struct{} { return t.done }
