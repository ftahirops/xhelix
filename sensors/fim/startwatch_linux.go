//go:build linux

package fim

import (
	"context"
)

// startInotify arms the real-time watcher (Linux only).
func (s *Sensor) startInotify(ctx context.Context) (int, error) {
	w, watched, err := newInotify(s.watchPaths, s.out, s.host)
	if err != nil {
		return 0, err
	}
	s.dropped.Add(w.DropCount()) // include watch admission failures before Run.
	w.onDrop = func() { s.dropped.Add(1) }
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		w.Run(ctx)
	}()
	return len(watched), nil
}
