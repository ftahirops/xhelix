//go:build !linux

package secretrelease

import (
	"context"
	"fmt"
)

func (s *SocketServer) Start(context.Context) error {
	return fmt.Errorf("native secret socket requires Linux")
}
func (s *SocketServer) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		close(s.done)
	}
}
