//go:build !linux

package cageexec

import (
	"context"
	"errors"
)

// Runner is Linux-only; this stub keeps non-Linux builds green.
type Runner struct {
	Engine  *Engine
	OnEvent func(Event)
}

func (r *Runner) Start(context.Context) error { return errors.New("cageexec: Linux only") }
func (r *Runner) Wait()                       {}
func (r *Runner) UnmarkedFilesystems() uint64 { return 0 }
func (r *Runner) Overflows() uint64           { return 0 }
