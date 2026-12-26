//go:build !linux

package dpiscoped

import (
	"context"
	"errors"

	"github.com/xhelix/xhelix/pkg/connstate"
)

type impl struct{}

func newImpl() impl { return impl{} }

func (impl) run(context.Context, Config, *connstate.Table) {}

func (impl) health() error { return errors.New("dpiscoped: linux only") }

func (impl) stats(Config) Stats { return Stats{} }
