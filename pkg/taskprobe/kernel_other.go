//go:build !linux

package taskprobe

import (
	"context"
	"fmt"
)

func Open(context.Context, Config) (*Driver, error) {
	return nil, fmt.Errorf("kernel task probe requires Linux")
}
