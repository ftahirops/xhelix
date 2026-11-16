//go:build !linux

package secretrelease

import (
	"context"
	"fmt"
	"net"
	"time"
)

func dialSecretSocket(context.Context, string, time.Duration) (*net.UnixConn, error) {
	return nil, fmt.Errorf("native secret socket requires Linux")
}
