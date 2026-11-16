//go:build linux

package secretrelease

import (
	"context"
	"net"
	"time"
)

func dialSecretSocket(ctx context.Context, path string, timeout time.Duration) (*net.UnixConn, error) {
	d := net.Dialer{Timeout: timeout, Control: passSocketCredentials}
	c, err := d.DialContext(ctx, "unixpacket", path)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}
