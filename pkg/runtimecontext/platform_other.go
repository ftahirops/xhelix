//go:build !linux

package runtimecontext

import (
	"context"
	"fmt"
	"net"
	"time"
)

func dialPacket(context.Context, string, time.Duration) (*net.UnixConn, error) {
	return nil, fmt.Errorf("runtime telemetry requires Linux")
}

func BootNS() (uint64, error)           { return 0, fmt.Errorf("runtime telemetry requires Linux") }
func readPolicy(string) ([]byte, error) { return nil, fmt.Errorf("runtime telemetry requires Linux") }
func PeerCredentials(*net.UnixConn) (Credentials, error) {
	return Credentials{}, fmt.Errorf("runtime telemetry requires Linux")
}
func EnableCredentials(*net.UnixConn) error { return fmt.Errorf("runtime telemetry requires Linux") }
func ReceivePacket(*net.UnixConn) ([]byte, Credentials, error) {
	return nil, Credentials{}, fmt.Errorf("runtime telemetry requires Linux")
}

func ReceivePacketBounded(*net.UnixConn, int) ([]byte, Credentials, error) {
	return nil, Credentials{}, fmt.Errorf("native local packets require Linux")
}
