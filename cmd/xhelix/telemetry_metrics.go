package main

import (
	"fmt"
	"net"
)

func telemetryMetricsListener(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("telemetry_metrics.listen must be a loopback IP address with port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("telemetry_metrics.listen must be a loopback IP address with port")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("bind telemetry metrics listener %s: %w", address, err)
	}
	return listener, nil
}
