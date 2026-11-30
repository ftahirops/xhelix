package main

import (
	"testing"
)

func TestTelemetryMetricsListenerIsLoopbackAndReportsBindFailure(t *testing.T) {
	for _, address := range []string{"0.0.0.0:9464", "example.com:9464", "bad"} {
		if listener, err := telemetryMetricsListener(address); err == nil {
			_ = listener.Close()
			t.Fatalf("non-loopback listener accepted: %q", address)
		}
	}
	listener, err := telemetryMetricsListener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if duplicate, err := telemetryMetricsListener(listener.Addr().String()); err == nil {
		_ = duplicate.Close()
		t.Fatal("duplicate metrics bind unexpectedly succeeded")
	}
}
