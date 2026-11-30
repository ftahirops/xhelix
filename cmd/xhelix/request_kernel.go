package main

import (
	"sync/atomic"
	"time"

	ebpfsensor "github.com/xhelix/xhelix/sensors/ebpf"

	"github.com/xhelix/xhelix/sensors"
)

// requestFCGIConfig carries the per-request-chain config to dispatch(); written
// once during startup before the pipeline is built.
var requestFCGIConfig struct {
	ports       []uint16
	learnChains bool
	clientExes  []string
	pendingTTL  time.Duration
}

// fcgiKernelHealth is the eBPF sensor whose health carries the FastCGI framing
// counters surfaced beside request.stats.
var fcgiKernelHealth atomic.Pointer[*ebpfsensor.Sensor]

// requestKernelHealth returns the kernel FastCGI capture state, nil when the
// eBPF sensor is not running.
func requestKernelHealth() *sensors.FCGIHealth {
	sp := fcgiKernelHealth.Load()
	if sp == nil || *sp == nil {
		return nil
	}
	return (*sp).Health().FCGI
}
