//go:build linux && xhelix_vm && !oldapi

package main

import "github.com/xhelix/xhelix/sensors"

// healthFlowFallback reads the counter the sensor exposes in Health.
func healthFlowFallback(w sensors.ScopeWorkload) uint64 { return w.FlowFallback }
