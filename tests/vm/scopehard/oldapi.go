//go:build linux && xhelix_vm && oldapi

package main

import "github.com/xhelix/xhelix/sensors"

// Build tag oldapi: compile against a sensor that predates Health's FlowFallback
// (used only to run this fixture against the unfixed code and show it FAILS).
func healthFlowFallback(w sensors.ScopeWorkload) uint64 { return 0 }
