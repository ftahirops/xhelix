//go:build !xhelix_vm

package main

import (
	"time"

	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// The injected-clock seam of the learn -> review -> shadow -> activation
// chain. In every build WITHOUT the xhelix_vm tag (all releases) it is the
// identity: real wall time, real intervals, real event times. The accelerated
// implementation exists only in vclock_vm.go.

// vclockEnabled is false in every release build.
const vclockEnabled = false

// vclockNow is the chain's "now".
func vclockNow() time.Time { return time.Now().UTC() }

// vclockInterval is a chain ticker period.
func vclockInterval(d time.Duration) time.Duration { return d }

// vclockTickInterval is the shadow gate's tick period.
func vclockTickInterval(d time.Duration) time.Duration { return d }

// vclockEventTime returns nil: the pipeline keeps the event's own time.
func vclockEventTime() func(time.Time) time.Time { return nil }

// vclockShadowClock is the shadow gate's clock.
func vclockShadowClock() shadowgate.Clock { return shadowgate.RealClock() }
