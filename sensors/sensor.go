// Package sensors defines the contract every observation source
// must satisfy, plus the Phase-0 reference heartbeat sensor.
//
// Phase-1+ sensors (eBPF, FIM, decoys, NetIDS, identity, memory) all
// implement Sensor and emit normalised model.Event values.
package sensors

import (
	"context"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Sensor is the interface every observation source implements.
//
// Start must be idempotent and return promptly; long-running work
// goes in a goroutine that exits when ctx is cancelled. Stop must
// also be idempotent and complete within a few seconds.
type Sensor interface {
	Name() string
	Start(ctx context.Context, out chan<- model.Event) error
	Stop(ctx context.Context) error
	Health() Health
}

// Health describes a sensor's current operational state.
type Health struct {
	Healthy   bool
	Reason    string
	DropCount uint64
	LastEvent time.Time

	// Telemetry attachment details. Empty for sensors without kernel programs.
	ObjectPath       string
	AttachedPrograms int
	SkippedPrograms  int
	EventsReceived   uint64
	KernelAttempts   uint64
	DropKernel       uint64
	KernelLossKnown  bool
	// ProcessAncestryAvailable is true only when the kernel event ABI
	// provides enough authenticated generation data to verify parent edges.
	// False means callers must treat process-tree ancestry as incomplete.
	ProcessAncestryAvailable bool
	ProcessAncestryReason    string

	// Drop breakdown by cause (eBPF sensor; other sensors leave these 0).
	// DropCount remains the combined total for backward compatibility.
	DropRingbuf      uint64
	DropConsumerFull uint64
	DropDecode       uint64
}
