package runtimecontext

import (
	"fmt"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const (
	runtimeEntriesResource = "runtimecontext.entries"
	maxTrackedOperations   = 1024
	maxHandoffTokens       = 4096
	runtimeEntryLimit      = uint64(MaxSessions + MaxSessions*MaxActive + MaxSessions*maxTrackedOperations + maxHandoffTokens)
	runtimeSessionBytes    = uint64(512)
	runtimeActiveBytes     = uint64(768)
	runtimeOperationBytes  = uint64(192)
	runtimeHandoffBytes    = uint64(384)
)

func initRuntimeInventory(inventory *budget.Inventory) error {
	if inventory == nil {
		return nil
	}
	if err := inventory.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return fmt.Errorf("register runtime adapter byte ceiling: %w", err)
	}
	if err := inventory.RegisterCeiling(runtimeEntriesResource, "entries", runtimeEntryLimit); err != nil {
		return fmt.Errorf("register runtime adapter entry ceiling: %w", err)
	}
	return nil
}

func (r *Receiver) reserveState(bytes, entries uint64) error {
	if r.inventory == nil {
		return nil
	}
	if bytes == 0 || entries == 0 {
		return fmt.Errorf("invalid runtime state reservation")
	}
	return r.inventory.Acquire(map[string]uint64{
		budget.EngineEstimatedBytesResource: bytes,
		runtimeEntriesResource:              entries,
	})
}

func (r *Receiver) releaseState(bytes, entries uint64) error {
	if r.inventory == nil {
		return nil
	}
	if bytes == 0 || entries == 0 {
		return fmt.Errorf("invalid runtime state release")
	}
	return r.inventory.Adjust(map[string]uint64{
		budget.EngineEstimatedBytesResource: bytes,
		runtimeEntriesResource:              entries,
	}, nil)
}

func (r *Receiver) releaseActiveState(a active) error {
	if a.operationCount == ^uint64(0) || a.stateBytes > ^uint64(0)-a.operationBytes {
		return fmt.Errorf("runtime active reservation overflow")
	}
	return r.releaseState(a.stateBytes+a.operationBytes, 1+a.operationCount)
}

func activeContextBytes(c Context) uint64 {
	return runtimeActiveBytes + uint64(len(c.ID)+len(c.Module)+len(c.Workflow))
}

func operationStateBytes(id, identity string) uint64 {
	return runtimeOperationBytes + uint64(len(id)+len(identity))
}

func handoffStateBytes(token string, target workloadidentity.Scope) uint64 {
	return runtimeHandoffBytes + uint64(len(token)+len(target.Organization)+len(target.Tenant)+len(target.Application)+len(target.Role))
}
