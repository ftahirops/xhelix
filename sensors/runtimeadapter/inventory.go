package runtimeadapter

import (
	"fmt"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	adapterEntriesResource = "runtimeadapter.entries"
	adapterEntryLimit      = uint64(64 + 64 + 128)
	adapterConnectionBytes = uint64(512)
	adapterIdentityBytes   = uint64(128)
)

func initInventory(inventory *budget.Inventory) error {
	if inventory == nil {
		return nil
	}
	if err := inventory.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return fmt.Errorf("register runtime adapter byte ceiling: %w", err)
	}
	if err := inventory.RegisterCeiling(adapterEntriesResource, "entries", adapterEntryLimit); err != nil {
		return fmt.Errorf("register runtime adapter entry ceiling: %w", err)
	}
	return nil
}

func reserveInventory(inventory *budget.Inventory, bytes, entries uint64) error {
	if inventory == nil {
		return nil
	}
	if bytes == 0 || entries == 0 {
		return fmt.Errorf("invalid runtime adapter reservation")
	}
	return inventory.Acquire(map[string]uint64{
		budget.EngineEstimatedBytesResource: bytes,
		adapterEntriesResource:              entries,
	})
}

func releaseInventory(inventory *budget.Inventory, bytes, entries uint64) error {
	if inventory == nil {
		return nil
	}
	if bytes == 0 || entries == 0 {
		return fmt.Errorf("invalid runtime adapter release")
	}
	return inventory.Adjust(map[string]uint64{
		budget.EngineEstimatedBytesResource: bytes,
		adapterEntriesResource:              entries,
	}, nil)
}

func identityBytes(signer string) uint64 {
	return adapterIdentityBytes + uint64(len(signer))
}
