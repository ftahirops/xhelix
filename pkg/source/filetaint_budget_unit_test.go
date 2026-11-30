package source

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func TestFileTaintSharesTheEngineCeilingUnit(t *testing.T) {
	inv := budget.NewInventory(16)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes); err != nil {
		t.Fatal(err)
	}
	_ = NewFileTaintWithInventory(16, time.Minute, inv)
	if !inv.Healthy() {
		t.Fatal("file taint registration marked the shared inventory unhealthy (ceiling unit mismatch)")
	}
}
