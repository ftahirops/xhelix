package imagecache

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/budget"
)

// The daemon shares ONE inventory across components. runtimeadapter, dnsresolver
// and the baseline scorers register the engine ceiling with the canonical unit;
// the image cache must be able to register after (or before) them. A unit
// mismatch made it fail closed at daemon start ("exceeds requested ceiling").
func TestProcessJournalBudgetsShareTheEngineCeilingUnit(t *testing.T) {
	for _, order := range []string{"others-first", "imagecache-first"} {
		inv := budget.NewInventory(16)
		other := func() {
			if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes); err != nil {
				t.Fatalf("%s: other component ceiling: %v", order, err)
			}
		}
		if order == "others-first" {
			other()
		}
		if err := registerProcessJournalBudgets(inv); err != nil {
			t.Fatalf("%s: image cache budgets refused: %v", order, err)
		}
		if order == "imagecache-first" {
			other()
		}
		if !inv.Healthy() {
			t.Fatalf("%s: inventory unhealthy after both registered", order)
		}
	}
}
