package budget

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	DefaultMaxInventoryResources = 256
	MaxInventoryNameBytes        = 128
	MaxInventoryUnitBytes        = 32
	EngineEstimatedBytesResource = "engine.state.estimated_bytes"
	// EngineEstimatedBytesUnit is the ONE unit string every component must use when
	// registering the shared engine ceiling: the inventory rejects a second
	// registration whose unit differs, so a mismatch makes whichever component
	// registers second fail (imagecache failed closed at daemon start this way).
	EngineEstimatedBytesUnit    = "bytes"
	DefaultEngineEstimatedBytes = 128 * 1024 * 1024
)

var ErrCapacityExceeded = errors.New("resource budget capacity exceeded")

// Inventory is a bounded registry for component resource budgets. Components
// register finite limits once and reserve/release units as state is admitted
// and removed. It is intentionally an accounting aid, not a process-wide heap
// meter: callers must choose a unit whose relationship to resource use is
// documented and conservative.
type Inventory struct {
	mu        sync.Mutex
	max       int
	resources map[string]*resourceBudget
	faults    uint64
	rejected  uint64
	healthy   atomic.Bool
}

type resourceBudget struct {
	name, unit      string
	limit, used     uint64
	highWater       uint64
	rejected        uint64
	accountingFault bool
}

// ResourceSnapshot is a stable view of a registered budget.
type ResourceSnapshot struct {
	Name            string `json:"name"`
	Unit            string `json:"unit"`
	Limit           uint64 `json:"limit"`
	Used            uint64 `json:"used"`
	HighWater       uint64 `json:"high_water"`
	Rejected        uint64 `json:"rejected"`
	AccountingFault bool   `json:"accounting_fault"`
}

// InventoryHealth reports aggregate accounting integrity. Rejected admission
// is degraded health even when the used value remains within its limit.
type InventoryHealth struct {
	Healthy         bool   `json:"healthy"`
	Registered      int    `json:"registered"`
	Rejected        uint64 `json:"rejected"`
	AccountingFault uint64 `json:"accounting_faults"`
}

func NewInventory(maxResources int) *Inventory {
	if maxResources <= 0 {
		maxResources = DefaultMaxInventoryResources
	}
	if maxResources > DefaultMaxInventoryResources {
		maxResources = DefaultMaxInventoryResources
	}
	i := &Inventory{max: maxResources, resources: make(map[string]*resourceBudget, maxResources)}
	i.healthy.Store(true)
	return i
}

func validInventoryName(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

// Register declares a fixed resource limit. Re-registering the same name
// with identical metadata is idempotent; changing a live budget is rejected.
func (i *Inventory) Register(name, unit string, limit uint64) error {
	if i == nil || !validInventoryName(name, MaxInventoryNameBytes) || !validInventoryName(unit, MaxInventoryUnitBytes) || limit == 0 {
		if i != nil {
			i.healthy.Store(false)
		}
		return errors.New("invalid resource budget registration")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if existing := i.resources[name]; existing != nil {
		if existing.unit == unit && existing.limit == limit {
			return nil
		}
		i.healthy.Store(false)
		return errors.New("resource budget already registered with different limit")
	}
	if len(i.resources) >= i.max {
		i.healthy.Store(false)
		return errors.New("resource budget inventory capacity exceeded")
	}
	i.resources[name] = &resourceBudget{name: name, unit: unit, limit: limit}
	return nil
}

// RegisterCeiling registers an upper bound for a shared resource. An existing
// registration with the same unit and a stricter limit is accepted; a looser
// limit or a different unit is rejected. This lets daemon components share a
// conservatively lowered aggregate cap without silently widening it.
func (i *Inventory) RegisterCeiling(name, unit string, max uint64) error {
	if i == nil || !validInventoryName(name, MaxInventoryNameBytes) || !validInventoryName(unit, MaxInventoryUnitBytes) || max == 0 {
		if i != nil {
			i.healthy.Store(false)
		}
		return errors.New("invalid resource budget ceiling")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if existing := i.resources[name]; existing != nil {
		if existing.unit == unit && existing.limit <= max {
			return nil
		}
		i.healthy.Store(false)
		return fmt.Errorf("resource %q has unit/limit %q/%d, exceeds requested ceiling %q/%d", name, existing.unit, existing.limit, unit, max)
	}
	if len(i.resources) >= i.max {
		i.healthy.Store(false)
		return errors.New("resource budget inventory capacity exceeded")
	}
	i.resources[name] = &resourceBudget{name: name, unit: unit, limit: max}
	return nil
}

// Acquire atomically reserves amount from every named resource or reserves
// none. Unknown names and limit failures are explicit errors and counted as
// rejected admission for each identifiable resource.
func (i *Inventory) Acquire(amounts map[string]uint64) error {
	if i == nil || len(amounts) == 0 {
		if i != nil {
			i.healthy.Store(false)
		}
		return errors.New("resource inventory unavailable")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(amounts) > i.max {
		i.rejected++
		i.healthy.Store(false)
		return errors.New("resource reservation exceeds inventory bound")
	}
	var failed error
	for name, n := range amounts {
		r := i.resources[name]
		if r == nil {
			i.rejected++
			i.healthy.Store(false)
			if failed == nil {
				failed = fmt.Errorf("resource %q is not registered", name)
			}
			continue
		}
		if n == 0 || r.used > r.limit || n > r.limit-r.used {
			r.rejected++
			i.healthy.Store(false)
			if failed == nil {
				failed = fmt.Errorf("%w: %q", ErrCapacityExceeded, name)
			}
		}
	}
	if failed != nil {
		return failed
	}
	for name, n := range amounts {
		r := i.resources[name]
		r.used += n
		if r.used > r.highWater {
			r.highWater = r.used
		}
	}
	return nil
}

// Replace atomically changes one resource reservation from oldAmount to
// newAmount. It is useful for replacing an existing cached value without
// temporarily releasing its protection against concurrent admissions.
func (i *Inventory) Replace(name string, oldAmount, newAmount uint64) error {
	if i == nil {
		return errors.New("resource inventory unavailable")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	r := i.resources[name]
	if r == nil {
		i.healthy.Store(false)
		return fmt.Errorf("resource %q is not registered", name)
	}
	if oldAmount > r.used {
		r.accountingFault = true
		i.faults++
		i.healthy.Store(false)
		return fmt.Errorf("resource %q accounting underflow", name)
	}
	base := r.used - oldAmount
	if newAmount == 0 || newAmount > r.limit-base {
		r.rejected++
		i.healthy.Store(false)
		return fmt.Errorf("resource %q replacement exceeds capacity", name)
	}
	r.used = base + newAmount
	if r.used > r.highWater {
		r.highWater = r.used
	}
	return nil
}

// Adjust atomically replaces reservations across a bounded set of resources.
// All resource names must be registered and each old amount must be covered
// by current usage. No reservation changes if any proposed new total exceeds
// its registered limit.
func (i *Inventory) Adjust(oldAmounts, newAmounts map[string]uint64) error {
	if i == nil || len(oldAmounts)+len(newAmounts) == 0 || len(oldAmounts)+len(newAmounts) > 2*i.max {
		if i != nil {
			i.healthy.Store(false)
		}
		return errors.New("invalid resource adjustment")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	final := make(map[string]uint64, len(oldAmounts)+len(newAmounts))
	for name, old := range oldAmounts {
		r := i.resources[name]
		if r == nil {
			i.healthy.Store(false)
			return fmt.Errorf("resource %q is not registered", name)
		}
		if old > r.used {
			r.accountingFault = true
			i.faults++
			i.healthy.Store(false)
			return fmt.Errorf("resource %q accounting underflow", name)
		}
		final[name] = r.used - old
	}
	for name, next := range newAmounts {
		r := i.resources[name]
		if r == nil {
			i.healthy.Store(false)
			return fmt.Errorf("resource %q is not registered", name)
		}
		base, ok := final[name]
		if !ok {
			base = r.used
		}
		if next == 0 || base > r.limit || next > r.limit-base {
			r.rejected++
			i.healthy.Store(false)
			return fmt.Errorf("%w: %q replacement", ErrCapacityExceeded, name)
		}
		final[name] = base + next
	}
	for name, used := range final {
		r := i.resources[name]
		r.used = used
		if used > r.highWater {
			r.highWater = used
		}
	}
	return nil
}

// Release returns previously reserved units. Releasing more than the current
// reservation marks a sticky accounting fault instead of silently clamping.
func (i *Inventory) Release(name string, amount uint64) error {
	if i == nil {
		return errors.New("resource inventory unavailable")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	r := i.resources[name]
	if r == nil {
		i.healthy.Store(false)
		return fmt.Errorf("resource %q is not registered", name)
	}
	if amount == 0 || amount > r.used {
		r.accountingFault = true
		i.faults++
		i.healthy.Store(false)
		return fmt.Errorf("resource %q accounting underflow", name)
	}
	r.used -= amount
	return nil
}

func (i *Inventory) Snapshot() []ResourceSnapshot {
	rows, _ := i.SnapshotWithHealth()
	return rows
}

// SnapshotWithHealth returns a coherent resource and health view under one
// inventory lock, so operators never compare counters from different moments.
func (i *Inventory) SnapshotWithHealth() ([]ResourceSnapshot, InventoryHealth) {
	if i == nil {
		return nil, InventoryHealth{Healthy: false}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]ResourceSnapshot, 0, len(i.resources))
	h := InventoryHealth{Healthy: i.healthy.Load() && i.rejected == 0 && i.faults == 0, Registered: len(i.resources), Rejected: i.rejected, AccountingFault: i.faults}
	for _, r := range i.resources {
		out = append(out, ResourceSnapshot{Name: r.name, Unit: r.unit, Limit: r.limit, Used: r.used, HighWater: r.highWater, Rejected: r.rejected, AccountingFault: r.accountingFault})
		h.Rejected += r.rejected
		if r.accountingFault || r.rejected != 0 || r.used > r.limit {
			h.Healthy = false
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out, h
}

func (i *Inventory) Health() InventoryHealth {
	_, h := i.SnapshotWithHealth()
	return h
}

// Healthy is the cheap sticky health check for hot admission paths. Once a
// reservation is rejected or accounting fails, health remains degraded until
// the inventory is replaced by a fresh instance and reconciled.
func (i *Inventory) Healthy() bool {
	return i != nil && i.healthy.Load()
}
