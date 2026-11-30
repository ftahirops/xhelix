//go:build linux

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// validateObjectABI rejects stale or incomplete sensor objects before any
// program is loaded. These maps and process lifecycle hooks are the minimum
// runtime contract; optional probes are reported by the attach path.
func validateObjectABI(spec *ebpf.CollectionSpec) error {
	if spec == nil {
		return fmt.Errorf("ebpf object ABI: empty collection spec")
	}
	type mapABI struct {
		typ        ebpf.MapType
		keySize    uint32
		valueSize  uint32
		minEntries uint32
	}
	requiredMaps := map[string]mapABI{
		"xh_events":        {typ: ebpf.RingBuf, minEntries: 4096},
		"xh_reserve_stats": {typ: ebpf.PerCPUArray, keySize: 4, valueSize: 8, minEntries: 2},
	}
	for name, want := range requiredMaps {
		m := spec.Maps[name]
		if m == nil {
			return fmt.Errorf("ebpf object ABI: required map %q missing; rebuild and reinstall xhelix-progs.o", name)
		}
		if m.Type != want.typ || m.KeySize != want.keySize || m.ValueSize != want.valueSize || m.MaxEntries < want.minEntries {
			return fmt.Errorf("ebpf object ABI: map %q has type=%s key=%d value=%d entries=%d; want type=%s key=%d value=%d entries>=%d; rebuild and reinstall xhelix-progs.o",
				name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries, want.typ, want.keySize, want.valueSize, want.minEntries)
		}
	}
	requiredSections := map[string]bool{
		"tp/sched/sched_process_exec": false,
		"tp/sched/sched_process_exit": false,
	}
	for _, p := range spec.Programs {
		if _, required := requiredSections[p.SectionName]; required {
			requiredSections[p.SectionName] = true
		}
	}
	for section, found := range requiredSections {
		if !found {
			return fmt.Errorf("ebpf object ABI: required process hook %q missing; rebuild and reinstall xhelix-progs.o", section)
		}
	}
	return nil
}
