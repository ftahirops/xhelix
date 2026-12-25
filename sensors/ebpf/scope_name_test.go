//go:build linux

package ebpf

import (
	"strings"
	"testing"
	"unsafe"
)

// The kernel value is {idx u32, len u32, path[96]}: the hook compares the full
// path, so a cgroup whose path merely HASHES like a registered slice is not put
// in scope under its identity.
func TestScopeNameValueCarriesFullPath(t *testing.T) {
	if unsafe.Sizeof(scopeNameVal{}) != 104 {
		t.Fatalf("scopeNameVal is %d bytes, kernel struct xh_scope_name is 104", unsafe.Sizeof(scopeNameVal{}))
	}
	v, ok := newScopeNameVal(7, "/sys/fs/cgroup/xhelix.slice/xhelix-app1.slice")
	if !ok || v.Idx != 7 || int(v.Len) != len("/xhelix.slice/xhelix-app1.slice") ||
		string(v.Path[:v.Len]) != "/xhelix.slice/xhelix-app1.slice" || v.Path[v.Len] != 0 {
		t.Fatalf("%+v ok=%v", v, ok)
	}
	if _, ok := newScopeNameVal(1, "/sys/fs/cgroup/system.slice/x.service"); ok {
		t.Fatal("a path outside xhelix.slice accepted")
	}
}

// The longest registrable workload name still fits the kernel hook's path
// buffer, so no registered slice silently skips creation-time scope.
func TestLongestWorkloadSlicePathFitsKernelHook(t *testing.T) {
	p := "/sys/fs/cgroup/xhelix.slice/xhelix-" + strings.Repeat("a", 48) + ".slice"
	if _, ok := sliceNameHash(p); !ok {
		t.Fatal("a 48-character workload name does not fit the kernel hook")
	}
}

// A slice the kernel put in scope (cgroup_mkdir) is adopted only if it is a
// slice userspace itself resolved from a registered path. An impostor id is
// evicted and never folded into any workload's totals.
func TestAdoptKernelScopedSlice(t *testing.T) {
	idxPath := map[uint32]string{1: "/cg/xhelix.slice/xhelix-app1.slice", 2: "/cg/xhelix.slice/xhelix-app2.slice"}
	inoOf := func(p string) uint64 {
		if p == "/cg/xhelix.slice/xhelix-app1.slice" {
			return 100
		}
		return 0 // app2's slice does not exist
	}
	if !adoptableKernelSlice(100, 1, idxPath, inoOf) {
		t.Fatal("the registered slice was not adopted")
	}
	if adoptableKernelSlice(999, 1, idxPath, inoOf) {
		t.Fatal("an impostor id under a registered index was adopted")
	}
	if adoptableKernelSlice(100, 2, idxPath, inoOf) {
		t.Fatal("a real id under the wrong workload index was adopted")
	}
	if adoptableKernelSlice(100, 9, idxPath, inoOf) {
		t.Fatal("an unknown index was adopted")
	}
}
