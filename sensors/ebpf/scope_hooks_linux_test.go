//go:build linux

package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"strings"
	"testing"
)

// The kernel's cgroup_mkdir hook hashes the slice path with FNV-1a 64; the
// userspace name table must use exactly the same function or no slice is ever
// registered at creation.
func TestSliceNameHashMatchesFNV1a(t *testing.T) {
	const rel = "/xhelix.slice/xhelix-app1.slice"
	got, ok := sliceNameHash("/sys/fs/cgroup" + rel)
	if !ok {
		t.Fatal("a well-formed slice path was refused")
	}
	h := fnv.New64a()
	h.Write([]byte(rel))
	if got != h.Sum64() {
		t.Fatalf("hash %x, want FNV-1a %x of %q", got, h.Sum64(), rel)
	}
	// the cgroup mount point does not matter, only the part from /xhelix.slice/
	other, _ := sliceNameHash("/mnt/cg/xhelix.slice/xhelix-app1.slice")
	if other != got {
		t.Fatalf("mount point changed the hash")
	}
}

func TestSliceNameHashRefusesWhatTheKernelCannotMatch(t *testing.T) {
	if _, ok := sliceNameHash("/sys/fs/cgroup/system.slice/foo.service"); ok {
		t.Fatal("a path outside xhelix.slice was accepted")
	}
	long := "/sys/fs/cgroup/xhelix.slice/xhelix-"
	for i := 0; i < 100; i++ {
		long += "x"
	}
	if _, ok := sliceNameHash(long + ".slice"); ok {
		t.Fatal("a path over the kernel hook's 96-byte limit was accepted")
	}
}

func TestPlanCgroupMoveHooks(t *testing.T) {
	boom := errors.New("no such symbol")
	ok := func() error { return nil }
	fail := func() error { return boom }
	never := func() error { t.Fatal("the fallback must not be attached when the kprobe is"); return nil }

	// the kprobe attaches: it is the only one, no double reporting
	kp, tp := planCgroupMoveHooks(true, ok, never)
	if kp.State != "attached" || tp.State != "not_loaded" || kp.Skipped || tp.Skipped {
		t.Fatalf("kprobe ok: kp=%+v tp=%+v", kp, tp)
	}

	// the kprobe cannot attach (inlined / .isra): the tracepoint takes over, and
	// the degraded coverage is REPORTED (counted as a skipped program), not silent
	kp, tp = planCgroupMoveHooks(true, fail, ok)
	if kp.State != "skipped" || !kp.Skipped || tp.State != "attached" || tp.Skipped {
		t.Fatalf("tracepoint fallback: kp=%+v tp=%+v", kp, tp)
	}
	if !strings.Contains(kp.Reason, "ITSELF") {
		t.Fatalf("the reason must say what the fallback cannot see: %q", kp.Reason)
	}

	// neither attaches in scoped mode: coverage is REPORTED as incomplete
	kp, tp = planCgroupMoveHooks(true, fail, fail)
	if !kp.Skipped || kp.State != "skipped" || tp.State != "skipped" || !strings.Contains(kp.Reason, "NOT reported") {
		t.Fatalf("both failed, scoped: kp=%+v tp=%+v (must count as a skipped program)", kp, tp)
	}

	// host mode: the hooks emit nothing, so no coverage is lost
	kp, tp = planCgroupMoveHooks(false, fail, fail)
	if kp.Skipped || tp.Skipped || kp.State != "not_loaded" || tp.State != "not_loaded" {
		t.Fatalf("both failed, host mode: kp=%+v tp=%+v", kp, tp)
	}
	kp, tp = planCgroupMoveHooks(false, fail, ok)
	if kp.Skipped || tp.Skipped {
		t.Fatalf("host mode with the fallback: kp=%+v tp=%+v", kp, tp)
	}
}

// scopeAcct mirrors struct xh_scope_acct byte for byte (the kernel updates the
// counters in place; userspace reads the whole value).
func TestScopeAcctLayoutMatchesKernelStruct(t *testing.T) {
	if got := binary.Size(scopeAcct{}); got != 48 {
		t.Fatalf("scopeAcct is %d bytes, struct xh_scope_acct is 48", got)
	}
	raw := make([]byte, 48)
	for i, off := range []int{0, 8, 16, 24, 32} { // emitted, lost, lost_bytes, flow_fallback, used
		binary.LittleEndian.PutUint64(raw[off:], uint64(i+1))
	}
	binary.LittleEndian.PutUint32(raw[40:], 6) // flows
	var a scopeAcct
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &a); err != nil {
		t.Fatal(err)
	}
	if a.Emitted != 1 || a.Lost != 2 || a.LostBytes != 3 || a.FlowFallback != 4 || a.Used != 5 || a.Flows != 6 {
		t.Fatalf("decoded %+v", a)
	}
	sum := a.add(a)
	if sum.FlowFallback != 8 || sum.LostBytes != 6 || sum.Emitted != 2 || sum.Lost != 4 {
		t.Fatalf("add: %+v", sum)
	}
}
