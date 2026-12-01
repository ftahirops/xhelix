package imagecache

import (
	"strings"
	"testing"
)

func TestProcessExecutableLookupUsesExecGenerationAndLifetime(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100, CGroupID: 7}
	first := &Image{Path: "/bin/first", Size: 12, SHA256: strings.Repeat("a", 64), Verified: true}
	second := &Image{Path: "/bin/second", Size: 13, SHA256: strings.Repeat("b", 64), Verified: true}
	if err := c.BindProcessExecutable(id, 200, first); err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 400, second); err != nil {
		t.Fatal(err)
	}
	got, ok := c.ProcessExecutableAt(id, 300)
	if !ok || got.SHA256 != first.SHA256 {
		t.Fatalf("pre-exec delayed event got %+v, found=%v", got, ok)
	}
	got, ok = c.ProcessExecutableAt(id, 500)
	if !ok || got.SHA256 != second.SHA256 {
		t.Fatalf("post-exec event got %+v, found=%v", got, ok)
	}

	reused := id
	reused.StartBootNS = 1000
	if _, ok := c.ProcessExecutableAt(reused, 1100); ok {
		t.Fatal("PID reuse inherited prior execution identity")
	}
	c.ForgetProcessExecutable(id)
	if _, ok := c.ProcessExecutableAt(id, 600); ok {
		t.Fatal("exited process retained execution identity")
	}
}

func TestProcessExecutableRejectsUnverifiedOrInvalidIdentity(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100, CGroupID: 7}
	image := &Image{Path: "/bin/app", Size: 12, SHA256: strings.Repeat("c", 64)}
	if err := c.BindProcessExecutable(id, 200, image); err == nil {
		t.Fatal("unverified image accepted")
	}
	if err := c.BindProcessExecutable(ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100}, 200, &Image{Path: "/bin/app", Size: 12, SHA256: strings.Repeat("c", 64), Verified: true}); err == nil {
		t.Fatal("identity without cgroup accepted")
	}
	if err := c.BindProcessExecutable(id, 99, &Image{Path: "/bin/app", Size: 12, SHA256: strings.Repeat("c", 64), Verified: true}); err == nil {
		t.Fatal("exec time preceding process start accepted")
	}
}

func TestProcessExecutableHistoryExpiresAndStaysBounded(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100, CGroupID: 7}
	for i := uint64(1); i <= maxProcessExecutions+1; i++ {
		image := &Image{Path: "/bin/app", Size: 12, SHA256: strings.Repeat("d", 63) + string(rune('0'+i%10)), Verified: true}
		if err := c.BindProcessExecutable(id, 100+i*10, image); err != nil {
			t.Fatal(err)
		}
	}
	h := c.processImages[id]
	if h == nil || len(h.entries) != maxProcessExecutions {
		t.Fatalf("exec history was not capped: %+v", h)
	}
	if _, ok := c.ProcessExecutableAt(id, 100+10); ok {
		t.Fatal("truncated old exec history remained attributable")
	}
	later := id
	image := &Image{Path: "/bin/app", Size: 12, SHA256: strings.Repeat("e", 64), Verified: true}
	if err := c.BindProcessExecutable(later, 100+20, image); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.ProcessExecutableAt(id, 200+processIdentityMaxAgeNS+1); ok {
		t.Fatal("expired process identity remained attributable")
	}
}

// The idle sweep is rate-limited; expiry must still be exact for the identity
// being looked up, and a sweep inside the interval must not resurrect it.
func TestProcessExecutableExpiryExactWhenSweepIsRateLimited(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-a", PID: 7, StartBootNS: 100, CGroupID: 1}
	other := ProcessIdentity{BootID: "boot-a", PID: 8, StartBootNS: 100, CGroupID: 1}
	img := &Image{Path: "/bin/x", Size: 1, SHA256: strings.Repeat("a", 64), Verified: true}
	if err := c.BindProcessExecutable(id, 200, img); err != nil {
		t.Fatal(err)
	}
	// A sweep runs at a time just inside the previous sweep interval.
	late := 200 + processIdentityMaxAgeNS + 1
	if err := c.BindProcessExecutable(other, late-1, img); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.ProcessExecutableAt(id, late); ok {
		t.Fatal("expired binding served because the sweep was rate-limited")
	}
	if _, ok := c.ProcessExecutableAt(other, late); !ok {
		t.Fatal("fresh binding lost")
	}
	// Re-binding the expired identity starts a fresh history (no stale entry).
	if err := c.BindProcessExecutable(id, late+5, img); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.ProcessExecutableAt(id, late+6); !ok || got.ExecBootNS != late+5 {
		t.Fatalf("rebind after expiry = %+v ok=%v", got, ok)
	}
}
