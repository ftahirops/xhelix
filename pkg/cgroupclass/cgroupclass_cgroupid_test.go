package cgroupclass

import "testing"

// A cached entry is re-read when the kernel event's cgroup id differs
// (PID reuse / migration); same id hits the cache.
func TestClassifyCgroupRevalidatesOnCgroupChange(t *testing.T) {
	content := "0::/system.slice/nginx.service\n"
	reads := 0
	c := NewWithReader(0, func(string) ([]byte, error) { reads++; return []byte(content), nil })
	if got := c.ClassifyCgroup(10, 50); got.Unit != "nginx.service" || reads != 1 {
		t.Fatalf("first %+v reads=%d", got, reads)
	}
	content = "0::/user.slice/user-1000.slice/session-3.scope\n"
	if got := c.ClassifyCgroup(10, 50); got.Unit != "nginx.service" || reads != 1 {
		t.Fatalf("same cgroup id must hit cache: %+v reads=%d", got, reads)
	}
	if got := c.ClassifyCgroup(10, 51); got.Class != ClassUser || reads != 2 {
		t.Fatalf("stale entry served for a different cgroup id: %+v reads=%d", got, reads)
	}
	// An entry made without a cgroup id (Classify) is validated once.
	c.Classify(20)
	if c.ClassifyCgroup(20, 7); reads != 4 {
		t.Fatalf("unvalidated entry not re-read: reads=%d", reads)
	}
}
