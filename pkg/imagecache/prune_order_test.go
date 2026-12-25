package imagecache

import (
	"strings"
	"testing"
)

// Events of different workloads reach dispatch out of kernel-time order (a
// flooder's backlog is minutes older than a neighbour's fresh events). The
// idle-binding sweep walks every tracked process, so it must stay rate limited
// when event times go backwards; it used to run on every such event (30% of
// the daemon's CPU in a 50 000-connect flood).
func TestPruneIsRateLimitedWhenEventTimeGoesBackwards(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100, CGroupID: 7}
	img := &Image{Path: "/bin/x", Size: 1, SHA256: strings.Repeat("a", 64), Verified: true}
	if err := c.BindProcessExecutable(id, 200, img); err != nil {
		t.Fatal(err)
	}
	const sec = uint64(1_000_000_000)
	base := c.pruneSweeps
	for i := 0; i < 1000; i++ {
		// fresh event, then a backlog event 100 s older, alternating
		c.ProcessExecutableAt(id, 500*sec)
		c.ProcessExecutableAt(id, 400*sec)
	}
	if n := c.pruneSweeps - base; n > 4 {
		t.Fatalf("%d sweeps for 2000 lookups within the same second window; want at most a few", n)
	}
}
