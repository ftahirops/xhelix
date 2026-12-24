package cagepivot

import (
	"net/netip"
	"testing"
)

// The relay's upstream connection can be gone by the first poll (the far end
// rejected what the relay sent): a dial already visible when the watch starts
// must be reported at once, not only if it is still open 200 ms later.
func TestRelayShortLivedDialSeenAtWatchStart(t *testing.T) {
	r, f, c := relayEnv(t, func(i int, f *fakeProc) {
		if i == 0 { // before the first poll the upstream connection closes
			f.rows = f.rows[:len(f.rows)-1]
			f.flush()
		}
	})
	f.row(netip.MustParseAddr("10.0.0.5"), 51000, denied, 443, 0x01, 7001) // created after accept (6002)
	f.fd(200, 6, 7001)
	if r.CagedConnect("app1", 100, lo, 5432, t0) == nil {
		t.Fatal("listener not found")
	}
	if len(c.f) != 1 {
		t.Fatalf("a dial that closed before the first poll was missed: %+v", c.f)
	}
}
