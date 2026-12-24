package cagepivot

import (
	"net/netip"
	"testing"
)

// A relay dials the moment it accepts, usually BEFORE the daemon has looked at
// the caged connect. That dial is already in the table at lookup time; it is
// still the relay's, because its socket was created after the socket the relay
// accepted from the caged workload (inode order), unlike a pool connection
// the relay held earlier.
func TestRelayDialBeforeTheLookupIsStillCaught(t *testing.T) {
	r, f, c := relayEnv(t, nil)
	f.row(netip.MustParseAddr("10.0.0.5"), 51000, denied, 443, 0x01, 7001) // created after accept (6002)
	f.fd(200, 6, 7001)
	f.row(netip.MustParseAddr("10.0.0.5"), 51009, denied, 443, 0x01, 5500) // pool, older than the caged connect
	f.fd(200, 8, 5500)
	if r.CagedConnect("app1", 100, lo, 5432, t0) == nil {
		t.Fatal("listener not found")
	}
	if len(c.f) != 1 || c.f[0].Remote.Port() != 443 {
		t.Fatalf("want the one post-accept dial, got %+v", c.f)
	}
}
