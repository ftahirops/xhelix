package egressguard

import (
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestEndpointValidateMatrix(t *testing.T) {
	zoned := netip.MustParseAddr("fe80::1%eth0")
	cases := []struct {
		name string
		ep   Endpoint
		ok   bool
	}{
		{"v4 tcp", Endpoint{netip.MustParseAddr("192.0.2.1"), 6, 443}, true},
		{"v6 udp", Endpoint{netip.MustParseAddr("2001:db8::1"), 17, 53}, true},
		{"v4-mapped v6", Endpoint{netip.MustParseAddr("::ffff:192.0.2.1"), 6, 80}, true},
		{"zero addr", Endpoint{netip.Addr{}, 6, 80}, false},
		{"zoned addr", Endpoint{zoned, 6, 80}, false},
		{"icmp", Endpoint{netip.MustParseAddr("192.0.2.1"), 1, 80}, false},
		{"proto 0", Endpoint{netip.MustParseAddr("192.0.2.1"), 0, 80}, false},
		{"port 0", Endpoint{netip.MustParseAddr("192.0.2.1"), 6, 0}, false},
		{"port max", Endpoint{netip.MustParseAddr("192.0.2.1"), 6, 65535}, true},
	}
	for _, c := range cases {
		if err := c.ep.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

// An IPv4-mapped IPv6 destination is the same kernel endpoint as the plain
// IPv4 one: the deny/allow key must be identical, otherwise a cage rule for
// 192.0.2.1 can be bypassed with ::ffff:192.0.2.1 (or vice versa).
func TestEncodeEndpointKeyV4MappedEqualsV4(t *testing.T) {
	a, err := encodeEndpointKey(9, Endpoint{netip.MustParseAddr("192.0.2.1"), 6, 443})
	if err != nil {
		t.Fatal(err)
	}
	b, err := encodeEndpointKey(9, Endpoint{netip.MustParseAddr("::ffff:192.0.2.1"), 6, 443})
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("v4-mapped key differs from v4 key:\n%x\n%x", a, b)
	}
}

func TestEncodeEndpointKeyRejectsInvalidEndpoints(t *testing.T) {
	for _, ep := range []Endpoint{
		{netip.Addr{}, 6, 1}, {netip.MustParseAddr("192.0.2.1"), 6, 0}, {netip.MustParseAddr("192.0.2.1"), 99, 1},
	} {
		if _, err := encodeEndpointKey(1, ep); err == nil {
			t.Errorf("accepted %+v", ep)
		}
	}
}

// Keys differing only in protocol, port or cgroup must differ (no aliasing
// of a TCP rule onto UDP, or one cage onto another).
func TestEncodeEndpointKeyDistinguishesTuple(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	base, _ := encodeEndpointKey(1, Endpoint{ip, 6, 443})
	for name, ep := range map[string]struct {
		cg uint64
		e  Endpoint
	}{
		"proto":  {1, Endpoint{ip, 17, 443}},
		"port":   {1, Endpoint{ip, 6, 444}},
		"cgroup": {2, Endpoint{ip, 6, 443}},
		"ip":     {1, Endpoint{netip.MustParseAddr("192.0.2.2"), 6, 443}},
	} {
		k, err := encodeEndpointKey(ep.cg, ep.e)
		if err != nil || k == base {
			t.Errorf("%s: aliasing (err=%v)", name, err)
		}
	}
}

func TestDenyCacheScopeAndExpiry(t *testing.T) {
	c := newDenyCache()
	c.add(1, 10, "203.0.113.1:443", time.Hour)
	if !c.has(1, 10, "203.0.113.1:443") {
		t.Fatal("added entry missing")
	}
	// different cgroup or lineage must not hit
	if c.has(1, 11, "203.0.113.1:443") || c.has(2, 10, "203.0.113.1:443") {
		t.Fatal("cache conflates scopes")
	}
	// empty key and non-positive ttl are never cached
	c.add(1, 10, "", time.Hour)
	c.add(1, 10, "x:1", 0)
	c.add(1, 10, "y:1", -time.Second)
	if c.Size() != 1 {
		t.Fatalf("size=%d", c.Size())
	}
	if c.has(1, 10, "") {
		t.Fatal("empty key matched")
	}
	// expiry
	c.add(1, 10, "short:1", time.Nanosecond)
	time.Sleep(2 * time.Millisecond)
	if c.has(1, 10, "short:1") {
		t.Fatal("expired entry still present")
	}
}

func TestDenyCacheRemoveScopeOnlyThatCgroupAndDest(t *testing.T) {
	c := newDenyCache()
	// IPv6 dest keys contain colons: removal must still match exactly.
	c.add(1, 10, "2001:db8::1:443", time.Hour)
	c.add(2, 10, "2001:db8::1:443", time.Hour) // other lineage, same scope
	c.add(1, 11, "2001:db8::1:443", time.Hour) // other cgroup
	c.add(1, 10, "2001:db8::2:443", time.Hour) // other dest
	c.removeScope(10, "2001:db8::1:443")
	if c.has(1, 10, "2001:db8::1:443") || c.has(2, 10, "2001:db8::1:443") {
		t.Error("scope entries not removed")
	}
	if !c.has(1, 11, "2001:db8::1:443") || !c.has(1, 10, "2001:db8::2:443") {
		t.Error("removeScope removed unrelated entries")
	}
}

func TestDenyCacheIsBounded(t *testing.T) {
	c := newDenyCache()
	for i := 0; i < c.maxEntries*3; i++ {
		c.add(1, 1, "h"+strconv.Itoa(i)+":1", time.Hour)
		if c.Size() > c.maxEntries {
			t.Fatalf("cache exceeded bound: %d", c.Size())
		}
	}
}

func TestDestKeyPrecedenceAndIPv6Split(t *testing.T) {
	r := Request{SNI: "sni.example", DNSName: "dns.example", DestIP: "192.0.2.1", DestPort: 443}
	if destKey(r) != "sni.example:443" {
		t.Error(destKey(r))
	}
	r.SNI = ""
	if destKey(r) != "dns.example:443" {
		t.Error(destKey(r))
	}
	r.DNSName = ""
	if destKey(r) != "192.0.2.1:443" {
		t.Error(destKey(r))
	}
	if destKey(Request{}) != "" {
		t.Error("empty request must have empty key")
	}
	if got := destKeyToIP("2001:db8::1:443"); got != "2001:db8::1" {
		t.Errorf("ipv6 split: %q", got)
	}
	if got := destKeyToIP("noport"); got != "noport" {
		t.Errorf("no colon: %q", got)
	}
}

func TestNormalizeInboundPortsLimitAndOrder(t *testing.T) {
	var many []InboundPort
	for i := 1; i <= bindPerPolicyLimit; i++ {
		many = append(many, InboundPort{6, uint16(i)})
	}
	if _, err := NormalizeInboundPorts(many); err != nil {
		t.Fatalf("exactly at limit refused: %v", err)
	}
	many = append(many, InboundPort{17, 1})
	if _, err := NormalizeInboundPorts(many); err == nil {
		t.Fatal("over limit accepted")
	}
	got, err := NormalizeInboundPorts([]InboundPort{{17, 5}, {6, 90}, {6, 80}})
	if err != nil || got[0] != (InboundPort{6, 80}) || got[1] != (InboundPort{6, 90}) || got[2] != (InboundPort{17, 5}) {
		t.Fatalf("order: %v %v", got, err)
	}
}
