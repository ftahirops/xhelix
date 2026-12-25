package cagedns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// F15: special-use space, addresses embedding private v4, and the host's own
// addresses are refused unless the signed static entries list that exact address.
func TestResolverRefusesSpecialUseAndEmbeddedPrivate(t *testing.T) {
	rig := newRig(t, oneName())
	for _, a := range []string{
		"192.0.0.9", "198.18.0.1", "198.19.255.1", "240.0.0.1", "250.1.2.3", "0.1.2.3",
		"64:ff9b::a00:1",                       // NAT64 embedding 10.0.0.1
		"64:ff9b::7f00:1",                      // NAT64 embedding 127.0.0.1
		"64:ff9b::a9fe:a9fe",                   // NAT64 embedding the metadata address
		"64:ff9b:1::1",                         // local-use NAT64
		"2002:0a00:0001::1",                    // 6to4 embedding 10.0.0.1
		"2002:7f00:0001::1",                    // 6to4 embedding 127.0.0.1
		"2002:c0a8:0101::1",                    // 6to4 embedding 192.168.1.1
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"100::1", "::2", "fec0::1",
	} {
		rig.look.set("x.example.com", a)
		r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now, LocalAddrs: func() []netip.Addr { return nil }})
		if _, err := r.Resolve(context.Background(), "x.example.com", nil); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted", a)
		}
		// listed exactly in the signed static entries: allowed (the owner decided)
		if _, err := r.Resolve(context.Background(), "x.example.com", Explicit{netip.MustParseAddr(a): {}}); err != nil {
			t.Errorf("%s explicitly listed was refused: %v", a, err)
		}
	}
	// ordinary public space, including a NAT64/6to4 embedding of a PUBLIC v4, stays usable
	for _, a := range []string{"93.184.216.34", "2606:4700::1111", "64:ff9b::5db8:d822", "2002:5db8:d822::1"} {
		rig.look.set("x.example.com", a)
		r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now, LocalAddrs: func() []netip.Addr { return nil }})
		if _, err := r.Resolve(context.Background(), "x.example.com", nil); err != nil {
			t.Errorf("public %s refused: %v", a, err)
		}
	}
}

func TestResolverRefusesAddressesLocalToTheHost(t *testing.T) {
	rig := newRig(t, oneName())
	local := []netip.Addr{netip.MustParseAddr("93.184.216.77"), netip.MustParseAddr("2606:4700::7")}
	r := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now, LocalAddrs: func() []netip.Addr { return local }})
	for _, a := range []string{"93.184.216.77", "2606:4700::7"} {
		rig.look.set("self.example.com", a)
		if _, err := r.Resolve(context.Background(), "self.example.com", nil); !errors.Is(err, ErrRefused) {
			t.Errorf("host-local %s accepted", a)
		}
		if _, err := NewResolver(ResolverOptions{Lookup: rig.look, Now: rig.clock.Now, LocalAddrs: func() []netip.Addr { return local }}).Resolve(context.Background(), "self.example.com", Explicit{netip.MustParseAddr(a): {}}); err != nil {
			t.Errorf("explicitly listed host-local %s refused: %v", a, err)
		}
	}
	rig.look.set("other.example.com", "93.184.216.78")
	if _, err := r.Resolve(context.Background(), "other.example.com", nil); err != nil {
		t.Errorf("a non-local address was refused: %v", err)
	}
}

// F15: when the active policy cannot be read, the kernel set is narrowed to the
// last known static set at once; the workload is no longer skipped with its
// resolved addresses left allowed.
func TestRefresherPolicyErrorNarrowsToStatic(t *testing.T) {
	rig := newRig(t, oneName(), ep("203.0.113.9", 5432))
	rig.look.set("api.example.com", "93.184.216.34")
	ctx := context.Background()
	rig.ref.Refresh(ctx)
	if got := ips(rig.upd.last); got != "93.184.216.34:443,203.0.113.9:5432" && got != "203.0.113.9:5432,93.184.216.34:443" {
		t.Fatalf("initial set %q", got)
	}
	rig.ref.o.Policy = func(string) (Allowed, error) { return Allowed{}, errors.New("policy does not verify") }
	rig.clock.Add(5 * time.Minute) // beyond MinUpdateInterval
	rig.ref.Refresh(ctx)
	if got := ips(rig.upd.last); got != "203.0.113.9:5432" {
		t.Fatalf("after a policy error the allow set is %q, want the static set only", got)
	}
	if e := rig.ref.Status().Workloads[0].LastError; e == "" {
		t.Fatal("the policy failure is not exposed")
	}
	// and it never widens again until the policy reads cleanly
	rig.look.set("api.example.com", "93.184.216.99")
	rig.clock.Add(5 * time.Minute)
	calls := rig.upd.calls
	rig.ref.Refresh(ctx)
	if rig.upd.calls != calls || ips(rig.upd.last) != "203.0.113.9:5432" {
		t.Fatalf("widened during a policy outage: %q (%d calls)", ips(rig.upd.last), rig.upd.calls)
	}
}
