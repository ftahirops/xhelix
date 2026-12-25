package cagedeny

import (
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

func udpTup(ip string, port uint16, denied uint64) egressguard.DenyTuple {
	t := tup(ip, port, denied, 0)
	t.Protocol = 17
	return t
}

// glibc's getaddrinfo sorts its results by connect()ing a UDP socket to every
// resolved address (no packet is sent). E2E-C (VM, 2026-12-25) saw every
// hostname-using benign workload raise workload_cage_repeated_denials and a
// health WARN because of it. A UDP refusal to an ip:port whose TCP twin the
// cage ALLOWED (the application demonstrably talks to that endpoint) is that
// probe, not probing: it must not feed the summary, but stays in the exact
// totals. A UDP refusal without an allowed TCP twin is still probing.
func TestUDPRefusalToAnAllowedTCPEndpointIsNotProbing(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(30, tup("1.1.1.1", 443, 0, 6), udpTup("1.1.1.1", 443, 30))}
	l := newTest(src, c)
	ev, err := l.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 0 {
		t.Fatalf("sort probes to an allowed endpoint produced events: %+v", ev)
	}
	if st := l.Status(); st.Workloads["app1"] == nil || st.Workloads["app1"].Denied != 30 {
		t.Fatalf("the exact denied total must still count the probes: %+v", st.Workloads["app1"])
	} else if !st.Workloads["app1"].LastDenial.IsZero() {
		t.Fatalf("probes must not count as a recent denial: %v", st.Workloads["app1"].LastDenial)
	}
}

func TestUDPRefusalWithoutAnAllowedTCPTwinIsStillProbing(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	// Same ip:port but the TCP side was never allowed (only denied), and a
	// different port whose TCP twin was allowed.
	src := &fakeSource{snap: snapOf(60, tup("9.9.9.9", 53, 5, 0), udpTup("9.9.9.9", 53, 25), tup("1.1.1.1", 443, 0, 6), udpTup("1.1.1.1", 853, 30))}
	l := newTest(src, c)
	ev, err := l.Poll()
	if err != nil {
		t.Fatal(err)
	}
	var sum *Event
	for i := range ev {
		if ev[i].Kind == "summary" {
			sum = &ev[i]
		}
	}
	if sum == nil || sum.Denied != 60 {
		t.Fatalf("expected one summary of all 60 refusals, got %+v", ev)
	}
	_ = netip.Addr{}
}
