package pipeline

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/model"
)

func allowOnly(workload string, ip string, port uint16) func(string, netip.Addr, uint16, string) bool {
	return func(w string, a netip.Addr, p uint16, proto string) bool {
		return w == workload && a == netip.MustParseAddr(ip) && p == port && proto == "tcp"
	}
}

// A loopback listener the armed policy allows for THIS workload is the
// workload's own database, not a pivot: no weak signal. The relay watch still
// runs (a listener it may reach can still forward elsewhere).
func TestPivotPolicyAllowedLoopbackIsNotASignal(t *testing.T) {
	var alerts []model.Alert
	relay := &stubRelay{l: &cagepivot.Listener{PID: 200, Comm: "postgres", Port: 5432}}
	p := pivotPipeline(t, relay, &alerts)
	p.CageWorkloads.DestAllowed = allowOnly("app1", "127.0.0.1", 5432)

	ev := connectEv(100, "127.0.0.1", "5432")
	p.enrichCagePivot(&ev)
	if ev.Tags["pivot_listener"] != "" {
		t.Fatalf("allowed loopback destination must not be tagged: %v", ev.Tags)
	}
	if relay.calls != 1 {
		t.Fatalf("the relay watch must still start for an allowed listener (calls=%d)", relay.calls)
	}
	// unlisted loopback listener: still a signal
	ev = connectEv(100, "127.0.0.1", "5433")
	p.enrichCagePivot(&ev)
	if ev.Tags["pivot_listener"] != "uncaged" || ev.Tags["cage_workload"] != "app1" {
		t.Fatalf("an unlisted uncaged listener must still be tagged: %v", ev.Tags)
	}
}

func TestBeaconExempt(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	p.CageWorkloads.DestAllowed = allowOnly("app1", "127.0.0.1", 5432)
	cases := []struct {
		name string
		pid  uint32
		ip   string
		port uint16
		want bool
	}{
		{"resolver stub 127.0.0.53:53", 999, "127.0.0.53", 53, true},
		{"loopback resolver 127.0.0.1:53", 999, "127.0.0.1", 53, true},
		{"policy-allowed loopback service of the workload", 100, "127.0.0.1", 5432, true},
		{"same port, process not in that workload", 999, "127.0.0.1", 5432, false},
		{"unlisted loopback port", 100, "127.0.0.1", 9999, false},
		{"external :53 is a real resolver/C2 candidate", 100, "203.0.113.9", 53, false},
		{"external destination, even if listed", 100, "203.0.113.9", 5432, false},
	}
	for _, c := range cases {
		if got := p.beaconExempt(c.pid, c.ip, c.port); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// The relay detector's "destination the policy allows" hook is the same
// armed-policy lookup, bound to the workload being watched.
func TestRelayAllowedUsesPolicy(t *testing.T) {
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{DestAllowed: allowOnly("app1", "10.0.0.5", 443)}}
	f := p.relayAllowed()
	if f == nil || !f("app1", cagepivot.Dest{IP: netip.MustParseAddr("10.0.0.5"), Port: 443, Proto: "tcp"}) {
		t.Fatal("allowed destination must be allowed")
	}
	if f("app1", cagepivot.Dest{IP: netip.MustParseAddr("203.0.113.9"), Port: 443, Proto: "tcp"}) {
		t.Fatal("an unlisted destination is the relay")
	}
	if (&Pipeline{}).relayAllowed() != nil {
		t.Fatal("no resolver: nothing is allowed (nil)")
	}
}

// A scoped alert names the workload when it can be recovered from what the
// daemon already knows, and only falls back to "(scoped)" when it cannot.
func TestPersistenceNamesWorkloadInScopedMode(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	p.AttributionBlind = true
	p.CageWorkloads.SoleWorkload = func() (string, bool) { return "app1", true }
	procCgroupPath = func(uint64) (string, bool) { return "", false } // short-lived: both gone
	ev := spawnEv(556, 557, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["cage_workload"] != "app1" || ev.Tags["persist_via"] != "crontab" {
		t.Fatalf("sole registered workload must be named: %v", ev.Tags)
	}
	// several workloads: remembered pid beats the placeholder
	p.CageWorkloads.SoleWorkload = func() (string, bool) { return "", false }
	p.CagePivot.remember(557, "app2")
	ev = spawnEv(600, 557, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["cage_workload"] != "app2" {
		t.Fatalf("parent seen earlier in a workload must be named: %v", ev.Tags)
	}
	ev = spawnEv(601, 999, "/usr/bin/crontab")
	p.enrichCagePivot(&ev)
	if ev.Tags["cage_workload"] != "(scoped)" {
		t.Fatalf("unknown stays honest: %v", ev.Tags)
	}
}

// The kernel stamps the event with the cgroup id of the process; that names
// the workload even when /proc is already gone and several workloads exist.
func TestPersistenceNamesWorkloadByCgroupID(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	p.AttributionBlind = true
	procCgroupPath = func(uint64) (string, bool) { return "", false }
	p.CageWorkloads.ByCgroupID = func(id uint64) (string, bool) { return "app7", id == 4242 }
	ev := spawnEv(700, 701, "/usr/bin/crontab")
	ev.CGroupID = 4242
	p.enrichCagePivot(&ev)
	if ev.Tags["cage_workload"] != "app7" {
		t.Fatalf("cgroup id must name the workload: %v", ev.Tags)
	}
}
