package baseline

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

func TestEvaluateOwnerItemSameRubricNoLearnedEvidence(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	a := newUnitAgg()
	o := svcObs("nginx.service")
	o.SignalSources = allSources | UnitSigDNSAttribution
	a.RecordLossSample(sample(h.Add(-time.Second), "sensor:ebpf", 1))
	a.ObserveUnit(unitEv(h.Add(5*time.Minute), "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432", "src_port": "40000"}), o)
	a.RecordLossSample(sample(h.Add(2*time.Hour), "sensor:ebpf", 1))
	st.WriteSync(a.FlushReady(h.Add(3 * time.Hour)))
	st.Stop()
	env := &TierEnv{
		Reputation:   func(string, []string) *tier.Reputation { return &tier.Reputation{Ranked: true, Strength: "none"} },
		DestClass:    func(ip net.IP, host string, port uint16) (string, string) { return "private", "test" },
		PackageOwned: func(string, string) (tier.Tri, string) { return tier.Yes, "dpkg:test" },
		Sticky: func(unit, sha, key string) (uint64, bool) {
			return 7, key == "egress:203.0.113.66|443"
		},
	}
	d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: h.AddDate(0, 0, 8), Incidents: noIncidents, Tier: env})
	if err != nil || len(d.Profiles) != 1 {
		t.Fatalf("dossier %v", err)
	}
	p := d.Profiles[0]
	// the learned item reaches SAFE with the same stubs, an owner-added one cannot
	var learnedSafe bool
	for _, it := range p.Items {
		learnedSafe = learnedSafe || (it.Kind == tier.KindEgress && it.Tier == tier.Safe)
	}
	res, err := p.EvaluateOwnerItem(tier.Item{Kind: tier.KindEgress, Key: "egress:10.0.0.5|5432", IP: "10.0.0.5", Port: 5432, Proto: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Tier == tier.Safe || res.Tier == tier.Critical || res.Rubric != tier.RubricVersion || res.Reasons[0].Signal != "owner_added" {
		t.Fatalf("owner egress: %+v", res)
	}
	t.Logf("learned item SAFE=%v; owner-added equivalent tier=%s", learnedSafe, res.Tier)
	unavailable := false
	for _, r := range res.Reasons {
		unavailable = unavailable || (r.Signal == "flags" && r.Effect == tier.EffectUnavailable)
	}
	if !unavailable {
		t.Fatalf("missing learned evidence must be listed as unavailable: %+v", res.Reasons)
	}
	// the same sticky-CRITICAL rule as learned items applies
	res, _ = p.EvaluateOwnerItem(tier.Item{Kind: tier.KindEgress, Key: "egress:203.0.113.66|443", IP: "203.0.113.66", Port: 443, Proto: "tcp"})
	if res.Tier != tier.Critical || !strings.Contains(res.Reasons[len(res.Reasons)-1].Signal, "sticky_critical") {
		t.Fatalf("sticky: %+v", res)
	}
	for _, it := range []tier.Item{
		{Kind: tier.KindExec, Key: "exec:x|/usr/bin/convert", Path: "/usr/bin/convert", SHA256: strings.Repeat("1", 64)},
		{Kind: tier.KindInbound, Key: "listen:tcp:8080", LocalPort: 8080, Proto: "tcp"},
		{Kind: tier.KindFile, Key: "file_class:write:webroot", Class: "webroot", Writes: 1},
	} {
		if r, err := p.EvaluateOwnerItem(it); err != nil || r.Tier == tier.Safe || r.Tier == tier.Untiered {
			t.Fatalf("%s: %+v %v", it.Kind, r, err)
		}
	}
	// no environment: refuses instead of guessing
	bare, _ := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: h.AddDate(0, 0, 8), Incidents: noIncidents})
	if _, err := bare.Profiles[0].EvaluateOwnerItem(tier.Item{Kind: tier.KindEgress}); err == nil {
		t.Fatal("untiered dossier must refuse owner evaluation")
	}
}
