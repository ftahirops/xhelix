package baseline

import (
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

func unknownSiblingDossier(t *testing.T, unknownFlags map[string]uint64) *ProfileDossier {
	t.Helper()
	dir := t.TempDir()
	st, _ := NewStore(dir, nil)
	hour := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, hour, fullSources)
	tcp := dest("192.0.2.10", 443, hour, nil)
	tcp.Transport = TransportTCP
	unk := dest("192.0.2.10", 443, hour, unknownFlags)
	unk.Proto, unk.Transport = "", TransportUnknown
	w.NetOut["192.0.2.10|443|tcp"] = tcp
	w.NetOut["192.0.2.10|443|unknown"] = unk
	st.WriteSync([]*Window{w})
	st.Stop()
	env := newTierFixtureEnv(&tierFixture{bad: map[string]bool{}})
	d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: hour.AddDate(0, 0, 4), Incidents: noIncidents, Tier: env})
	if err != nil {
		t.Fatal(err)
	}
	return d.Profiles[0]
}

// The unknown record's own detector flags must reach the allowable tcp item.
func TestUnknownSiblingSignalsReachKnownTransportTier(t *testing.T) {
	p := unknownSiblingDossier(t, map[string]uint64{tier.FlagIntelBadIP: 1})
	var tcp *TieredItem
	for _, it := range p.Items {
		if it.Key == "egress:192.0.2.10|443|unknown" {
			t.Fatalf("unknown record must not get its own item next to tcp")
		}
		if it.Key == "egress:192.0.2.10|443|tcp" {
			tcp = it
		}
	}
	if tcp == nil || tcp.Tier != tier.Critical || !tcp.NeverAllowed {
		t.Fatalf("flagged unknown sibling must make the tcp item CRITICAL: %+v", tcp)
	}
}

func TestUnknownSiblingWithoutSignalsAddsNoItem(t *testing.T) {
	p := unknownSiblingDossier(t, nil)
	n := 0
	for _, it := range p.Items {
		if strings.HasPrefix(it.Key, "egress:") {
			n++
			if it.Key != "egress:192.0.2.10|443|tcp" {
				t.Fatalf("unexpected item %s", it.Key)
			}
		}
	}
	if n != 1 {
		t.Fatalf("want exactly the tcp item, got %d", n)
	}
}
