package baseline

import (
	"testing"
	"time"
)

func TestRepeatedVolumeAttackDoesNotBecomeExpected(t *testing.T) {
	d := NewRateDetector(RateConfig{MinHistory: 3, MinAbsoluteEvents: 100, SigmaThreshold: 5})
	now := time.Now().UTC().Truncate(time.Hour)
	for h := 0; h < 3; h++ {
		d.Observe(&Window{Binary: "app", Hour: now.Add(time.Duration(h) * time.Hour), Events: 100})
	}
	for h := 3; h < 30; h++ {
		if d.Observe(&Window{Binary: "app", Hour: now.Add(time.Duration(h) * time.Hour), Events: 10000}) == nil {
			t.Fatal("repeated attack inflated expected volume")
		}
	}
}

func TestFleetUploadDoesNotExportPreciseLocalPeers(t *testing.T) {
	source := &Window{Binary: "app", Subject: &Subject{Application: "private-app", Tenant: "private-tenant"}, Peers: map[string]uint64{"tcp://127.0.0.1:5432": 1}, Endpoints: map[string]uint64{"203.0.0.0/16:443": 1}}
	uploaded := cohortWindows([]*Window{source})
	if len(uploaded) != 1 || uploaded[0].Peers != nil || uploaded[0].Subject != nil {
		t.Fatal("local attribution leaked into cohort upload")
	}
	if source.Peers == nil || source.Subject == nil {
		t.Fatal("upload sanitization mutated local evidence")
	}
	if len(uploaded[0].Endpoints) != 1 {
		t.Fatal("fleet cohort lost")
	}
}
