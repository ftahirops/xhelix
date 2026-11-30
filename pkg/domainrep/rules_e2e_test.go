package domainrep

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rules"
)

// TestEnrichEventRevivesCoreC2Rules proves the tags EnrichEvent sets are the
// ones the shipped ruleset matches: outbound_to_known_bad and outbound_to_tor
// were dead before Phase L2 because nothing set bad_ip_match / tor_node.
// Inbound (outbound!=true) traffic from a listed IP must NOT fire them.
func TestEnrichEventRevivesCoreC2Rules(t *testing.T) {
	fs := newFixtureServer(t, nil)
	s := newTestService(t, fs, nil)
	s.store.refreshDue(context.Background())

	core, err := rules.LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatalf("load core ruleset: %v", err)
	}
	fired := map[string]int{}
	eng, err := rules.NewEngine(func(a model.Alert) { fired[a.RuleID]++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(core); err != nil {
		t.Fatalf("compile core ruleset: %v", err)
	}

	send := func(dst string, outbound bool) {
		ev := model.NewEvent("ebpf.net", model.SeverityInfo)
		ev.Tags["dst_ip"] = dst
		if outbound {
			ev.Tags["outbound"] = "true"
		} else {
			ev.Tags["outbound"] = "false"
		}
		s.EnrichEvent(&ev)
		eng.Eval(context.Background(), ev)
	}

	send("50.16.16.211", true) // Feodo fixture → bad_ip_match
	if fired["outbound_to_known_bad"] != 1 {
		t.Fatalf("outbound_to_known_bad fired %d times, want 1 (fired=%v)", fired["outbound_to_known_bad"], fired)
	}
	send("185.220.101.2", true) // Tor fixture → tor_node
	if fired["outbound_to_tor"] != 1 {
		t.Fatalf("outbound_to_tor fired %d times, want 1 (fired=%v)", fired["outbound_to_tor"], fired)
	}
	send("50.16.16.211", false) // inbound from a listed IP: outbound-only rules stay quiet
	if fired["outbound_to_known_bad"] != 1 {
		t.Fatalf("inbound event fired outbound_to_known_bad (fired=%v)", fired)
	}
}
