package cagepolicy

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func failoverItem(reason string) cItem {
	return acc(tier.KindEgress, "egress:203.0.113.9|443|tcp", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "proto": "tcp"}, review.ModeExplicit, reason)
}

func TestCompileCarriesSignedExerciseWaiver(t *testing.T) {
	base := stdItems()
	// the standard fixture already has this destination without a waiver
	var items []cItem
	for _, it := range base {
		if it.key != "egress:203.0.113.9|443" {
			items = append(items, it)
		}
	}
	plain, err := Compile(mkCand(1, "", items...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.ExerciseWaivers()) != 0 {
		t.Fatalf("no waiver expected: %+v", plain.ExerciseWaivers())
	}
	p, err := Compile(mkCand(1, "", append(items, failoverItem(WaiverPrefix+" rare failover endpoint, ticket OPS-7"))...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	ws := p.ExerciseWaivers()
	if len(ws) != 1 || ws[0].Entry != "203.0.113.9|443" || ws[0].Proto != "tcp" || ws[0].DecidedBy != "alice" || !strings.Contains(ws[0].Reason, "OPS-7") {
		t.Fatalf("%+v", ws)
	}
	if p.Hash == plain.Hash {
		t.Fatal("a waiver must change the policy hash")
	}
	// part of the signed bytes: tampering with it breaks verification
	q := p
	q.Egress = append([]EgressAllow(nil), p.Egress...)
	for i := range q.Egress {
		q.Egress[i].Waiver = nil
	}
	if q.VerifyHash() == nil {
		t.Fatal("removing the waiver kept the hash valid")
	}
	// dossier
	if info := infoOf(p); len(info.ExerciseWaivers) != 1 || info.ExerciseWaivers[0].Entry != "203.0.113.9|443" {
		t.Fatalf("dossier: %+v", info.ExerciseWaivers)
	}
}

// Legacy policies (no waiver) must serialize without the field, so their hash
// is unchanged; the golden file pins the exact bytes.
func TestLegacyPolicyHasNoWaiverField(t *testing.T) {
	p, err := Compile(mkCand(1, "", stdItems()...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := p.Encode()
	if strings.Contains(string(raw), "exercise_waiver") {
		t.Fatal("waiver key present in a waiver-free policy")
	}
	if info := infoOf(p); info.ExerciseWaivers != nil {
		t.Fatalf("%+v", info.ExerciseWaivers)
	}
}

func TestWaiverRefusals(t *testing.T) {
	// too short a justification is refused, never ignored
	if _, err := Compile(mkCand(1, "", failoverItem(WaiverPrefix+" x")), 1, ""); err == nil || !strings.Contains(err.Error(), "justification") {
		t.Fatalf("short justification: %v", err)
	}
	// a waiver on a non-outbound item is refused
	lis := acc(tier.KindInbound, "listen:tcp:8080", tier.Safe, map[string]string{"proto": "tcp"}, review.ModeExplicit, WaiverPrefix+" not an outbound entry")
	if _, err := Compile(mkCand(1, "", lis), 1, ""); err == nil || !strings.Contains(err.Error(), "outbound") {
		t.Fatalf("non-egress waiver: %v", err)
	}
	// a waiver cannot rescue an entry the owner also rejected: deny wins and the compile is refused
	rejIt := rej(tier.KindEgress, "egress:203.0.113.9|443|tcp", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "proto": "tcp"})
	if _, err := Compile(mkCand(1, "", failoverItem(WaiverPrefix+" rare failover endpoint"), rejIt), 1, ""); err == nil {
		t.Fatal("waived entry that is also rejected compiled")
	}
}

func TestCheckGateRefusesWaiverAbsentFromSignedPolicy(t *testing.T) {
	p, err := Compile(mkCand(1, "", stdItems()...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	g := GateReport{GateSchema: GateSchemaWaiver, Coverage: &GateCoverage{Required: []CoverageEntry{
		{Kind: "egress", Entry: "10.0.0.5|5432", Proto: "tcp", Status: CoverageWaived, WaiverReason: "invented"}}}}
	if bad := WaiverProblems(g, p); len(bad) != 1 {
		t.Fatalf("%v", bad)
	}
	// a waived entry in a schema-2 report (the legacy shape) is not accepted
	g.GateSchema = GateSchemaCoverage
	if bad := CoverageProblems(g, false); len(bad) == 0 {
		t.Fatal("waived entry in a schema 2 report accepted")
	}
}
