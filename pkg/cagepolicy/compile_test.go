package cagepolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func TestCompileGolden(t *testing.T) {
	c := mkCand(1, "", stdItems()...)
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/golden_policy_v1.json"
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("golden missing (run with UPDATE_GOLDEN=1): %v", err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("compiled policy differs from the golden file:\n%s", raw)
	}
	back, err := ParsePolicy(bytes.NewReader(raw))
	if err != nil || back.VerifyHash() != nil || back.Hash != p.Hash {
		t.Fatalf("round trip: %v", err)
	}
}

func TestCompileDeterministic500(t *testing.T) {
	c := mkCand(1, "", stdItems()...)
	first, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := first.Encode()
	for i := 0; i < 500; i++ {
		p, err := Compile(c, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		got, _ := p.Encode()
		if !bytes.Equal(got, want) || p.Hash != first.Hash {
			t.Fatalf("run %d differs", i)
		}
	}
	// CreatedAt is carried from the candidate, never the clock
	if !first.CreatedAt.Equal(c.PreparedAt) {
		t.Fatalf("created_at %v != candidate prepared_at %v", first.CreatedAt, c.PreparedAt)
	}
}

func TestCompileMappingTable(t *testing.T) {
	c := mkCand(1, "", stdItems()...)
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Egress) != 3 {
		t.Fatalf("egress %+v", p.Egress)
	}
	for _, e := range p.Egress {
		if e.IP == "93.184.216.34" && (len(e.Names) != 2 || len(e.SNIs) != 1 || e.Port != 443 || e.Proto != "tcp") {
			t.Fatalf("names are annotations: %+v", e)
		}
	}
	if len(p.Listen) != 2 || p.Listen[0].Port != 8080 || p.Listen[0].PeerClass != "" || p.Listen[1].PeerClass != "lan" || len(p.Listen[0].Basis) != 1 {
		t.Fatalf("listen: any-peer and peer-scoped items must NOT merge: %+v", p.Listen)
	}
	if len(p.Exec) != 1 || p.Exec[0].Path != "/usr/bin/convert" || p.Exec[0].SHA256 != strings.Repeat("ee", 32) {
		t.Fatalf("exec %+v", p.Exec)
	}
	if len(p.Files) != 2 {
		t.Fatalf("files %+v", p.Files)
	}
	if len(p.Records) != 1 || p.Records[0].Kind != tier.KindDB {
		t.Fatalf("records %+v", p.Records)
	}
	if len(p.Unmapped) != 1 || !strings.Contains(p.Unmapped[0].Key, "198.51.100.4") {
		t.Fatalf("an egress with no protocol must be accepted-but-unmapped (denied): %+v", p.Unmapped)
	}
	if len(p.NotAllowed) != 1 || p.NotAllowed[0].Marker != MarkerExplicitDeny || len(p.DeferredNotAllowed) != 1 || p.DeferredNotAllowed[0].Marker != MarkerLearnBlock {
		t.Fatalf("not_allowed %+v deferred %+v", p.NotAllowed, p.DeferredNotAllowed)
	}
	// rejected / deferred / unmapped items are NOT in any allow list
	allow, _ := json.Marshal([]any{p.Egress, p.Exec, p.Listen, p.Files, p.Records, p.EgressNamed})
	for _, bad := range []string{"192.0.2.77", "/tmp/x", "198.51.100.4"} {
		if strings.Contains(string(allow), bad) {
			t.Fatalf("%s leaked into an allow list", bad)
		}
	}
	// WARN and NEUTRAL carry tier, mode and reason
	for _, e := range p.Egress {
		if e.IP == "203.0.113.9" {
			b := e.Basis[0]
			if b.Tier != tier.Warn || b.Mode != review.ModeExplicit || b.Reason == "" || len(b.TierReasons) != 1 || b.DecidedBy != "alice" {
				t.Fatalf("WARN basis %+v", b)
			}
		}
		if e.IP == "93.184.216.34" && (e.Basis[0].Tier != tier.Neutral || e.Basis[0].Mode != review.ModeBulkNeutral) {
			t.Fatalf("NEUTRAL basis %+v", e.Basis[0])
		}
	}
	if p.AllowedByTier["WARN"] != 2 || p.AllowedByTier["NEUTRAL"] != 3 || p.AllowedByTier["SAFE"] != 3 { // the record-only db item is not counted as allowed
		t.Fatalf("allowed_by_tier %+v", p.AllowedByTier)
	}
	// the exact kernel tuples P6 loads
	eps, err := p.EgressEndpoints()
	if err != nil || len(eps) != 3 {
		t.Fatalf("endpoints %v %v", eps, err)
	}
	if eps[0].IP.String() != "10.0.0.5" || eps[0].Protocol != 6 || eps[0].Port != 5432 {
		t.Fatalf("endpoint %+v", eps[0])
	}
}

func TestCompileNamedOwnerEgressIsNotAKernelTuple(t *testing.T) {
	own := &review.OwnerSpec{Kind: "egress", Host: "pay.example.com", Port: 443, Proto: "tcp", Reason: "payments", AddedBy: "alice"}
	it := acc(tier.KindEgress, "egress:name:pay.example.com|443", tier.Neutral, map[string]string{"owner_added": "true", "dest": "pay.example.com:443", "proto": "tcp"}, review.ModeOwnerAdded, "payments")
	it.owner = own
	p, err := Compile(mkCand(1, "", it), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.EgressNamed) != 1 || len(p.Egress) != 0 || p.EgressNamed[0].Basis[0].OwnerAdded != true {
		t.Fatalf("named %+v egress %+v", p.EgressNamed, p.Egress)
	}
	if eps, _ := p.EgressEndpoints(); len(eps) != 0 {
		t.Fatalf("a domain must not become a tuple: %v", eps)
	}
}

func TestCompileRefusals(t *testing.T) {
	base := stdItems()
	cases := []struct {
		name  string
		edit  func(c *review.Candidate)
		items []cItem
		want  string
	}{
		{name: "critical item in the rejected list", items: append(append([]cItem(nil), base...), rej(tier.KindEgress, "egress:203.0.113.66|443", tier.Critical, map[string]string{"proto": "tcp"})), want: "CRITICAL"},
		{name: "accepted CRITICAL item", items: append(append([]cItem(nil), base...), acc(tier.KindEgress, "egress:203.0.113.67|443", tier.Critical, map[string]string{"proto": "tcp"}, review.ModeExplicit, "trust me")), want: "CRITICAL"},
		{name: "accepted item with a critical reason but a lower tier", items: append(append([]cItem(nil), base...),
			acc(tier.KindEgress, "egress:203.0.113.68|443", tier.Warn, map[string]string{"proto": "tcp"}, review.ModeExplicit, "reason here", tier.Reason{Signal: "intel_threat_list", Value: "x", Effect: tier.EffectCritical})), want: "CRITICAL reason"},
		{name: "WARN without a reason", items: append(append([]cItem(nil), base...), acc(tier.KindEgress, "egress:203.0.113.69|443", tier.Warn, map[string]string{"proto": "tcp"}, review.ModeExplicit, "")), want: "reason"},
		{name: "WARN bulk accepted", items: append(append([]cItem(nil), base...), acc(tier.KindEgress, "egress:203.0.113.70|443", tier.Warn, map[string]string{"proto": "tcp"}, review.ModeBulkNeutral, "ok ok ok")), want: "bulk"},
		{name: "NEUTRAL under the SAFE confirmation", items: append(append([]cItem(nil), base...), acc(tier.KindEgress, "egress:203.0.113.71|443", tier.Neutral, map[string]string{"proto": "tcp"}, review.ModeBulkSafe, "")), want: "NEUTRAL"},
		{name: "tampered after signing", items: base, edit: func(c *review.Candidate) { c.Rubric = "l3.v9" }, want: "hash mismatch"},
		{name: "counts lie", items: base, edit: func(c *review.Candidate) { c.Counts["total"]++; c.Hash = c.ComputeHash() }, want: "counts"},
		{name: "owner item aliases a rejected one", items: append(append([]cItem(nil), base...), func() cItem {
			o := acc(tier.KindEgress, "egress:192.0.2.77|443", tier.Warn, map[string]string{"owner_added": "true", "proto": "tcp", "dest": "192.0.2.77:443"}, review.ModeOwnerAdded, "need it")
			o.owner = &review.OwnerSpec{Kind: "egress", Host: "192.0.2.77", Port: 443, Proto: "tcp", Reason: "need it", AddedBy: "alice"}
			return o
		}()), want: "rejected"},
		{name: "owner item launders a higher-tier learned item", items: append(append([]cItem(nil), base...), func() cItem {
			o := acc(tier.KindEgress, "egress:name:example.org|443", tier.Safe, map[string]string{"owner_added": "true", "proto": "tcp"}, review.ModeOwnerAdded, "need it")
			o.owner = &review.OwnerSpec{Kind: "egress", Host: "www.example.com", Port: 443, Proto: "tcp", Reason: "need it", AddedBy: "alice"}
			return o
		}()), want: "laundering"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mkCand(1, "", tc.items...)
			if tc.edit != nil {
				tc.edit(&c)
			}
			if _, err := Compile(c, 1, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	if _, err := Compile(mkCand(1, "", base...), 2, ""); err == nil {
		t.Fatal("v2 without previous_hash accepted")
	}
	if _, err := Compile(mkCand(1, "", base...), 1, "abc"); err == nil {
		t.Fatal("v1 with previous_hash accepted")
	}
}

func TestParsePolicyStrict(t *testing.T) {
	p, _ := Compile(mkCand(1, "", stdItems()...), 1, "")
	raw, _ := p.Encode()
	if _, err := ParsePolicy(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for name, bad := range map[string]string{
		"duplicate key":  strings.Replace(s, `"unit": "web.service",`, `"unit": "web.service", "unit": "evil.service",`, 1),
		"case duplicate": strings.Replace(s, `"unit": "web.service",`, `"unit": "web.service", "UNIT": "evil.service",`, 1),
		"unknown field":  strings.Replace(s, `"format":`, `"extra": 1, "format":`, 1),
		"trailing data":  s + "{}",
		"missing key":    strings.Replace(s, `"rubric": "l3.v3",`, ``, 1),
		"case-variant":   strings.Replace(s, `"rubric":`, `"Rubric":`, 1),
	} {
		if _, err := ParsePolicy(strings.NewReader(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParsePolicy(bytes.NewReader(bytes.Repeat([]byte(" "), MaxPolicyBytes+2))); err == nil {
		t.Error("oversized policy accepted")
	}
	// a hand edit that keeps the JSON valid breaks the hash
	edited := strings.Replace(s, `"port": 5432`, `"port": 5433`, 1)
	q, err := ParsePolicy(strings.NewReader(edited))
	if err != nil || q.VerifyHash() == nil {
		t.Fatalf("hash must catch a valid-JSON edit: %v", err)
	}
}

func TestDiffPolicies(t *testing.T) {
	c1 := mkCand(1, "", stdItems()...)
	p1, _ := Compile(c1, 1, "")
	items2 := stdItems()[:8] // drops several, rejects nothing new
	items2 = append(items2, rej(tier.KindEgress, "egress:192.0.2.78|443", tier.Warn, map[string]string{"proto": "tcp"}))
	items2[2].reason = "a different reason" // changed WARN reason
	p2, err := Compile(mkCand(2, c1.Hash, items2...), 2, p1.Hash)
	if err != nil {
		t.Fatal(err)
	}
	d := DiffPolicies(&p1, p2)
	if len(d.Removed) == 0 || len(d.Changed) != 1 || d.Changed[0].Entry != "tcp 203.0.113.9:443" || len(d.NotAllowedNew) != 1 {
		t.Fatalf("diff %+v", d)
	}
	full := DiffPolicies(nil, p1)
	if len(full.Added) != p1.EntryCount()+1-1 && len(full.Added) == 0 {
		t.Fatalf("full diff %+v", full)
	}
	if s := full.Summary(); s.AddedWarn != 2 || s.AddedNeutral != 3 {
		t.Fatalf("summary %+v", s)
	}
	if same := DiffPolicies(&p1, p1); len(same.Added)+len(same.Removed)+len(same.Changed) != 0 {
		t.Fatalf("self diff %+v", same)
	}
}
