package cagepolicy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

// The signed hostname allow list of a workload is Policy.EgressNamed (JSON key
// egress_named_not_enforceable, kept for hash compatibility). These tests pin
// that the format did not change: a policy compiled BEFORE the hostname work
// (testdata/policy_v1_hostnames.json, generated from the unchanged compiler)
// still parses, verifies, hashes identically and recompiles to the same hash.

const goldenPolicyPath = "testdata/policy_v1_hostnames.json"

// goldenHash is the hash recorded when the fixture was generated. It is
// pinned in source so a changed encoding cannot also "update" the fixture.
const goldenHash = "6e50e132530c70b9d0dcfdaf0081db328187b4c582131836c42c5eb09cd7e3d8"

func goldenCandidate() review.Candidate {
	own := &review.OwnerSpec{Kind: "egress", Host: "pay.example.com", Port: 443, Proto: "tcp", Reason: "payments", AddedBy: "alice"}
	it := acc(tier.KindEgress, "egress:name:pay.example.com|443", tier.Neutral, map[string]string{"owner_added": "true", "dest": "pay.example.com:443", "proto": "tcp"}, review.ModeOwnerAdded, "payments")
	it.owner = own
	return mkCand(1, "", append(stdItems(), it)...)
}

func TestGoldenPolicyWithHostnamesStillVerifiesAndHashesIdentically(t *testing.T) {
	if os.Getenv("XHELIX_GEN_GOLDEN") == "1" {
		p, err := Compile(goldenCandidate(), 1, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := p.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPolicyPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("fixture written; pin goldenHash = %q", p.Hash)
	}
	raw, err := os.ReadFile(filepath.Clean(goldenPolicyPath))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("old policy no longer parses: %v", err)
	}
	if err := p.VerifyHash(); err != nil {
		t.Fatalf("old policy no longer verifies: %v", err)
	}
	if p.Hash != goldenHash || p.ComputeHash() != goldenHash {
		t.Fatalf("hash changed: file %s computed %s pinned %s", p.Hash, p.ComputeHash(), goldenHash)
	}
	if len(p.EgressNamed) != 1 || p.EgressNamed[0].Name != "pay.example.com" {
		t.Fatalf("hostname lost: %+v", p.EgressNamed)
	}
	re, err := Compile(goldenCandidate(), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if re.Hash != goldenHash {
		t.Fatalf("recompiling the same candidate gives a different hash: %s", re.Hash)
	}
	// ...and the file bytes are exactly what Encode writes today.
	enc, _ := p.Encode()
	if !bytes.Equal(enc, raw) {
		t.Fatal("canonical encoding of the old policy changed")
	}
}

// A policy WITHOUT hostnames (every policy that existed before) is unchanged
// by the hostname work: no new key appears in its encoding.
func TestPolicyWithoutHostnamesHasNoNewKeys(t *testing.T) {
	p, err := Compile(mkCand(1, "", stdItems()...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := p.Encode()
	if !strings.Contains(string(raw), `"egress_named_not_enforceable": []`) || len(p.EgressNamed) != 0 {
		t.Fatalf("encoding of a hostname-less policy changed:\n%s", raw)
	}
}

// The review diff shows hostname changes: added, removed, and a changed port
// (which is a different entry).
func TestDiffShowsHostnameChanges(t *testing.T) {
	mk := func(host string, port uint16) Policy {
		own := &review.OwnerSpec{Kind: "egress", Host: host, Port: port, Proto: "tcp", Reason: "payments", AddedBy: "alice"}
		key := "egress:name:" + host + "|" + itoa(port)
		it := acc(tier.KindEgress, key, tier.Neutral, map[string]string{"owner_added": "true", "dest": host + ":" + itoa(port), "proto": "tcp"}, review.ModeOwnerAdded, "payments")
		it.owner = own
		p, err := Compile(mkCand(1, "", it), 1, "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	base, _ := Compile(mkCand(1, "", stdItems()...), 1, "")
	withName := mk("pay.example.com", 443)

	d := DiffPolicies(&base, withName)
	if !hasEntry(d.Added, "egress_named", "tcp pay.example.com:443") {
		t.Fatalf("added hostname not in the diff: %+v", d.Added)
	}
	d = DiffPolicies(&withName, base)
	if !hasEntry(d.Removed, "egress_named", "tcp pay.example.com:443") {
		t.Fatalf("removed hostname not in the diff: %+v", d.Removed)
	}
	d = DiffPolicies(&withName, mk("pay.example.com", 8443))
	if !hasEntry(d.Removed, "egress_named", "tcp pay.example.com:443") || !hasEntry(d.Added, "egress_named", "tcp pay.example.com:8443") {
		t.Fatalf("port change not in the diff: +%+v -%+v", d.Added, d.Removed)
	}
}

func hasEntry(es []DiffEntry, kind, entry string) bool {
	for _, e := range es {
		if e.Kind == kind && e.Entry == entry {
			return true
		}
	}
	return false
}
