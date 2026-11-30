package cagepolicy

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func TestStoreCompileChainSupersede(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.store.Compile(tUnit, tSHA); err == nil {
		t.Fatal("compile without a candidate")
	}
	c1 := e.addCandidate(stdItems()...)
	p1, created, err := e.store.Compile(tUnit, tSHA)
	if err != nil || !created || p1.PolicyVersion != 1 || p1.PreviousHash != "" || p1.Source.CandidateHash != c1.Hash {
		t.Fatalf("v1 %+v %v %v", p1.PolicyVersion, created, err)
	}
	// idempotent: the same candidate revision shows the existing policy
	again, created, err := e.store.Compile(tUnit, tSHA)
	if err != nil || created || again.Hash != p1.Hash {
		t.Fatalf("second compile %v %v", created, err)
	}
	// file is immutable (0400)
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	if st, err := os.Stat(filepath.Join(vdir, "policy-v0001.json")); err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v %v", st, err)
	}
	// a new candidate supersedes: v2 chains to v1
	c2 := e.addCandidate(stdItems()[:6]...)
	p2, created, err := e.store.Compile(tUnit, tSHA)
	if err != nil || !created || p2.PolicyVersion != 2 || p2.PreviousHash != p1.Hash || p2.Source.CandidateHash != c2.Hash || p2.Source.Revision != 2 {
		t.Fatalf("v2 %v %v", created, err)
	}
	// both versions stay readable and verified
	if g, err := e.store.Get(tUnit, tSHA, 1); err != nil || g.Hash != p1.Hash {
		t.Fatalf("get v1 %v", err)
	}
	if g, err := e.store.Get(tUnit, tSHA, 0); err != nil || g.PolicyVersion != 2 {
		t.Fatalf("latest %v", err)
	}
	if _, err := e.store.Get(tUnit, tSHA, 3); err == nil {
		t.Fatal("v3 does not exist")
	}
	rep, err := e.store.Verify(tUnit, tSHA)
	if err != nil || !rep.OK || rep.Policies.Versions != 2 {
		t.Fatalf("verify %+v %v", rep, err)
	}
	if list, err := e.store.List(); err != nil || len(list) != 1 || list[0].Latest != 2 || list[0].Error != "" {
		t.Fatalf("list %+v %v", list, err)
	}
	if sha, err := e.store.ResolveSHA(tUnit); err != nil || sha != tSHA {
		t.Fatalf("resolve %v", err)
	}
	d, err := e.store.Diff(tUnit, tSHA, 1, 2)
	if err != nil || len(d.Removed) == 0 {
		t.Fatalf("diff %+v %v", d, err)
	}
}

func TestStoreRefusesBadCandidateChains(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	// untrusted signer
	e.trusted = map[string]ed25519.PublicKey{}
	if _, _, err := e.store.Compile(tUnit, tSHA); err == nil || !strings.Contains(err.Error(), "not a trusted key") {
		t.Fatalf("untrusted: %v", err)
	}
	// wrong key
	other, _ := keypair(t)
	e.trusted = map[string]ed25519.PublicKey{"alice": other}
	if _, _, err := e.store.Compile(tUnit, tSHA); err == nil {
		t.Fatal("candidate signed by another key compiled")
	}
	e.trusted = map[string]ed25519.PublicKey{"alice": e.pub}
	// tampered candidate file on disk
	dir := filepath.Join(e.candDir, tUnit, tSHA)
	f := filepath.Join(dir, "candidate-v0001.json")
	writable(t, f)
	raw, _ := os.ReadFile(f)
	os.WriteFile(f, []byte(strings.Replace(string(raw), `"rubric": "l3.v3"`, `"rubric": "l3.v4"`, 1)), 0o400)
	if _, _, err := e.store.Compile(tUnit, tSHA); err == nil {
		t.Fatal("tampered candidate compiled")
	}
}

func TestStoreCandidateForAnotherMachine(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	e.store.cfg.MachineID = "machine:ffffffffffffffffffffffffffffffff"
	if _, _, err := e.store.Compile(tUnit, tSHA); err == nil || !strings.Contains(err.Error(), "another machine") {
		t.Fatalf("machine binding: %v", err)
	}
}

func TestStorePolicyTamperDetected(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	p1 := e.compile()
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	f := filepath.Join(vdir, "policy-v0001.json")
	orig, _ := os.ReadFile(f)
	check := func(name string, content string, want string) {
		t.Helper()
		writable(t, f)
		os.WriteFile(f, []byte(content), 0o400)
		_, err := e.store.Get(tUnit, tSHA, 1)
		if err == nil {
			t.Fatalf("%s: tampered policy accepted", name)
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", name, err)
		}
		if rep, _ := e.store.Verify(tUnit, tSHA); rep.OK {
			t.Fatalf("%s: verify passed", name)
		}
	}
	check("edited port", strings.Replace(string(orig), `"port": 5432`, `"port": 5433`, 1), "")
	// edit AND fix the hash: only recompilation catches this
	edited, _ := ParsePolicy(strings.NewReader(strings.Replace(string(orig), `"port": 5432`, `"port": 5433`, 1)))
	edited.Hash = edited.ComputeHash()
	raw, _ := edited.Encode()
	check("edited with a recomputed hash", string(raw), "not the compilation of its source candidate")
	// an extra allowed tuple, hash recomputed
	extra, _ := ParsePolicy(strings.NewReader(string(orig)))
	extra.Egress = append(extra.Egress, EgressAllow{IP: "203.0.113.200", Port: 22, Proto: "tcp", Basis: []Basis{{ItemID: "x", Tier: tier.Safe}}})
	extra.Hash = extra.ComputeHash()
	raw, _ = extra.Encode()
	check("injected allow tuple", string(raw), "not the compilation")
	check("duplicate key", strings.Replace(string(orig), `"unit": "web.service",`, `"unit": "web.service", "unit": "evil.service",`, 1), "")
	if _, err := os.Stat(filepath.Join(vdir, "policy-v0001.json.torn")); err == nil {
		t.Fatal("a READ path quarantined a policy file: only the explicit Compile repair path may")
	}
	check("garbage", "{", "")
	// restore
	writable(t, f)
	os.WriteFile(f, orig, 0o400)
	if g, err := e.store.Get(tUnit, tSHA, 1); err != nil || g.Hash != p1.Hash {
		t.Fatalf("restored: %v", err)
	}
}

func TestStoreVersionOrderAndSwap(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	e.compile()
	e.addCandidate(stdItems()[:6]...)
	e.compile()
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	a, b := filepath.Join(vdir, "policy-v0001.json"), filepath.Join(vdir, "policy-v0002.json")
	ra, _ := os.ReadFile(a)
	rb, _ := os.ReadFile(b)
	writable(t, a)
	writable(t, b)
	os.WriteFile(a, rb, 0o400)
	os.WriteFile(b, ra, 0o400)
	if _, err := e.store.Get(tUnit, tSHA, 0); err == nil {
		t.Fatal("swapped versions accepted")
	}
	// a removed middle version breaks the sequence
	os.WriteFile(a, ra, 0o400)
	os.WriteFile(b, rb, 0o400)
	os.Remove(a)
	if _, err := e.store.Get(tUnit, tSHA, 0); err == nil {
		t.Fatal("missing v1 accepted")
	}
}

func TestStoreTornTrailingPolicyQuarantined(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	e.compile()
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	if err := os.WriteFile(filepath.Join(vdir, "policy-v0002.json"), []byte(`{"format":"xhelix.cage.po`), 0o400); err != nil {
		t.Fatal(err)
	}
	// a READ never moves a file: the torn tail is reported, not repaired
	if _, err := e.store.Policies(tUnit, tSHA); err == nil {
		t.Fatal("a torn tail must be reported by a read")
	}
	if _, err := os.Stat(filepath.Join(vdir, "policy-v0002.json")); err != nil {
		t.Fatalf("a read moved the torn file: %v", err)
	}
	// the explicit Compile (repair) path quarantines it, keeping the evidence
	if _, _, err := e.store.Compile(tUnit, tSHA); err != nil {
		t.Fatalf("compile must repair a torn, never-activated tail: %v", err)
	}
	ps, err := e.store.Policies(tUnit, tSHA)
	if err != nil || len(ps) != 1 {
		t.Fatalf("torn tail must be quarantined, not brick the unit: %v %d", err, len(ps))
	}
	if _, err := os.Stat(filepath.Join(vdir, "policy-v0002.json.torn")); err != nil {
		t.Fatalf("evidence kept: %v", err)
	}
	if len(e.store.Notes()) == 0 {
		t.Fatal("no operator note")
	}
	// a torn file that is NOT the highest (media damage) still fails loudly
	e.addCandidate(stdItems()[:6]...)
	e.compile()
	e.addCandidate(stdItems()[:5]...)
	e.compile()
	f := filepath.Join(vdir, "policy-v0002.json")
	writable(t, f)
	os.WriteFile(f, []byte("{"), 0o400)
	if _, err := e.store.Policies(tUnit, tSHA); err == nil {
		t.Fatal("damaged middle version accepted")
	}
}

func TestVerifyPolicyChainOfflineWithoutDaemon(t *testing.T) {
	e := newEnv(t)
	c1 := e.addCandidate(stdItems()...)
	e.compile()
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	resolve := func(rev int) (review.Candidate, error) { return c1, nil }
	if rep := VerifyPolicyChain(vdir, resolve); !rep.OK || rep.Versions != 1 {
		t.Fatalf("%+v", rep)
	}
	if rep := VerifyPolicyChain(vdir, nil); !rep.OK {
		t.Fatalf("chain-only %+v", rep)
	}
	if rep := VerifyPolicyChain(t.TempDir(), nil); rep.OK {
		t.Fatal("empty dir verifies")
	}
}

func TestStoreBoundsMaxEntries(t *testing.T) {
	var items []cItem
	for i := 0; i < MaxEntries+1; i++ {
		items = append(items, rej(tier.KindEgress, "egress:10.1.0.1|"+itoa(uint16(i%60000+1))+"|"+strings.Repeat("x", i%7), tier.Warn, map[string]string{"proto": "tcp"}))
	}
	if _, err := Compile(mkCand(1, "", items...), 1, ""); err == nil {
		t.Fatal("over-limit candidate compiled")
	}
}
