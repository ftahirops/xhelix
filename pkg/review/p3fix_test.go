package review

import (
	"crypto/ed25519"
	"encoding/base64"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// ---- finding 1: owner-add alias bypass of the CRITICAL lock ----

func critNamed() Item {
	return mkItem(tier.KindEgress, "egress:198.51.100.66|443", tier.Critical,
		map[string]string{"dest": "198.51.100.66:443", "names": "c2.evil.test", "snis": "cdn.evil.test"},
		tier.Reason{Signal: "intel_threat_list", Value: "feodo", Effect: tier.EffectCritical})
}

func ownerItem(t *testing.T, spec OwnerSpec, tr tier.Tier) (OwnerSpec, Item) {
	t.Helper()
	spec.Reason = "operator needs it"
	n, err := spec.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	return n, n.BuildItem(tier.Result{Tier: tr, Rubric: "l3.v3"})
}

func TestAddOwnRefusesAliasOfCriticalLearnedItem(t *testing.T) {
	sha := strings.Repeat("9", 64)
	critExec := mkItem(tier.KindExec, "exec:"+sha+"|/usr/bin/x", tier.Critical, map[string]string{"count": "3"},
		tier.Reason{Signal: "yara", Effect: tier.EffectCritical})
	critFile := mkItem(tier.KindFile, "file:/srv/www/shell.php", tier.Critical, map[string]string{"class": "webroot", "writes": "2"},
		tier.Reason{Signal: "webshell", Effect: tier.EffectCritical})
	cases := []struct {
		name string
		spec OwnerSpec
	}{
		{"domain in names", OwnerSpec{Kind: "egress", Host: "c2.evil.test", Port: 443, Proto: "tcp"}},
		{"domain in names upper", OwnerSpec{Kind: "egress", Host: "C2.Evil.Test", Port: 443, Proto: "tcp"}},
		{"domain in snis", OwnerSpec{Kind: "egress", Host: "cdn.evil.test", Port: 443, Proto: "tcp"}},
		{"domain in names other port", OwnerSpec{Kind: "egress", Host: "c2.evil.test", Port: 8443, Proto: "tcp"}},
		{"exec same sha other path", OwnerSpec{Kind: "exec", Path: "/bin/x", SHA256: sha}},
		{"file class of a critical file", OwnerSpec{Kind: "file", Op: "write", Class: "webroot"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			snap := mkSnap(safeItem(), critNamed(), critExec, critFile)
			mustStart(t, s, snap)
			spec, it := ownerItem(t, tc.spec, tier.Neutral)
			before := len(s.OwnerSpecs(tUnit, tSHA))
			if _, err := s.AddOwn(snap, spec, it, "alice", t0); err == nil || !strings.Contains(err.Error(), "CRITICAL") {
				t.Fatalf("alias of a CRITICAL learned item was accepted: %v", err)
			}
			if len(s.OwnerSpecs(tUnit, tSHA)) != before {
				t.Fatal("refused alias was recorded")
			}
		})
	}
}

func TestAddOwnRefusesAliasOfStickyCriticalKey(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	snap.StickyKeys = []string{"egress:198.51.100.77|443", "exec:" + strings.Repeat("7", 64) + "|/opt/y", "file_class:write:persistence_surface"}
	mustStart(t, s, snap)
	for _, spec := range []OwnerSpec{
		{Kind: "egress", Host: "198.51.100.77", Port: 443, Proto: "tcp"},
		{Kind: "exec", Path: "/usr/local/bin/y", SHA256: strings.Repeat("7", 64)},
		{Kind: "file", Op: "write", Class: "persistence_surface"},
	} {
		sp, it := ownerItem(t, spec, tier.Neutral)
		if _, err := s.AddOwn(snap, sp, it, "alice", t0); err == nil || !strings.Contains(err.Error(), "CRITICAL") {
			t.Fatalf("sticky alias %+v accepted: %v", spec, err)
		}
	}
}

func TestAddOwnTakesMaxTierOverLearnedAlias(t *testing.T) {
	s := newTestStore(t)
	warn := mkItem(tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "names": "pay.example.com"},
		tier.Reason{Signal: "tls_no_sni", Effect: tier.EffectWarn})
	snap := mkSnap(safeItem(), warn)
	mustStart(t, s, snap)
	spec, it := ownerItem(t, OwnerSpec{Kind: "egress", Host: "pay.example.com", Port: 443, Proto: "tcp"}, tier.Neutral)
	got, err := s.AddOwn(snap, spec, it, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tier < tier.Warn {
		t.Fatalf("owner item aliasing a WARN learned item was tiered %s", got.Tier)
	}
}

// ---- finding 3: invisible-only reasons ----

func TestReasonRejectsInvisibleAndBlankGlyphs(t *testing.T) {
	bad := []string{"\u200b", "\u2060\u2060\u2060", "\ufeff", "\u200e\u200f", "\u061c", "\u180e", "\u00ad\u00ad\u00ad", "\u3164\u3164\u3164", "\U000e0041\U000e0042\U000e0043",
		"ok\u200b", "a\u200bbc", "\u3000\u3000\u3000", "\u00a0\u00a0\u00a0", "\u0301\u0301\u0301"}
	for _, r := range bad {
		if err := ValidateRequiredReason(r); err == nil {
			t.Errorf("required reason %q accepted", r)
		}
	}
	// invisible runes are refused even where a reason is optional
	for _, r := range []string{"\u200b", "x\u200ey", "\u3164"} {
		if err := ValidateReason(r); err == nil {
			t.Errorf("optional reason %q accepted", r)
		}
	}
	for _, r := range []string{"vendor sync, ticket 1", "ok 1", "Ünïcode cafe", "日本語の理由"} {
		if err := ValidateRequiredReason(r); err != nil {
			t.Errorf("good reason %q refused: %v", r, err)
		}
	}
	if err := ValidateRequiredReason("ab"); err == nil {
		t.Error("2 visible characters accepted")
	}
	it := warnItem()
	if err := Allowed(it, ActionAccept, ModeExplicit, "\u200b\u200b\u200b"); err == nil {
		t.Fatal("WARN accepted with an invisible-only reason")
	}
}

// ---- finding 5: torn candidate file ----

func tornSetup(t *testing.T) (*Store, Snapshot, string) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	dir, _ := s.CandidateDir(tUnit, tSHA)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return s, snap, dir
}

func TestTornTrailingCandidateIsQuarantinedNotFatal(t *testing.T) {
	s, snap, dir := tornSetup(t)
	torn := filepath.Join(dir, "candidate-v0001.json")
	if err := os.WriteFile(torn, []byte(`{"format":"xhelix.review.candidate","vers`), 0o400); err != nil {
		t.Fatal(err)
	}
	c, st, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatalf("a torn trailing candidate bricked prepare: %v", err)
	}
	if c.Revision != 1 {
		t.Fatalf("revision %d", c.Revision)
	}
	if _, err := os.Stat(torn); !os.IsNotExist(err) {
		t.Fatal("torn file still in place")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.torn")); len(m) != 1 {
		t.Fatalf("torn evidence not preserved: %v", m)
	}
	if len(st.Notes) == 0 || !strings.Contains(strings.Join(st.Notes, " "), "torn") {
		t.Fatalf("quarantine not reported: %+v", st.Notes)
	}
	// Start on a fresh store over the same dir also survives
	s2, err := Open(s.dir, tMach, LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.Start(snap, "local-root", t0); err != nil {
		t.Fatalf("start after torn candidate: %v", err)
	}
}

func TestTornCandidateInTheMiddleOrBadHashStillFailsLoudly(t *testing.T) {
	s, snap, dir := tornSetup(t)
	pub, priv := keypair(t)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(priv)
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// v2 valid-looking but v1 torn in the middle
	os.Chmod(filepath.Join(dir, "candidate-v0001.json"), 0o600)
	os.WriteFile(filepath.Join(dir, "candidate-v0001.json"), []byte(`{"format"`), 0o600)
	c2 := c
	c2.Revision, c2.PreviousHash = 2, c.Hash
	c2.Sign(priv)
	if _, err := WriteCandidate(dir, c2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Candidates(tUnit, tSHA); err == nil {
		t.Fatal("torn file in the middle of the chain must fail loudly")
	}
	if rep := VerifyChain(dir, pub); rep.OK {
		t.Fatal("chain with a torn middle file verified")
	}
}

func TestWriteCandidateIsAtomicAndImmutable(t *testing.T) {
	dir := t.TempDir()
	pub, priv := keypair(t)
	_ = pub
	c := Candidate{Format: CandidateFormat, Version: FormatVersion, Unit: tUnit, SHA256: tSHA, Revision: 1, MachineID: tMach, Signer: "alice"}
	c.Sign(priv)
	p, err := WriteCandidate(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v", st.Mode())
	}
	before, _ := os.ReadFile(p)
	c.Unit = "other.service"
	c.Sign(priv)
	if _, err := WriteCandidate(dir, c); err == nil {
		t.Fatal("candidate overwritten")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Fatal("existing candidate was modified")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != "candidate-v0001.json" {
			t.Fatalf("leftover file %s", e.Name())
		}
	}
	// a stray temp file never counts as a candidate
	os.WriteFile(filepath.Join(dir, ".candidate-v0002.json.tmp-123"), []byte("{"), 0o600)
	cs, err := ListCandidates(dir)
	if err != nil || len(cs) != 1 {
		t.Fatalf("stray temp counted: %v %d", err, len(cs))
	}
}

// ---- finding 6: prune must not drop an active review's start record ----

func TestPruneKeepsActiveReviewStartRecord(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 2500, MaxTotalBytes: 5000, Retention: 24 * time.Hour}
	s, err := Open(dir, tMach, opt)
	if err != nil {
		t.Fatal(err)
	}
	snap := mkSnap(safeItem(), neutralItem(), warnItem())
	m := mustStart(t, s, snap)
	ids := []string{safeItem().ID, neutralItem().ID}
	for i := 0; i < 80; i++ {
		op := ActionReject
		if i%2 == 0 {
			op = ActionDefer
		}
		_, err := s.Decide(snap, DecideReq{Op: op, Scope: ScopeItems, ItemIDs: []string{ids[i%2]}, Reason: "round " + strings.Repeat("r", 150) + string(rune('a'+i%26)) + string(rune('a'+i/26)), By: "alice"}, t0.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := VerifyLog(s.LogDir()); v.Segments < 3 {
		t.Fatalf("test needs a rotating log at these caps: %+v", v)
	}
	s2, err := Open(dir, tMach, opt)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Active(tUnit, tSHA)
	if !ok || got.ID != m.ID {
		t.Fatalf("active review lost after prune+restart (orphans=%d)", s2.Orphans())
	}
	if s2.Orphans() != 0 {
		t.Fatalf("orphaned records after restart: %d", s2.Orphans())
	}
	if v, _ := VerifyLog(s.LogDir()); v.Pruned {
		t.Fatalf("a segment holding an unfinalised review's start record was pruned: %+v", v)
	}
	// once the review is finalised the pin is released and the log prunes
	pub, priv := keypair(t)
	for _, it := range []Item{safeItem(), neutralItem()} {
		if _, err := s2.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{it.ID}, By: "alice"}, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s2.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, Reason: "vendor sync, ticket 1", By: "alice"}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c, _, err := s2.Prepare(snap, false, "alice", t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(priv)
	if _, err := s2.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Hour+time.Second)); err != nil {
		t.Fatal(err)
	}
	m2 := mustStartAt(t, s2, mkSnap(safeItem()), t0.Add(2*time.Hour))
	_ = m2
	for i := 0; i < 40; i++ {
		s2.Decide(mkSnap(safeItem()), DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{safeItem().ID}, Reason: strings.Repeat("z", 150) + string(rune('a'+i%26)) + string(rune('a'+i/26)), By: "alice"}, t0.Add(2*time.Hour+time.Duration(i)*time.Second))
	}
	// the new review is open: its start record pins its own segment, but
	// everything before it (the finalised review) may go
	if v, _ := VerifyLog(s.LogDir()); !v.Pruned {
		t.Fatalf("log never pruned after the pinning review was finalised: %+v", v)
	}
}

func mustStartAt(t *testing.T, s *Store, snap Snapshot, at time.Time) Meta {
	t.Helper()
	m, _, err := s.Start(snap, "local-root", at)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// ---- finding 7: failed finalize burns the prepared candidate ----

func TestFailedFinalizeDoesNotBurnPreparedCandidate(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	pub, priv := keypair(t)
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(priv)
	bad := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := s.Commit(snap, c.Hash, bad, "alice", pub, false, t0.Add(time.Second)); err == nil {
		t.Fatal("garbage signature accepted")
	}
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("one failed attempt burned the prepared candidate: %v", err)
	}
}

func TestFailedFinalizeAttemptsAreBounded(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	pub, priv := keypair(t)
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	c, _, _ := s.Prepare(snap, false, "alice", t0)
	c.Sign(priv)
	bad := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	for i := 0; i < maxCommitAttempts; i++ {
		if _, err := s.Commit(snap, c.Hash, bad, "alice", pub, false, t0.Add(time.Second)); err == nil {
			t.Fatal("garbage signature accepted")
		}
	}
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(2*time.Second)); err == nil || !strings.Contains(err.Error(), "no prepared candidate") {
		t.Fatalf("prepared candidate survived %d failed attempts: %v", maxCommitAttempts, err)
	}
}

// ---- finding 2: signing key bound to the candidate's signer label ----

func TestCommitRejectsSignerLabelMismatch(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	bobPub, bobPriv := keypair(t)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(bobPriv) // bob's key signs a candidate labelled alice
	if _, err := s.Commit(snap, c.Hash, c.Signature, "bob", bobPub, false, t0.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "signer") {
		t.Fatalf("signer mismatch committed: %v", err)
	}
	dir, _ := s.CandidateDir(tUnit, tSHA)
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a candidate was written before the binding check: %v", ents)
	}
	if _, ok := s.Active(tUnit, tSHA); !ok {
		t.Fatal("review finalised by a mismatched signer")
	}
}

// ---- finding 8: evidence hashed before truncation ----

func TestEvidenceHashCoversUntruncatedValues(t *testing.T) {
	mk := func(tail string) Item {
		long := strings.Repeat("a", 600) + tail
		return mkItem(tier.KindEgress, "egress:10.9.9.9|443", tier.Neutral, map[string]string{"dest": "10.9.9.9:443", "names": long})
	}
	a, b := mk("X"), mk("Y")
	if a.EvidenceHash == b.EvidenceHash {
		t.Fatal("evidence differing only past 512 bytes hashes identically")
	}
	if len(a.Evidence["names"]) > MaxFieldBytes {
		t.Fatalf("stored evidence not truncated: %d", len(a.Evidence["names"]))
	}
	k1 := mkItem(tier.KindExec, "exec:"+tSHA+"|/p/"+strings.Repeat("d", 600)+"1", tier.Neutral, nil)
	k2 := mkItem(tier.KindExec, "exec:"+tSHA+"|/p/"+strings.Repeat("d", 600)+"2", tier.Neutral, nil)
	if k1.ID == k2.ID {
		t.Fatal("keys differing only past 512 bytes share an item id")
	}
}

// ---- finding 9: candidate content rules, strict decoding ----

func signedCand(t *testing.T, mutate func(*Candidate)) (Candidate, ed25519.PublicKey, string) {
	t.Helper()
	s := newTestStore(t)
	snap := mkSnap(safeItem(), neutralItem(), warnItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, By: "alice", Expect: ExpectFor(snap, ScopeAllNeutral)}, t0)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, Reason: "vendor sync, ticket 1", By: "alice"}, t0)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := keypair(t)
	if mutate != nil {
		mutate(&c)
	}
	c.Sign(priv)
	dir := t.TempDir()
	if _, err := WriteCandidate(dir, c); err != nil {
		t.Fatal(err)
	}
	return c, pub, dir
}

func TestVerifyChainRunsContentRules(t *testing.T) {
	good, pub, dir := signedCand(t, nil)
	if rep := VerifyChain(dir, pub); !rep.OK {
		t.Fatalf("honest candidate failed: %+v", rep.Errors)
	}
	_ = good
	muts := map[string]func(*Candidate){
		"critical accepted": func(c *Candidate) {
			it := c.Accepted[0]
			it.Tier = tier.Critical
			c.Accepted = append(c.Accepted, it)
		},
		"warn without reason": func(c *Candidate) {
			for i := range c.Accepted {
				if c.Accepted[i].Tier == tier.Warn {
					c.Accepted[i].Reason = ""
				}
			}
		},
		"neutral without mode": func(c *Candidate) {
			for i := range c.Accepted {
				if c.Accepted[i].Tier == tier.Neutral {
					c.Accepted[i].Mode = ""
				}
			}
		},
		"neutral under bulk_safe": func(c *Candidate) {
			for i := range c.Accepted {
				if c.Accepted[i].Tier == tier.Neutral {
					c.Accepted[i].Mode = ModeBulkSafe
				}
			}
		},
		"owner_added duplicated in accepted": func(c *Candidate) {
			it := c.Accepted[0]
			c.OwnerAdded = append(c.OwnerAdded, it)
		},
		"counts inconsistent":  func(c *Candidate) { c.Counts["accepted"] += 5 },
		"disposition mismatch": func(c *Candidate) { c.Accepted[0].Disposition = "not_allowed" },
		"not ready":            func(c *Candidate) { c.Readiness.Ready = false },
		"open incident":        func(c *Candidate) { c.Readiness.OpenIncidents = []string{"inc-1"} },
	}
	for name, m := range muts {
		_, pub, dir := signedCand(t, m)
		if rep := VerifyChain(dir, pub); rep.OK {
			t.Errorf("%s: a correctly signed but rule-violating candidate verified OK", name)
		}
	}
}

func TestParseCandidateStrictDecoder(t *testing.T) {
	c, _, dir := signedCand(t, nil)
	raw, _ := os.ReadFile(filepath.Join(dir, "candidate-v0001.json"))
	good := string(raw)
	if _, err := ParseCandidate(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	dup := strings.Replace(good, `"unit": "`+c.Unit+`",`, `"unit": "`+c.Unit+`", "unit": "evil.service",`, 1)
	if _, err := ParseCandidate(strings.NewReader(dup)); err == nil {
		t.Error("duplicate key accepted")
	}
	caseVar := strings.Replace(good, `"machine_id"`, `"Machine_ID"`, 1)
	if _, err := ParseCandidate(strings.NewReader(caseVar)); err == nil {
		t.Error("case-variant key accepted")
	}
	dupCase := strings.Replace(good, `"signer": "alice",`, `"signer": "alice", "SIGNER": "bob",`, 1)
	if _, err := ParseCandidate(strings.NewReader(dupCase)); err == nil {
		t.Error("case-variant duplicate accepted")
	}
	unk := strings.Replace(good, `"format"`, `"extra": 1, "format"`, 1)
	if _, err := ParseCandidate(strings.NewReader(unk)); err == nil {
		t.Error("unknown field accepted")
	}
}

// ---- finding 11 ----

func TestMarshalFailureNeverHashesEmptyBody(t *testing.T) {
	var c Candidate
	c.Readiness.DaysElapsed = math.NaN()
	_, priv := keypair(t)
	if err := c.Sign(priv); err == nil {
		t.Fatal("candidate that cannot be encoded was signed (empty-body hash)")
	}
	if c.ComputeHash() != "" {
		t.Fatal("ComputeHash of an unencodable candidate must be empty")
	}
	r := Rec{Readiness: &Readiness{DaysElapsed: math.NaN()}}
	if recHash(r) != "" {
		t.Fatal("recHash of an unencodable record must be empty")
	}
}

func TestOwnerHostRejectsNumericIPv4Forms(t *testing.T) {
	for _, h := range []string{"127.1", "0x7f.1", "2130706433", "017700000001", "0x7f.0.0.1", "1.2.3", "10.1", "1.2.3.4.5", "0177.0.0.1", "127.0.0.x1"} {
		if _, ok := validHost(h); ok {
			t.Errorf("%q accepted as an egress host", h)
		}
	}
	for _, h := range []string{"127.0.0.1", "10.0.0.5", "::1", "api.example.com", "a-b.example.co.uk", "xn--bcher-kva.example"} {
		if _, ok := validHost(h); !ok {
			t.Errorf("%q refused", h)
		}
	}
}

func TestPreparedEvictionDropsOldestNotRandom(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	var hashes []string
	for i := 0; i < 20; i++ {
		c, _, err := s.Prepare(snap, false, "alice", t0.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, c.Hash)
	}
	if len(s.prepared) != 16 {
		t.Fatalf("prepared map size %d", len(s.prepared))
	}
	for i, h := range hashes {
		_, present := s.prepared[h]
		if want := i >= 4; present != want {
			t.Fatalf("prepared #%d present=%v want %v (eviction must drop the oldest)", i, present, want)
		}
	}
}

// ---- finding 4: bulk accept applies to the viewed set ----

func TestBulkAcceptIsBoundToTheViewedSet(t *testing.T) {
	s := newTestStore(t)
	viewed := mkSnap(safeItem(), neutralItem())
	mustStart(t, s, viewed)
	exp := ExpectFor(viewed, ScopeSafe)
	if len(exp) != 1 {
		t.Fatalf("expect %v", exp)
	}
	// a new SAFE item appears between the view and the accept
	extra := mkItem(tier.KindEgress, "egress:10.0.0.77|5432", tier.Safe, map[string]string{"dest": "10.0.0.77:5432", "active_days": "9"})
	now := mkSnap(safeItem(), neutralItem(), extra)
	_, err := s.Decide(now, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: exp, By: "alice"}, t0)
	if err == nil || !strings.Contains(err.Error(), "new since your view") || !strings.Contains(err.Error(), extra.ID) {
		t.Fatalf("a SAFE item the owner never saw was accepted: %v", err)
	}
	if d := s.Decisions(tUnit, tSHA); len(d) != 0 {
		t.Fatalf("decisions recorded despite the mismatch: %v", d)
	}
	// an item whose evidence changed since the view
	moved := mkItem(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432", "names": "db.new.example", "active_days": "9"})
	if _, err := s.Decide(mkSnap(moved, neutralItem()), DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: exp, By: "alice"}, t0); err == nil || !strings.Contains(err.Error(), "changed since your view") {
		t.Fatalf("changed item accepted: %v", err)
	}
	// an item that vanished
	if _, err := s.Decide(mkSnap(neutralItem()), DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: exp, By: "alice"}, t0); err == nil {
		t.Fatal("missing item ignored")
	}
	// a missing or malformed expected set is refused for both bulk scopes
	for _, sc := range []string{ScopeSafe, ScopeAllNeutral} {
		if _, err := s.Decide(viewed, DecideReq{Op: ActionAccept, Scope: sc, By: "alice"}, t0); err == nil {
			t.Fatalf("%s without an expected set accepted", sc)
		}
	}
	if _, err := s.Decide(viewed, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: []string{"abcdef"}, By: "alice"}, t0); err == nil {
		t.Fatal("malformed expected entry accepted")
	}
	// the exact viewed set works, and so does all-neutral with its own set
	if res, err := s.Decide(viewed, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: exp, By: "alice"}, t0); err != nil || len(res.Applied) != 1 {
		t.Fatalf("exact viewed set: %v %+v", err, res)
	}
	if _, err := s.Decide(viewed, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(viewed, ScopeAllNeutral), By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	// SAFE expectations do not authorise NEUTRAL
	if _, err := s.Decide(viewed, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: exp, By: "alice"}, t0); err == nil {
		t.Fatal("SAFE expected set accepted for the NEUTRAL scope")
	}
}

// A damaged candidate the decision log recorded as FINALISED is not a torn
// write: it must keep failing loudly instead of being quarantined and
// silently re-issued.
func TestDamagedFinalisedCandidateIsNeverQuarantined(t *testing.T) {
	s, snap, dir := tornSetup(t)
	pub, priv := keypair(t)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(priv)
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "candidate-v0001.json")
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte(`{"format":"xhelix`), 0o600)
	mustStartAt(t, s, snap, t0.Add(time.Hour))
	decideAll(t, s, snap)
	if _, _, err := s.Prepare(snap, false, "alice", t0.Add(time.Hour)); err == nil {
		t.Fatal("a damaged finalised candidate was quarantined and re-issued")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("damaged finalised candidate was moved: %v", err)
	}
}
