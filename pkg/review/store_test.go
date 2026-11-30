package review

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

func okSnap() Snapshot { return mkSnap(safeItem(), neutralItem(), warnItem()) }

func TestStoreHappyPathFinalizeVerify(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	m := mustStart(t, s, snap)
	if m.ID == "" || m.MachineID != tMach {
		t.Fatalf("meta %+v", m)
	}
	// Nothing is pre-accepted: SAFE needs the bulk confirmation, NEUTRAL an explicit tick.
	rep, err := s.Check(snap, false)
	if err != nil || rep.Report.Counts[string(StatusUndecided)] != 3 {
		t.Fatalf("fresh review: %+v %v", rep.Report.Counts, err)
	}
	if _, _, err := s.Prepare(snap, false, "alice", t0); err == nil {
		t.Fatal("prepare with undecided items must be blocked")
	}
	res, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(snap, ScopeSafe), By: "alice"}, t0)
	if err != nil || len(res.Applied) != 1 || res.Applied[0] != safeItem().ID {
		t.Fatalf("confirm safe %+v %v", res, err)
	}
	// SAFE confirmation never touches NEUTRAL or WARN
	rep, _ = s.Check(snap, false)
	if rep.Report.Counts[string(StatusAccepted)] != 1 || rep.Report.Counts[string(StatusUndecided)] != 2 {
		t.Fatalf("counts %+v", rep.Report.Counts)
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, By: "alice"}, t0); err == nil || !strings.Contains(err.Error(), "written per-item reason") {
		t.Fatalf("warn without reason: %v", err)
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, Reason: "vendor sync, ticket 1", By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	c, st, err := s.Prepare(snap, false, "alice", t0)
	if err != nil || len(st.Report.Blockers) != 0 {
		t.Fatalf("prepare %v %+v", err, st.Report.Blockers)
	}
	if c.Revision != 1 || c.PreviousHash != "" || len(c.Accepted) != 3 || c.Counts["accepted"] != 3 || c.Counts["WARN:accepted"] != 1 || c.MachineID != tMach {
		t.Fatalf("candidate %+v", c)
	}
	modes := map[tier.Tier]Mode{}
	for _, it := range c.Accepted {
		modes[it.Tier] = it.Mode
		if it.DecidedBy != "alice" {
			t.Fatalf("decided_by %q", it.DecidedBy)
		}
	}
	if modes[tier.Safe] != ModeBulkSafe || modes[tier.Neutral] != ModeBulkNeutral || modes[tier.Warn] != ModeExplicit {
		t.Fatalf("modes %+v", modes)
	}
	pub, priv := keypair(t)
	if err := c.Sign(priv); err != nil {
		t.Fatal(err)
	}
	fin, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if fin.Hash != c.Hash {
		t.Fatal("committed body changed")
	}
	// the review is finalized: no active review, decisions refused
	if _, ok := s.Active(tUnit, tSHA); ok {
		t.Fatal("review still active")
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{safeItem().ID}, By: "alice"}, t0); err == nil {
		t.Fatal("decision after finalisation accepted")
	}
	// offline verify with the public key (no store involved)
	dir, _ := s.CandidateDir(tUnit, tSHA)
	path := filepath.Join(dir, "candidate-v0001.json")
	loaded, err := LoadCandidate(path)
	if err != nil || loaded.VerifySignature(pub) != nil {
		t.Fatalf("offline verify %v", err)
	}
	other, _ := keypair(t)
	if err := loaded.VerifySignature(other); err == nil {
		t.Fatal("wrong key verified")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o400 {
		t.Fatalf("candidate mode %v (immutable files are 0400)", st.Mode().Perm())
	}
	if rep := VerifyChain(dir, pub); !rep.OK || rep.Versions != 1 {
		t.Fatalf("chain %+v", rep)
	}
	// restart: state survives, review stays finalized
	s2, err := Open(s.dir, tMach, LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Active(tUnit, tSHA); ok {
		t.Fatal("finalized review reactivated after restart")
	}
}

func TestStoreCriticalCanNeverBeAcceptedOrFinalized(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem(), critItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{critItem().ID}, Reason: "override please", By: "alice"}, t0); err == nil || !strings.Contains(err.Error(), "LOCKED") {
		t.Fatalf("critical accept: %v", err)
	}
	// reject is recorded (not_allowed), but the item still blocks finalisation
	if _, err := s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{critItem().ID}, By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.Prepare(snap, true, "alice", t0)
	var be *BlockedError
	if !errors.As(err, &be) || !errors.Is(err, ErrBlocked) {
		t.Fatalf("finalize with CRITICAL must be blocked: %v", err)
	}
	found := false
	for _, b := range be.Report.Blockers {
		if b.Code == "critical" && len(b.Items) == 1 && b.Items[0] == critItem().ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("critical not listed: %+v", be.Report.Blockers)
	}
	// bulk scopes never sweep CRITICAL in
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0); err == nil {
		t.Fatal("all-neutral with no NEUTRAL items must say nothing to do")
	}
	// after the item re-tiers (incident released, evidence aged out) the old
	// reject is stale and the item needs a fresh decision
	re := critItem()
	re.Tier = tier.Neutral
	re.Reasons = nil
	re.Finish()
	snap2 := mkSnap(safeItem(), re)
	rep, _ := s.Check(snap2, false)
	if rep.Report.Stale != 1 {
		t.Fatalf("re-tiered item: stale=%d %+v", rep.Report.Stale, rep.Report.Blockers)
	}
}

func TestStoreNeutralNeverPreselectedBulkOnlyExplicit(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem(), neutralItem())
	mustStart(t, s, snap)
	decideAll(t, s, snap) // the SAFE confirmation
	rep, _ := s.Check(snap, false)
	if rep.Report.Status[neutralItem().ID] != StatusUndecided {
		t.Fatal("NEUTRAL must remain undecided after the SAFE confirmation")
	}
	if _, _, err := s.Prepare(snap, false, "alice", t0); err == nil {
		t.Fatal("finalisable with an un-ticked NEUTRAL item")
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	d := s.Decisions(tUnit, tSHA)[neutralItem().ID]
	if d.Mode != ModeBulkNeutral || d.Action != ActionAccept {
		t.Fatalf("bulk tick must be recorded as such: %+v", d)
	}
	// bulk scopes with ids, or bulk reject, are refused
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(snap, ScopeSafe), ItemIDs: []string{"abcdef"}, By: "alice"}, t0); err == nil {
		t.Fatal("bulk with ids accepted")
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0); err == nil {
		t.Fatal("bulk reject accepted")
	}
}

func TestStoreDecisionInvalidatedByTierChange(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(snap, ScopeSafe), By: "alice"}, t0)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, Reason: "reason r", By: "alice"}, t0)
	if r, _ := s.Check(snap, false); len(r.Report.Blockers) != 0 {
		t.Fatalf("unexpected blockers %+v", r.Report.Blockers)
	}
	// the SAFE item turns WARN (new reputation): its decision is void, counted, and blocks
	moved := safeItem()
	moved.Tier = tier.Warn
	moved.Reasons = []tier.Reason{{Signal: "nrd", Effect: tier.EffectWarn}}
	moved.Finish()
	snap2 := mkSnap(moved, neutralItem(), warnItem())
	r, _ := s.Check(snap2, false)
	if r.Report.Stale != 1 || r.Report.Status[moved.ID] != StatusStale || len(r.Report.Blockers) != 1 || r.Report.Blockers[0].Code != "stale" {
		t.Fatalf("stale %+v", r.Report)
	}
	if _, _, err := s.Prepare(snap2, false, "alice", t0); err == nil {
		t.Fatal("finalised with a stale decision")
	}
	// re-deciding under the new tier (WARN needs a reason) restores it
	if _, err := s.Decide(snap2, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{moved.ID}, By: "alice"}, t0); err == nil {
		t.Fatal("WARN re-accept without a reason")
	}
	if _, err := s.Decide(snap2, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{moved.ID}, Reason: "checked again", By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Check(snap2, false); len(r.Report.Blockers) != 0 {
		t.Fatalf("blockers %+v", r.Report.Blockers)
	}
}

func TestStoreRejectDeferAndAllowDeferred(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{neutralItem().ID}, Reason: "not ours", By: "alice"}, t0)
	if _, err := s.Decide(snap, DecideReq{Op: ActionDefer, Scope: ScopeItems, ItemIDs: []string{warnItem().ID}, By: "alice"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Prepare(snap, false, "alice", t0); err == nil || !strings.Contains(err.Error(), "deferred") {
		t.Fatalf("deferred must block: %v", err)
	}
	c, _, err := s.Prepare(snap, true, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rejected) != 1 || c.Rejected[0].Disposition != "not_allowed" || len(c.Deferred) != 1 || c.Deferred[0].Disposition != "deferred_not_allowed" || !c.AllowDeferred {
		t.Fatalf("dispositions %+v", c)
	}
}

func TestStoreOwnerItems(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	mustStart(t, s, snap)
	spec := OwnerSpec{Kind: "egress", Host: "API.Example.COM", Port: 443, Proto: "tcp", Reason: "payments provider"}
	norm, err := spec.Normalize()
	if err != nil || norm.Host != "api.example.com" {
		t.Fatalf("normalize %+v %v", norm, err)
	}
	kind, key, ti := norm.TierItem()
	if kind != tier.KindEgress || key != "egress:name:api.example.com|443" || ti.Names[0] != "api.example.com" || ti.IP != "" {
		t.Fatalf("tier item %v %q %+v", kind, key, ti)
	}
	owner := norm.BuildItem(tier.Result{Tier: tier.Neutral, Rubric: "l3.v3", Reasons: []tier.Reason{{Signal: "flags", Effect: tier.EffectUnavailable}}})
	// reason is required
	bad := spec
	bad.Reason = " "
	if _, err := s.AddOwn(snap, bad, owner, "alice", t0); err == nil {
		t.Fatal("owner item without a reason")
	}
	got, err := s.AddOwn(snap, spec, owner, "alice", t0)
	if err != nil || got.Tier != tier.Neutral {
		t.Fatalf("add %v %+v", err, got)
	}
	if _, err := s.AddOwn(snap, spec, owner, "alice", t0); err == nil {
		t.Fatal("duplicate owner item")
	}
	// owner CRITICAL is refused and recorded nowhere
	critOwner := OwnerSpec{Kind: "egress", Host: "198.51.100.66", Port: 443, Proto: "tcp", Reason: "need it"}
	cn, _ := critOwner.Normalize()
	ci := cn.BuildItem(tier.Result{Tier: tier.Critical, Rubric: "l3.v3", Reasons: []tier.Reason{{Signal: "intel_threat_list", Value: "feodo", Effect: tier.EffectCritical}}})
	before := len(s.OwnerSpecs(tUnit, tSHA))
	if _, err := s.AddOwn(snap, critOwner, ci, "alice", t0); err == nil || !strings.Contains(err.Error(), "CRITICAL") {
		t.Fatalf("owner critical: %v", err)
	}
	if len(s.OwnerSpecs(tUnit, tSHA)) != before {
		t.Fatal("refused owner item was recorded")
	}
	// already-learned behaviour is not "added"
	learned := OwnerSpec{Kind: "egress", Host: "10.0.0.5", Port: 5432, Proto: "tcp", Reason: "the database"}
	ln, _ := learned.Normalize()
	li := ln.BuildItem(tier.Result{Tier: tier.Neutral, Rubric: "l3.v3"})
	if _, err := s.AddOwn(snap, learned, li, "alice", t0); err == nil || !strings.Contains(err.Error(), "already learned") {
		t.Fatalf("learned duplicate: %v", err)
	}
	// the owner item rides along in snapshots as an accepted, owner_added item
	withOwner := mkSnap(safeItem(), owner)
	decideAll(t, s, withOwner)
	c, _, err := s.Prepare(withOwner, false, "alice", t0)
	if err != nil || len(c.OwnerAdded) != 1 || c.OwnerAdded[0].Mode != ModeOwnerAdded || c.OwnerAdded[0].Owner == nil || c.OwnerAdded[0].Reason != "payments provider" {
		t.Fatalf("candidate %v %+v", err, c.OwnerAdded)
	}
	// ... but if it later re-tiers to CRITICAL it locks the review
	owner2 := owner
	owner2.Tier = tier.Critical
	owner2.Finish()
	if r, _ := s.Check(mkSnap(safeItem(), owner2), false); len(r.Report.Blockers) != 1 || r.Report.Blockers[0].Code != "critical" {
		t.Fatalf("owner item turned CRITICAL: %+v", r.Report.Blockers)
	}
}

func TestOwnerSpecValidation(t *testing.T) {
	good := map[string]OwnerSpec{
		"egress ip":  {Kind: "egress", Host: "203.0.113.7", Port: 8443, Proto: "tcp", Reason: "reason r"},
		"egress ip6": {Kind: "egress", Host: "2001:DB8::1", Port: 53, Proto: "udp", Reason: "reason r"},
		"exec":       {Kind: "exec", Path: "/usr/bin/convert", SHA256: tSHA, Reason: "reason r"},
		"listen":     {Kind: "listen", Port: 8080, Proto: "tcp", Reason: "reason r"},
		"file class": {Kind: "file", Op: "write", Class: "webroot", Reason: "reason r"},
	}
	keys := map[string]string{}
	for n, sp := range good {
		nsp, err := sp.Normalize()
		if err != nil {
			t.Errorf("%s: %v", n, err)
			continue
		}
		_, k, _ := nsp.TierItem()
		keys[n] = k
	}
	want := map[string]string{"egress ip": "egress:203.0.113.7|8443", "egress ip6": "egress:2001:db8::1|53", "exec": "exec:" + tSHA + "|/usr/bin/convert", "listen": "listen:tcp:8080", "file class": "file_class:write:webroot"}
	for n, k := range want {
		if keys[n] != k {
			t.Errorf("%s key %q want %q", n, keys[n], k)
		}
	}
	bad := map[string]OwnerSpec{
		"no reason":      {Kind: "listen", Port: 80, Proto: "tcp"},
		"bad host":       {Kind: "egress", Host: "not a host", Port: 1, Proto: "tcp", Reason: "reason r"},
		"esc host":       {Kind: "egress", Host: "a\x1b.example.com", Port: 1, Proto: "tcp", Reason: "reason r"},
		"no port":        {Kind: "egress", Host: "1.2.3.4", Proto: "tcp", Reason: "reason r"},
		"bad proto":      {Kind: "egress", Host: "1.2.3.4", Port: 1, Proto: "sctp", Reason: "reason r"},
		"relative exec":  {Kind: "exec", Path: "bin/x", SHA256: tSHA, Reason: "reason r"},
		"dotdot exec":    {Kind: "exec", Path: "/usr/../bin/x", SHA256: tSHA, Reason: "reason r"},
		"ctrl exec":      {Kind: "exec", Path: "/usr/bin/x\n", SHA256: tSHA, Reason: "reason r"},
		"short sha":      {Kind: "exec", Path: "/usr/bin/x", SHA256: "abc", Reason: "reason r"},
		"file path":      {Kind: "file", Op: "write", Class: "/etc/passwd", Reason: "reason r"},
		"file op":        {Kind: "file", Op: "exec", Class: "webroot", Reason: "reason r"},
		"unknown kind":   {Kind: "dns", Reason: "reason r"},
		"long reason":    {Kind: "listen", Port: 80, Proto: "tcp", Reason: strings.Repeat("x", 513)},
		"control reason": {Kind: "listen", Port: 80, Proto: "tcp", Reason: "a\x1bb"},
	}
	for n, sp := range bad {
		if _, err := sp.Normalize(); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

func TestStoreMachineBindingAndSnapshotMismatch(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	other := snap
	other.MachineID = "machine:ffffffffffffffffffffffffffffffff"
	if _, err := s.Decide(other, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(other, ScopeSafe), By: "alice"}, t0); err == nil {
		t.Fatal("decision for another machine accepted")
	}
	if _, _, err := s.Start(other, "alice", t0); err == nil {
		t.Fatal("start for another machine accepted")
	}
	otherSHA := snap
	otherSHA.SHA256 = strings.Repeat("9", 64)
	if _, err := s.Decide(otherSHA, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(otherSHA, ScopeSafe), By: "alice"}, t0); err == nil {
		t.Fatal("decision with no active review for the binary accepted")
	}
	if _, err := Open(t.TempDir(), "", LogOptions{}); err == nil {
		t.Fatal("store without a machine id")
	}
	// a store opened on another machine refuses the first review's decisions
	s2, _ := Open(s.dir, "machine:ffffffffffffffffffffffffffffffff", LogOptions{})
	other2 := snap
	other2.MachineID = "machine:ffffffffffffffffffffffffffffffff"
	if _, err := s2.Decide(other2, DecideReq{Op: ActionAccept, Scope: ScopeSafe, Expect: ExpectFor(other2, ScopeSafe), By: "alice"}, t0); err == nil {
		t.Fatal("review carried to another machine")
	}
}

func TestStoreDecideInputBounds(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	many := make([]string, MaxBatchItems+1)
	for i := range many {
		many[i] = "abcdef"
	}
	for name, req := range map[string]DecideReq{
		"too many ids": {Op: ActionAccept, Scope: ScopeItems, ItemIDs: many, By: "a"},
		"no ids":       {Op: ActionAccept, Scope: ScopeItems, By: "a"},
		"bad op":       {Op: "allow", Scope: ScopeItems, ItemIDs: []string{"abcdef"}, By: "a"},
		"bad scope":    {Op: ActionAccept, Scope: "everything", By: "a"},
		"bad operator": {Op: ActionAccept, Scope: ScopeSafe, By: "a b\x1b"},
		"long reason":  {Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{safeItem().ID}, Reason: strings.Repeat("x", 600), By: "a"},
		"short id":     {Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{"ab"}, By: "a"},
		"unknown id":   {Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{"ffffff"}, By: "a"},
	} {
		if _, err := s.Decide(snap, req, t0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// prefix ids resolve; all-or-nothing on a mixed batch
	ok := safeItem().ID[:7]
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{ok, warnItem().ID}, By: "a"}, t0); err == nil {
		t.Fatal("mixed batch with a reason-less WARN must be refused as a whole")
	}
	if n := len(s.Decisions(tUnit, tSHA)); n != 0 {
		t.Fatalf("partial application: %d decisions", n)
	}
	if _, err := s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeItems, ItemIDs: []string{ok}, By: "a"}, t0); err != nil {
		t.Fatal(err)
	}
}

func TestCandidateTamperAndVersionChain(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	pub, priv := keypair(t)
	finalize := func(at time.Time) Candidate {
		mustStart(t, s, snap)
		decideAll(t, s, snap)
		c, _, err := s.Prepare(snap, false, "alice", at)
		if err != nil {
			t.Fatal(err)
		}
		c.Sign(priv)
		fin, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, at.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return fin
	}
	c1 := finalize(t0)
	c2 := finalize(t0.Add(time.Hour))
	c3 := finalize(t0.Add(2 * time.Hour))
	if c1.Revision != 1 || c2.Revision != 2 || c3.Revision != 3 || c2.PreviousHash != c1.Hash || c3.PreviousHash != c2.Hash || c1.PreviousHash != "" {
		t.Fatalf("version chain %d/%d/%d prev %q %q", c1.Revision, c2.Revision, c3.Revision, c2.PreviousHash, c3.PreviousHash)
	}
	if c1.ReviewID == c2.ReviewID {
		t.Fatal("a finalised review was reused")
	}
	dir, _ := s.CandidateDir(tUnit, tSHA)
	if rep := VerifyChain(dir, pub); !rep.OK || rep.Versions != 3 || rep.Head != c3.Hash {
		t.Fatalf("chain %+v", rep)
	}
	// immutable: the same revision cannot be rewritten
	if _, err := WriteCandidate(dir, c2); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("overwrite: %v", err)
	}
	// tamper: flip a field in v2 (files are 0400; a root attacker can still chmod/rewrite)
	p2 := filepath.Join(dir, "candidate-v0002.json")
	os.Chmod(p2, 0o600)
	raw, _ := os.ReadFile(p2)
	os.WriteFile(p2, []byte(strings.Replace(string(raw), `"disposition": "accepted"`, `"disposition": "accepted "`, 1)), 0o600)
	if rep := VerifyChain(dir, pub); rep.OK || !strings.Contains(strings.Join(rep.Errors, ";"), "v2") {
		t.Fatalf("tampered v2 not detected: %+v", rep)
	}
	os.WriteFile(p2, raw, 0o600)
	// tamper: move the machine binding
	var bad Candidate
	bad = c2
	bad.MachineID = "machine:ffffffffffffffffffffffffffffffff"
	if bad.VerifySignature(pub) == nil {
		t.Fatal("machine id swap verified")
	}
	// tamper: drop a version out of the chain
	os.Remove(filepath.Join(dir, "candidate-v0002.json"))
	if rep := VerifyChain(dir, pub); rep.OK {
		t.Fatalf("missing version not detected: %+v", rep)
	}
	// tamper: signature by another key
	other, otherPriv := keypair(t)
	forged := c3
	forged.Sign(otherPriv)
	if forged.VerifySignature(pub) == nil || forged.VerifySignature(other) != nil {
		t.Fatal("signature binding")
	}
}

func TestCommitReplayWindowAndBinding(t *testing.T) {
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
	// window: too late
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(FinalizeWindow+time.Second)); err == nil || !strings.Contains(err.Error(), "window expired") {
		t.Fatalf("late commit: %v", err)
	}
	// single use: the late attempt consumed the prepared candidate
	c, _, _ = s.Prepare(snap, false, "alice", t0)
	c.Sign(priv)
	// wrong key (untrusted signer) is refused
	other, _ := keypair(t)
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", other, false, t0.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("wrong key: %v", err)
	}
	// replay: the consumed candidate cannot be committed again
	c, _, _ = s.Prepare(snap, false, "alice", t0)
	c.Sign(priv)
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(2*time.Second)); err == nil {
		t.Fatal("signature replayed")
	}
	// a signature over a different hash never commits
	if _, err := s.Commit(snap, strings.Repeat("0", 64), c.Signature, "alice", pub, false, t0); err == nil {
		t.Fatal("unknown hash committed")
	}
}

func TestCommitDetectsChangeBetweenPrepareAndSign(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem(), neutralItem())
	pub, priv := keypair(t)
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	s.Decide(snap, DecideReq{Op: ActionAccept, Scope: ScopeAllNeutral, Expect: ExpectFor(snap, ScopeAllNeutral), By: "alice"}, t0)
	c, _, err := s.Prepare(snap, false, "alice", t0)
	if err != nil {
		t.Fatal(err)
	}
	c.Sign(priv)
	// (a) an item re-tiers to WARN before the signature arrives
	moved := neutralItem()
	moved.Tier = tier.Warn
	moved.Reasons = []tier.Reason{{Signal: "nrd", Effect: tier.EffectWarn}}
	moved.Finish()
	if _, err := s.Commit(mkSnap(safeItem(), moved), c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Second)); err == nil {
		t.Fatal("committed over a changed item")
	}
	// (b) a decision lands between prepare and commit
	c, _, _ = s.Prepare(snap, false, "alice", t0)
	c.Sign(priv)
	s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{neutralItem().ID}, By: "alice"}, t0)
	if _, err := s.Commit(snap, c.Hash, c.Signature, "alice", pub, false, t0.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("decision race: %v", err)
	}
	// (c) the unsigned candidate hash does not commit without a valid signature
	c, _, _ = s.Prepare(snap, false, "alice", t0)
	if _, err := s.Commit(snap, c.Hash, "", "alice", pub, false, t0.Add(time.Second)); err == nil {
		t.Fatal("empty signature accepted")
	}
}

func TestCommitHealsCandidateWithoutLogRecord(t *testing.T) {
	s := newTestStore(t)
	snap := mkSnap(safeItem())
	pub, priv := keypair(t)
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	c, _, _ := s.Prepare(snap, false, "alice", t0)
	c.Sign(priv)
	// crash after the candidate file, before the log record
	dir, _ := s.CandidateDir(tUnit, tSHA)
	if _, err := WriteCandidate(dir, c); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(s.dir, tMach, LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Active(tUnit, tSHA); !ok {
		t.Fatal("review should still be active before healing")
	}
	// the next call heals instead of minting a second candidate for the same review
	m, created, err := s2.Start(snap, "alice", t0.Add(time.Minute))
	if err != nil || !created || m.ID == c.ReviewID {
		t.Fatalf("start after crash: %+v created=%v err=%v", m, created, err)
	}
	cs, _ := s2.Candidates(tUnit, tSHA)
	if len(cs) != 1 || cs[0].Hash != c.Hash {
		t.Fatalf("candidates %+v", cs)
	}
	_ = pub
}

func TestStoreRestartKeepsDecisions(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	s.Decide(snap, DecideReq{Op: ActionReject, Scope: ScopeItems, ItemIDs: []string{neutralItem().ID}, Reason: "no", By: "alice"}, t0)
	s2, err := Open(s.dir, tMach, LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d := s2.Decisions(tUnit, tSHA)
	if len(d) != 2 || d[neutralItem().ID].Action != ActionReject || d[safeItem().ID].Mode != ModeBulkSafe {
		t.Fatalf("decisions after restart %+v", d)
	}
	// start again returns the SAME active review
	m, created, err := s2.Start(snap, "alice", t0.Add(time.Hour))
	if err != nil || created {
		t.Fatalf("start must resume: %+v %v %v", m, created, err)
	}
}

func TestStoreTamperedLogFailsClosedAndCheckReports(t *testing.T) {
	s := newTestStore(t)
	snap := okSnap()
	mustStart(t, s, snap)
	decideAll(t, s, snap)
	segs, _ := listSegs(s.LogDir())
	p := filepath.Join(s.LogDir(), segs[0])
	raw, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(raw), `"action":"accept"`, `"action":"reject"`, 1)), 0o600)
	rep, err := s.Check(snap, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range rep.Report.Blockers {
		found = found || b.Code == "decision_log"
	}
	if !found {
		t.Fatalf("edited log must block finalisation: %+v", rep.Report.Blockers)
	}
	if _, _, err := s.Prepare(snap, false, "alice", t0); err == nil {
		t.Fatal("prepared over a tampered log")
	}
	if _, err := Open(s.dir, tMach, LogOptions{}); err == nil {
		t.Fatal("tampered log opened after restart")
	}
}
