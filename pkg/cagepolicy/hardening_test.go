package cagepolicy

// Regression tests for the adversarial review of P4 (docs section 8.20,
// "Review hardening"). Every test here was first run against the pre-fix code
// and failed.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func tcp() map[string]string { return map[string]string{"proto": "tcp"} }

func acceptEgress(key string) cItem {
	return acc(tier.KindEgress, key, tier.Neutral, tcp(), review.ModeBulkNeutral, "")
}
func rejectEgress(key string) cItem { return rej(tier.KindEgress, key, tier.Warn, tcp()) }
func deferEgress(key string) cItem  { return def(tier.KindEgress, key, tier.Warn, tcp()) }

// jsonOf marshals v and returns it as a generic map.
func jsonOf(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// ------------------------------------------------------------------ F1/F14

func TestF1ExplicitDenySurvivesAddressNormalisation(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.5")
	spellings := []string{"::ffff:10.0.0.5|443", "10.0.0.5|0443", "10.0.0.5|+443", "0:0:0:0:0:ffff:a00:5|443", "10.0.0.5|00443"}
	for _, sp := range spellings {
		// REJECT/DEFER the canonical tuple, ACCEPT a non-canonical spelling
		for _, denied := range []cItem{rejectEgress("egress:10.0.0.5|443"), deferEgress("egress:10.0.0.5|443")} {
			p, err := Compile(mkCand(1, "", denied, acceptEgress("egress:"+sp)), 1, "")
			if err != nil {
				continue // refusing is the strict outcome
			}
			eps, _ := p.EgressEndpoints()
			for _, ep := range eps {
				if ep.IP.Unmap() == target && ep.Port == 443 {
					t.Errorf("accepted %q + denied canonical: kernel allow list contains the denied tuple %+v", sp, ep)
				}
			}
		}
	}
	// the other direction: canonical ACCEPT, non-canonical REJECT/DEFER -> refuse compile
	for _, sp := range spellings {
		for _, mk := range []func(string) cItem{rejectEgress, deferEgress} {
			_, err := Compile(mkCand(1, "", mk("egress:"+sp), acceptEgress("egress:10.0.0.5|443")), 1, "")
			if err == nil || !strings.Contains(err.Error(), "deny wins") {
				t.Errorf("canonical accept vs denied %q: want a deny-wins refusal, got %v", sp, err)
			}
		}
	}
}

func TestF14NonCanonicalAcceptedEgressKeysAreUnmapped(t *testing.T) {
	for _, sp := range []string{"10.0.0.5|00443", "10.0.0.5|+443", "::ffff:10.0.0.5|443", "10.0.0.5|0443"} {
		p, err := Compile(mkCand(1, "", acceptEgress("egress:"+sp)), 1, "")
		if err != nil {
			t.Fatalf("%q: %v", sp, err)
		}
		if len(p.Egress) != 0 || len(p.Unmapped) != 1 {
			t.Errorf("%q: egress %+v unmapped %+v", sp, p.Egress, p.Unmapped)
		}
	}
}

func TestF1DenyWinsForExecListenAndFile(t *testing.T) {
	sha := strings.Repeat("ee", 32)
	cases := []struct {
		name            string
		denied, allowed cItem
	}{
		{"exec path spelling", rej(tier.KindExec, "exec:"+sha+"|/usr/bin//convert", tier.Warn, nil), acc(tier.KindExec, "exec:"+sha+"|/usr/bin/convert", tier.Neutral, nil, review.ModeBulkNeutral, "")},
		{"file path spelling", rej(tier.KindFile, "file:/etc//passwd", tier.Warn, nil), acc(tier.KindFile, "file:/etc/passwd", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, "")},
		{"unscoped listen vs rejected internet peer", rej(tier.KindInbound, "inbound:tcp:8080|internet|day", tier.Warn, nil), acc(tier.KindInbound, "listen:tcp:8080", tier.Neutral, nil, review.ModeBulkNeutral, "")},
		{"deferred file", def(tier.KindFile, "file:/etc//passwd", tier.Warn, nil), acc(tier.KindFile, "file:/etc/passwd", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, "")},
	}
	for _, tc := range cases {
		_, err := Compile(mkCand(1, "", tc.denied, tc.allowed), 1, "")
		if err == nil || !strings.Contains(err.Error(), "deny wins") {
			t.Errorf("%s: want a deny-wins refusal, got %v", tc.name, err)
		}
	}
}

// ------------------------------------------------------------------ F2

func TestF2ListenPeerClassIsCarriedNotMerged(t *testing.T) {
	p, err := Compile(mkCand(1, "",
		acc(tier.KindInbound, "inbound:tcp:8080|loopback|day", tier.Neutral, nil, review.ModeBulkNeutral, ""),
		rej(tier.KindInbound, "inbound:tcp:8080|internet|day", tier.Warn, nil)), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p.Listen)
	if !strings.Contains(string(raw), `"peer_class":"loopback"`) {
		t.Fatalf("the accepted loopback-only inbound lost its peer class (reads as any peer): %s", raw)
	}
	// two accepted peer classes must stay two entries
	p, err = Compile(mkCand(1, "",
		acc(tier.KindInbound, "inbound:tcp:8080|loopback|day", tier.Neutral, nil, review.ModeBulkNeutral, ""),
		acc(tier.KindInbound, "inbound:tcp:8080|lan|day", tier.Neutral, nil, review.ModeBulkNeutral, "")), 1, "")
	if err != nil || len(p.Listen) != 2 {
		t.Fatalf("different peer classes were merged: %v %+v", err, p.Listen)
	}
}

// ------------------------------------------------------------------ F3

func ownerNamed() cItem {
	it := acc(tier.KindEgress, "egress:name:pay.example.com|443", tier.Neutral, map[string]string{"owner_added": "true", "dest": "pay.example.com:443", "proto": "tcp"}, review.ModeOwnerAdded, "payments")
	it.owner = &review.OwnerSpec{Kind: "egress", Host: "pay.example.com", Port: 443, Proto: "tcp", Reason: "payments", AddedBy: "alice"}
	return it
}

func TestF3NamedAllowsAreNotCountedAsAllowed(t *testing.T) {
	p, err := Compile(mkCand(1, "", ownerNamed()), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.AllowedByKind["egress"] != 0 || p.EntryCount() != 0 {
		t.Fatalf("a named allow counted as allowed: by-kind %v entries %d", p.AllowedByKind, p.EntryCount())
	}
	e := newEnv(t)
	e.addCandidate(ownerNamed())
	e.compile()
	pr, err := e.prepare(1, ActionActivate)
	if err != nil {
		t.Fatal(err)
	}
	m := jsonOf(t, pr.PolicyInfo)
	if n, _ := m["named_not_enforced"].(float64); n != 1 {
		t.Fatalf("activation summary does not carry named_not_enforced=1: %v", m)
	}
}

// ------------------------------------------------------------------ F4

func TestF4ListNeverShowsNotActiveWhenTheLogDoesNotVerify(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	raw, _ := os.ReadFile(logPath(e))
	writable(t, logPath(e))
	if err := os.WriteFile(logPath(e), []byte(strings.Replace(string(raw), `"seq":1`, `"seq":7`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := e.store.List()
	if err == nil {
		for _, ent := range l {
			if ent.Error == "" {
				t.Errorf("list entry %+v has no error although the activation log is corrupt", ent)
			}
		}
	}
}

// ------------------------------------------------------------------ F5

func TestF5ActiveReportsExplicitState(t *testing.T) {
	e := twoVersions(t)
	state := func(unit, sha string) string {
		rep, err := e.store.Active(unit, sha)
		if err != nil {
			return "ERR:" + err.Error()
		}
		s, _ := jsonOf(t, rep)["state"].(string)
		return s
	}
	if got := state(tUnit, tSHA); got != "never_activated" {
		t.Errorf("compiled, never activated: state %q", got)
	}
	if got := state("nosuch.service", tSHA); got != "unknown_unit" {
		t.Errorf("unknown unit: state %q", got)
	}
	if _, err := e.store.Active(tUnit, ""); err == nil {
		t.Error("a unit without a sha is ambiguous and must be an error")
	}
	mustAct(t, e, 1, ActionActivate)
	if got := state(tUnit, tSHA); got != "active" {
		t.Errorf("active: state %q", got)
	}
	mustAct(t, e, 1, ActionDeactivate)
	if got := state(tUnit, tSHA); got != "deactivated" {
		t.Errorf("deactivated: state %q", got)
	}
}

// ------------------------------------------------------------------ F6

func TestF6GateRecencyIsEnforced(t *testing.T) {
	e := twoVersions(t)
	mut := map[string]func(*GateReport){
		"2019 window": func(g *GateReport) {
			g.ShadowStart = time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
			g.ShadowEnd = g.ShadowStart.Add(8 * 24 * time.Hour)
			g.Days = 8
		},
		"days lie about the window": func(g *GateReport) { g.Days = 100 },
		"window older than 24h": func(g *GateReport) {
			g.ShadowEnd = g.ShadowEnd.Add(-72 * time.Hour)
			g.ShadowStart = g.ShadowStart.Add(-72 * time.Hour)
		},
		"starts before the policy": func(g *GateReport) {
			g.ShadowStart = t0.Add(-30 * 24 * time.Hour)
			g.ShadowEnd = g.ShadowStart.Add(8 * 24 * time.Hour)
			g.Days = 8
		},
	}
	for name, m := range mut {
		e.gate.g = TestOnlyFixtureGate{Now: func() time.Time { return e.now }, Mutate: m}
		if _, err := e.prepare(1, ActionActivate); err == nil {
			t.Errorf("%s: activation prepared", name)
		}
	}
}

func TestF6GateReportIsPersistedAndRequiredByTheVerifier(t *testing.T) {
	e := twoVersions(t)
	a := mustAct(t, e, 1, ActionActivate)
	gp := filepath.Join(e.store.LogDir(), "gates", a.GateReportHash+".json")
	st, err := os.Stat(gp)
	if err != nil {
		t.Fatalf("the gate report the activation relied on was not persisted: %v", err)
	}
	if st.Mode().Perm() != 0o400 {
		t.Errorf("gate report mode %v, want 0400", st.Mode().Perm())
	}
	if err := os.Remove(gp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("an activation whose gate report is gone still verifies")
	}
}

// ------------------------------------------------------------------ F7

func TestF7NewerBadCandidateDoesNotBreakTheActivePolicy(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	// a newer candidate signed by an untrusted key
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := filepath.Join(e.candDir, tUnit, tSHA)
	cs, _ := review.ListCandidates(dir)
	c := mkCand(len(cs)+1, cs[len(cs)-1].Hash, stdItems()[:3]...)
	c.Signer = "mallory"
	c.Hash = c.ComputeHash()
	if err := c.Sign(otherPriv); err != nil {
		t.Fatal(err)
	}
	if _, err := review.WriteCandidate(dir, c); err != nil {
		t.Fatal(err)
	}
	rep, err := e.store.Active(tUnit, tSHA)
	if err != nil || rep.Policy == nil || rep.Policy.PolicyVersion != 1 {
		t.Fatalf("a bad NEWER candidate made the live policy unverifiable: %v %+v", err, rep)
	}
}

// ------------------------------------------------------------------ F10 / F11

func TestF10TierMustCoverReasonsAndKindMustMatchKey(t *testing.T) {
	_, err := Compile(mkCand(1, "", acc(tier.KindEgress, "egress:10.9.9.9|443", tier.Safe, tcp(), review.ModeBulkSafe, "",
		tier.Reason{Signal: "tls_no_sni", Value: "3", Effect: tier.EffectWarn})), 1, "")
	if err == nil {
		t.Error("a SAFE-tier item with a WARN reason compiled")
	}
	_, err = Compile(mkCand(1, "", acc(tier.KindFile, "egress:10.9.9.8|443", tier.Neutral, tcp(), review.ModeBulkNeutral, "")), 1, "")
	if err == nil {
		t.Error("Kind=file with an egress key compiled")
	}
}

func TestF11WildcardAndRootPathsAreNeverAllowed(t *testing.T) {
	sha := strings.Repeat("ee", 32)
	items := []cItem{
		acc(tier.KindFile, "file:/", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, ""),
		acc(tier.KindFile, "file:/etc/*", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, ""),
		acc(tier.KindFile, "file:/etc/p?sswd", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, ""),
		acc(tier.KindFile, "file:/etc/[a]", tier.Neutral, map[string]string{"reads": "1"}, review.ModeBulkNeutral, ""),
		acc(tier.KindExec, "exec:"+sha+"|/usr/bin/*", tier.Neutral, nil, review.ModeBulkNeutral, ""),
		acc(tier.KindExec, "exec:"+sha+"|/", tier.Neutral, nil, review.ModeBulkNeutral, ""),
	}
	for _, it := range items {
		p, err := Compile(mkCand(1, "", it), 1, "")
		if err != nil {
			continue
		}
		if len(p.Files)+len(p.Exec) != 0 {
			t.Errorf("%s compiled to an allow entry: files %+v exec %+v", it.key, p.Files, p.Exec)
		}
	}
	p, err := Compile(mkCand(1, "", acc(tier.KindFile, "file:/etc/ssl/private/site.key", tier.Warn, map[string]string{"class": "tls_key", "reads": "3"}, review.ModeExplicit, "loads key")), 1, "")
	if err != nil || len(p.Files) != 1 || p.Files[0].Path == "" || p.Files[0].Class != "" {
		t.Errorf("a path entry must not also carry a class: %v %+v", err, p.Files)
	}
}

// ------------------------------------------------------------------ F13

func TestF13HeadWriteFailureReturnsTheRecordedActivation(t *testing.T) {
	e := twoVersions(t)
	// make the head temp file unwritable: a directory in its place
	if err := os.Mkdir(filepath.Join(e.store.LogDir(), logHeadFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	a, err := e.activate(1, ActionActivate, "head write will fail")
	if err == nil {
		t.Fatal("expected the head write failure to be reported")
	}
	if a.Hash == "" {
		t.Fatalf("the activation WAS appended to the log but a zero Activation was returned (%v): scripts read it as 'nothing happened'", err)
	}
	if !strings.Contains(err.Error(), "RECORDED") {
		t.Errorf("error does not say RECORDED / do not retry: %v", err)
	}
}

// ------------------------------------------------------------------ G1 / G2

func TestG1DeletingLogAndHeadFailsClosed(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	dir := e.store.LogDir()
	for _, f := range []string{logFile, logHeadFile} {
		writable(t, filepath.Join(dir, f))
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if rep, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatalf("both log and head deleted: Active says log_ok=%v states=%d with no error (silently turns every cage off)", rep.LogOK, len(rep.States))
	}
	if _, err := Open(Config{Dir: filepath.Join(e.dir, "policy"), CandidatesRoot: e.candDir, MachineID: tMach, Trusted: func() map[string]ed25519.PublicKey { return e.trusted }}); err == nil {
		t.Fatal("reopening a store whose activation log was deleted succeeded")
	}
}

func TestG1DeletingTheHeadOfAnEmptyLogFailsClosed(t *testing.T) {
	e := newEnv(t)
	if err := os.Remove(filepath.Join(e.store.LogDir(), logHeadFile)); err != nil {
		t.Fatal(err)
	}
	if rep, _ := VerifyLog(e.store.LogDir(), VerifyCtx{}); rep.OK {
		t.Fatal("head deleted from an initialised, empty log verifies")
	}
}

func TestG2PinDetectsTruncation(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	rep, _ := e.store.Active(tUnit, tSHA)
	pinDir := filepath.Join(e.dir, "policy", "pins")
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pin, _ := json.Marshal(map[string]any{"seq": rep.LogSeq, "hash": rep.LogHead})
	if err := os.WriteFile(filepath.Join(pinDir, "head.pin"), pin, 0o400); err != nil {
		t.Fatal(err)
	}
	mustAct(t, e, 2, ActionActivate)
	// truncate the newest record and rewrite the head consistently
	raw, _ := os.ReadFile(logPath(e))
	lines := strings.SplitAfter(strings.TrimRight(string(raw), "\n"), "\n")
	writable(t, logPath(e))
	// roll the whole log back to ZERO records (older than the pin)
	if err := os.WriteFile(logPath(e), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = lines
	headPath := filepath.Join(e.store.LogDir(), logHeadFile)
	writable(t, headPath)
	if err := os.WriteFile(headPath, []byte(`{"seq":0,"hash":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("log rolled back past the pin: Active accepted it")
	}
}

// ------------------------------------------------------------------ suspected

func TestReadPathNeverQuarantinesPolicyFiles(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	torn := filepath.Join(vdir, "policy-v0003.json")
	if err := os.WriteFile(torn, []byte(`{"format":"xhelix.cage.po`), 0o400); err != nil {
		t.Fatal(err)
	}
	// break the activation log so it no longer verifies
	raw, _ := os.ReadFile(logPath(e))
	writable(t, logPath(e))
	if err := os.WriteFile(logPath(e), []byte(strings.Replace(string(raw), `"seq":1`, `"seq":9`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = e.store.Policies(tUnit, tSHA)
	if _, err := os.Stat(torn); err != nil {
		t.Fatalf("a read path renamed a policy file (evidence moved while the log does not verify): %v", err)
	}
}

func TestEgressEndpointsRefusesATamperedPolicy(t *testing.T) {
	p, err := Compile(mkCand(1, "", stdItems()...), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	p.Egress[0].IP = "8.8.8.8" // edited after hashing
	if eps, err := p.EgressEndpoints(); err == nil {
		t.Fatalf("EgressEndpoints returned %d tuples from a policy whose hash no longer verifies", len(eps))
	}
}
