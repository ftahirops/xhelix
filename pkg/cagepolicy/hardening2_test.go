package cagepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func TestF2ListenEndpointsReturnsOnlyWhatCanBeEnforcedFaithfully(t *testing.T) {
	p, err := Compile(mkCand(1, "",
		acc(tier.KindInbound, "listen:tcp:9090", tier.Safe, nil, review.ModeBulkSafe, ""),
		acc(tier.KindInbound, "inbound:tcp:8080|loopback|day", tier.Neutral, nil, review.ModeBulkNeutral, ""),
		acc(tier.KindInbound, "inbound:tcp:8081|lan|hour", tier.Neutral, nil, review.ModeBulkNeutral, "")), 1, "")
	if err != nil {
		t.Fatal(err)
	}
	ok, scoped := p.ListenEndpoints()
	if len(ok) != 1 || ok[0].Port != 9090 || scoped != 2 {
		t.Fatalf("enforceable %+v, peer-scoped-not-enforced %d", ok, scoped)
	}
	e := newEnv(t)
	e.addCandidate(acc(tier.KindInbound, "inbound:tcp:8080|loopback|day", tier.Neutral, nil, review.ModeBulkNeutral, ""))
	e.compile()
	pr, err := e.prepare(1, ActionActivate)
	if err != nil {
		t.Fatal(err)
	}
	if pr.PolicyInfo.ListenPeerScopedNotEnforced != 1 || pr.PolicyInfo.NamedNotEnforced != 0 {
		t.Fatalf("%+v", pr.PolicyInfo)
	}
}

func TestF3PolicyInfoCountsNamedAndRecordOnly(t *testing.T) {
	e := newEnv(t)
	e.addCandidate(ownerNamed(), acc(tier.KindDB, "db:pg|select", tier.Safe, nil, review.ModeBulkSafe, ""))
	e.compile()
	pr, err := e.prepare(1, ActionActivate)
	if err != nil {
		t.Fatal(err)
	}
	i := pr.PolicyInfo
	if i.NamedNotEnforced != 1 || i.RecordOnly != 1 || i.EnforcedEntries != 0 || len(i.AllowedByKind) != 0 {
		t.Fatalf("%+v", i)
	}
}

func TestF4ListErrorIsTypedAndEntriesSayLogUnverifiable(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	raw, _ := os.ReadFile(logPath(e))
	writable(t, logPath(e))
	os.WriteFile(logPath(e), []byte(strings.Replace(string(raw), `"seq":1`, `"seq":7`, 1)), 0o600)
	l, err := e.store.List()
	if !errors.Is(err, ErrLogUnverifiable) {
		t.Fatalf("want ErrLogUnverifiable, got %v", err)
	}
	if len(l) != 1 || l[0].State != "log_unverifiable" || !strings.Contains(l[0].Error, "LOG UNVERIFIABLE") {
		t.Fatalf("%+v", l)
	}
	if _, err := e.store.Active(tUnit, tSHA); !errors.Is(err, ErrLogUnverifiable) {
		t.Fatalf("Active: %v", err)
	}
}

func TestF7WarningIsSurfacedAndNewerCorruptPolicyIsIgnoredForTheLiveOne(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := filepath.Join(e.candDir, tUnit, tSHA)
	cs, _ := review.ListCandidates(dir)
	c := mkCand(len(cs)+1, cs[len(cs)-1].Hash, stdItems()[:3]...)
	c.Signer = "mallory"
	c.Hash = c.ComputeHash()
	c.Sign(otherPriv)
	review.WriteCandidate(dir, c)
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	os.WriteFile(filepath.Join(vdir, "policy-v0003.json"), []byte("{"), 0o400)
	rep, err := e.store.Active(tUnit, tSHA)
	if err != nil || rep.Policy == nil || rep.Policy.PolicyVersion != 1 || len(rep.Warnings) == 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	// the live policy ITSELF being edited still fails closed
	f := filepath.Join(vdir, "policy-v0001.json")
	writable(t, f)
	raw, _ := os.ReadFile(f)
	os.WriteFile(f, []byte(strings.Replace(string(raw), `"port": 5432`, `"port": 5433`, 1)), 0o400)
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("an edited live policy verified")
	}
}

func TestF8ActiveIsCachedAndInvalidatedByAnyChange(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	if _, err := e.store.Active(tUnit, tSHA); err != nil {
		t.Fatal(err)
	}
	before := e.store.verifies.Load()
	for i := 0; i < 5; i++ {
		if _, err := e.store.Active(tUnit, tSHA); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.store.verifies.Load(); n != before {
		t.Fatalf("5 unchanged Active calls re-verified %d times", n-before)
	}
	// a change to the log invalidates
	mustAct(t, e, 2, ActionActivate)
	rep, err := e.store.Active(tUnit, tSHA)
	if err != nil || rep.Policy == nil || rep.Policy.PolicyVersion != 2 {
		t.Fatalf("stale cache after a new activation: %v %+v", err, rep)
	}
	// a change to a policy file invalidates (tamper must be seen at once)
	if _, err := e.store.Active(tUnit, tSHA); err != nil {
		t.Fatal(err)
	}
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	f := filepath.Join(vdir, "policy-v0002.json")
	writable(t, f)
	raw, _ := os.ReadFile(f)
	os.WriteFile(f, []byte(strings.Replace(string(raw), `"port": 5432`, `"port": 5433`, 1)), 0o400)
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("cache served a policy file that was edited")
	}
	// the TTL forces a periodic full re-verification
	writable(t, f)
	os.WriteFile(f, raw, 0o400)
	if _, err := e.store.Active(tUnit, tSHA); err != nil {
		t.Fatal(err)
	}
	old := activeCacheMaxAge
	activeCacheMaxAge = 0
	defer func() { activeCacheMaxAge = old }()
	b := e.store.verifies.Load()
	e.store.Active(tUnit, tSHA)
	if e.store.verifies.Load() == b {
		t.Fatal("max-age 0 did not force a re-verification")
	}
}

func TestF13TypedHeadWriteErrorAndSelfHeal(t *testing.T) {
	e := twoVersions(t)
	blocker := filepath.Join(e.store.LogDir(), logHeadFile+".tmp")
	os.Mkdir(blocker, 0o700)
	a, err := e.activate(1, ActionActivate, "head write will fail")
	if !errors.Is(err, ErrHeadWriteFailed) || a.Hash == "" {
		t.Fatalf("%v %+v", err, a)
	}
	// the activation IS live and the log still verifies (head lags: tolerated)
	e.now = e.now.Add(time.Minute)
	rep, err := e.store.Active(tUnit, tSHA)
	if err != nil || rep.State != "active" {
		t.Fatalf("recorded activation not live: %v %+v", err, rep)
	}
	// a retry says what it is, never silently re-activates
	if _, err := e.activate(1, ActionActivate, "retry"); err == nil {
		t.Fatal("retry of a recorded activation accepted")
	}
	// restart heals the head
	os.Remove(blocker)
	e.open()
	headRaw, _ := os.ReadFile(filepath.Join(e.store.LogDir(), logHeadFile))
	if !strings.Contains(string(headRaw), `"seq":1`) {
		t.Fatalf("head not healed at open: %s", headRaw)
	}
}

func TestG1SentinelIsCreatedAndOpenRefusesADeletedLog(t *testing.T) {
	e := newEnv(t)
	sp := filepath.Join(e.store.LogDir(), sentinelFile)
	st, err := os.Stat(sp)
	if err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("sentinel %v %v", err, st)
	}
	os.Remove(filepath.Join(e.store.LogDir(), logHeadFile))
	_, err = Open(Config{Dir: filepath.Join(e.dir, "policy"), CandidatesRoot: e.candDir, MachineID: tMach, Trusted: func() map[string]ed25519.PublicKey { return e.trusted }})
	if err == nil || !strings.Contains(err.Error(), "activation log deleted") {
		t.Fatalf("%v", err)
	}
}

func TestG2OfflineExpectHeadAndCount(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	rep, _ := e.store.Active(tUnit, tSHA)
	mustAct(t, e, 2, ActionActivate)
	vc := VerifyCtx{}
	vc.Pin = &LogPin{Seq: rep.LogSeq, Hash: rep.LogHead}
	if r, _ := VerifyLog(e.store.LogDir(), vc); !r.OK {
		t.Fatalf("a legitimate extension of the pin must verify: %s", r.Error)
	}
	vc.Pin = &LogPin{Seq: 5}
	if r, _ := VerifyLog(e.store.LogDir(), vc); r.OK {
		t.Fatal("count regression accepted")
	}
	vc.Pin = &LogPin{Hash: strings.Repeat("0", 64)}
	if r, _ := VerifyLog(e.store.LogDir(), vc); r.OK {
		t.Fatal("a head that is not part of the log accepted")
	}
}

func TestF6OfflineVerifierRequiresTheStoredGate(t *testing.T) {
	e := twoVersions(t)
	a := mustAct(t, e, 1, ActionActivate)
	ps, _ := e.store.Policies(tUnit, tSHA)
	vc := VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return e.pub }, GateDir: e.store.gatesDir(),
		PolicyHash: func(_, _ string, v int) (string, error) { return ps[v-1].Hash, nil }}
	if r, _ := VerifyLog(e.store.LogDir(), vc); !r.OK {
		t.Fatalf("%s", r.Error)
	}
	// replace the stored report by a well-formed but FAILING one with the same name
	g, _ := readGate(e.store.gatesDir(), a.GateReportHash)
	g.ZeroLoss = false
	f := gateFile(e.store.gatesDir(), a.GateReportHash)
	writable(t, f)
	b, _ := jsonMarshal(g)
	os.WriteFile(f, b, 0o400)
	r, _ := VerifyLog(e.store.LogDir(), vc)
	if r.OK || !strings.Contains(r.Error, "gate report") {
		t.Fatalf("a tampered stored gate report verified: %+v", r)
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
