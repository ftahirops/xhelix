package cagepolicy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

const (
	tUnit = "web.service"
	tSHA  = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
	tMach = "machine:0123456789abcdef0123456789abcdef"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// cItem describes one candidate item for the fixtures.
type cItem struct {
	kind    tier.Kind
	key     string
	t       tier.Tier
	ev      map[string]string
	act     review.Action
	mode    review.Mode
	reason  string
	owner   *review.OwnerSpec
	reasons []tier.Reason
}

func (c cItem) build() review.CandItem {
	it := review.Item{Kind: c.kind, Key: c.key, Tier: c.t, Rubric: "l3.v3", Reasons: c.reasons, Evidence: c.ev, FirstSeen: t0.AddDate(0, 0, -10), LastSeen: t0, Owner: c.owner}
	it.Finish()
	ci := review.CandItem{ID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Reasons: it.Reasons, Evidence: it.Evidence,
		FirstSeen: it.FirstSeen, LastSeen: it.LastSeen, Action: c.act, Mode: c.mode, Reason: c.reason, DecidedBy: "alice", DecidedAt: t0.Add(-time.Hour), DecisionSeq: 3, Owner: c.owner}
	switch c.act {
	case review.ActionAccept:
		ci.Disposition = "accepted"
	case review.ActionReject:
		ci.Disposition = "not_allowed"
	default:
		ci.Disposition = "deferred_not_allowed"
	}
	return ci
}

func acc(kind tier.Kind, key string, t tier.Tier, ev map[string]string, mode review.Mode, reason string, rs ...tier.Reason) cItem {
	return cItem{kind: kind, key: key, t: t, ev: ev, act: review.ActionAccept, mode: mode, reason: reason, reasons: rs}
}

func rej(kind tier.Kind, key string, t tier.Tier, ev map[string]string) cItem {
	return cItem{kind: kind, key: key, t: t, ev: ev, act: review.ActionReject, mode: review.ModeExplicit}
}

func def(kind tier.Kind, key string, t tier.Tier, ev map[string]string) cItem {
	return cItem{kind: kind, key: key, t: t, ev: ev, act: review.ActionDefer, mode: review.ModeExplicit}
}

// mkCand builds an UNSIGNED candidate (hash set) from item descriptions.
func mkCand(rev int, prev string, items ...cItem) review.Candidate {
	c := review.Candidate{Format: review.CandidateFormat, Version: review.FormatVersion, Unit: tUnit, SHA256: tSHA, Rubric: "l3.v3", Revision: rev, PreviousHash: prev,
		ReviewID: "rev0000000000001", MachineID: tMach, CreatedAt: t0.Add(-2 * time.Hour), PreparedAt: t0.Add(time.Duration(rev) * time.Minute), SignWindows: int64(review.FinalizeWindow / time.Second),
		Readiness:    review.Readiness{Ready: true, LearningStarted: t0.AddDate(0, 0, -10), LastSeen: t0, DaysElapsed: 10, ActiveDays: 8, ObservedDays: 9, CompleteWindows: 150},
		StartDossier: strings.Repeat("a", 64), FinalDossier: strings.Repeat("b", 64), ItemLog: review.LogHead{OK: true, LastSeq: 42, Hash: strings.Repeat("c", 64)},
		DecisionLogHead: review.LogHead{OK: true, LastSeq: 9, Hash: strings.Repeat("d", 64)}, AllowDeferred: true, Signer: "alice", Counts: map[string]int{},
		Accepted: []review.CandItem{}, Rejected: []review.CandItem{}, Deferred: []review.CandItem{}, OwnerAdded: []review.CandItem{}}
	for _, d := range items {
		ci := d.build()
		switch {
		case d.act == review.ActionAccept && d.owner != nil:
			c.OwnerAdded = append(c.OwnerAdded, ci)
		case d.act == review.ActionAccept:
			c.Accepted = append(c.Accepted, ci)
		case d.act == review.ActionReject:
			c.Rejected = append(c.Rejected, ci)
		default:
			c.Deferred = append(c.Deferred, ci)
		}
		c.Counts[ci.Disposition]++
		c.Counts[ci.Tier.String()+":"+ci.Disposition]++
	}
	c.Counts["total"] = len(items)
	c.Counts["owner_added"] = len(c.OwnerAdded)
	c.Hash = c.ComputeHash()
	return c
}

// stdItems is a representative review outcome.
func stdItems() []cItem {
	return []cItem{
		acc(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432", "proto": "tcp", "names": "db.internal"}, review.ModeBulkSafe, ""),
		acc(tier.KindEgress, "egress:93.184.216.34|443", tier.Neutral, map[string]string{"dest": "93.184.216.34:443", "proto": "tcp", "names": "example.com,www.example.com", "snis": "example.com"}, review.ModeBulkNeutral, ""),
		acc(tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "proto": "tcp"}, review.ModeExplicit, "vendor sync, ticket OPS-1",
			tier.Reason{Signal: "tls_no_sni", Value: "3", Effect: tier.EffectWarn}),
		acc(tier.KindInbound, "listen:tcp:8080", tier.Safe, map[string]string{"binds": "9"}, review.ModeBulkSafe, ""),
		acc(tier.KindInbound, "inbound:tcp:8080|lan|day", tier.Neutral, map[string]string{"accepts": "5"}, review.ModeExplicit, ""),
		acc(tier.KindExec, "exec:"+strings.Repeat("ee", 32)+"|/usr/bin/convert", tier.Safe, map[string]string{"count": "4"}, review.ModeBulkSafe, ""),
		acc(tier.KindFile, "file_class:write:webroot", tier.Neutral, map[string]string{"opens": "7"}, review.ModeBulkNeutral, ""),
		acc(tier.KindFile, "file:/etc/ssl/private/site.key", tier.Warn, map[string]string{"class": "tls_key", "reads": "3", "writes": "0"}, review.ModeExplicit, "web server loads its key"),
		acc(tier.KindDB, "db:pg|select", tier.Safe, map[string]string{"count": "99"}, review.ModeBulkSafe, ""),
		acc(tier.KindEgress, "egress:198.51.100.4|9000", tier.Neutral, map[string]string{"dest": "198.51.100.4:9000"}, review.ModeBulkNeutral, ""), // no proto: unmapped
		rej(tier.KindEgress, "egress:192.0.2.77|443", tier.Warn, map[string]string{"dest": "192.0.2.77:443", "proto": "tcp"}),
		def(tier.KindExec, "exec:"+strings.Repeat("ff", 32)+"|/tmp/x", tier.Warn, map[string]string{"count": "1"}),
	}
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// gateBox lets a test swap the gate behind a Store.
type gateBox struct{ g GateVerifier }

func (b *gateBox) Gate(ctx context.Context, unit, sha string, p Policy, a *Policy) (GateReport, error) {
	return b.g.Gate(ctx, unit, sha, p, a)
}

type env struct {
	t       *testing.T
	dir     string
	candDir string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	trusted map[string]ed25519.PublicKey
	gate    *gateBox
	store   *Store
	now     time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pub, priv := keypair(t)
	e := &env{t: t, dir: t.TempDir(), candDir: t.TempDir(), pub: pub, priv: priv, trusted: map[string]ed25519.PublicKey{"alice": pub}, now: t0.Add(10*24*time.Hour + time.Hour)}
	e.gate = &gateBox{g: TestOnlyFixtureGate{Now: func() time.Time { return e.now }}}
	e.open()
	return e
}

func (e *env) open() {
	e.t.Helper()
	s, err := Open(Config{Dir: filepath.Join(e.dir, "policy"), CandidatesRoot: e.candDir, MachineID: tMach, Trusted: func() map[string]ed25519.PublicKey { return e.trusted }, Gate: e.gate})
	if err != nil {
		e.t.Fatal(err)
	}
	e.store = s
}

// addCandidate signs and stores candidate revision rev built from items.
func (e *env) addCandidate(items ...cItem) review.Candidate {
	e.t.Helper()
	dir := filepath.Join(e.candDir, tUnit, tSHA)
	cs, _ := review.ListCandidates(dir)
	rev, prev := 1, ""
	if n := len(cs); n > 0 {
		rev, prev = cs[n-1].Revision+1, cs[n-1].Hash
	}
	c := mkCand(rev, prev, items...)
	if err := c.Sign(e.priv); err != nil {
		e.t.Fatal(err)
	}
	if err := c.ValidateContent(); err != nil {
		e.t.Fatalf("fixture candidate invalid: %v", err)
	}
	if _, err := review.WriteCandidate(dir, c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) compile() Policy {
	e.t.Helper()
	p, _, err := e.store.Compile(tUnit, tSHA)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// activate runs prepare -> sign -> commit.
func (e *env) activate(version int, action Action, reason string) (Activation, error) {
	e.t.Helper()
	pr, err := e.store.Prepare(context.Background(), PrepareReq{Unit: tUnit, SHA: tSHA, Version: version, Action: action, Reason: reason, Signer: "alice"}, e.now)
	if err != nil {
		return Activation{}, err
	}
	a := pr.Activation
	if err := a.Sign(e.priv); err != nil {
		e.t.Fatal(err)
	}
	got, _, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	return got, err
}

func mustAct(t *testing.T, e *env, version int, action Action) Activation {
	t.Helper()
	a, err := e.activate(version, action, "test activation reason")
	if err != nil {
		t.Fatalf("%s v%d: %v", action, version, err)
	}
	e.now = e.now.Add(time.Minute)
	return a
}

func mustFail(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want error containing %q, got %v", want, err)
	}
}

func writable(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
