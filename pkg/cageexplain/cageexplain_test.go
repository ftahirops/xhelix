package cageexplain

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

type fakeProcs map[string][]Proc

func (f fakeProcs) Processes(slice string) ([]Proc, error) {
	p, ok := f[slice]
	if !ok {
		return nil, errors.New("slice not readable")
	}
	return p, nil
}

func mustReg(t *testing.T, names ...string) *cageworkload.Registry {
	t.Helper()
	var l []cageworkload.Workload
	for _, n := range names {
		l = append(l, cageworkload.Workload{Name: n, Kind: cageworkload.KindSystemd, Unit: n + ".service"})
	}
	r, err := cageworkload.New(l)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func fpmWorkers(n int) []Proc {
	ps := []Proc{{PID: 1, UID: 0, Exe: "/usr/sbin/php-fpm8.2", Argv: []string{"php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"}, Cwd: "/"}}
	for i := 0; i < n; i++ {
		ps = append(ps, Proc{PID: 10 + i, UID: 1000 + i, Exe: "/usr/sbin/php-fpm8.2", Argv: []string{fmt.Sprintf("php-fpm: pool site%d", i)}, Cwd: "/"})
	}
	return ps
}

// One shared php-fpm pool slice with several pools is ONE boundary, flagged
// shared; two distinct workload slices are TWO independent boundaries.
func TestBoundarySharedPoolVersusTwoSlices(t *testing.T) {
	reg := mustReg(t, "shared", "alpha", "beta")
	procs := fakeProcs{
		reg.All()[2].SlicePath(): fpmWorkers(10), // shared
		reg.All()[0].SlicePath(): {{PID: 5, UID: 1, Exe: "/usr/bin/alpha", Argv: []string{"/usr/bin/alpha", "--serve"}, Cwd: "/opt/alpha"}},
		reg.All()[1].SlicePath(): {{PID: 6, UID: 2, Exe: "/usr/bin/beta", Argv: []string{"/usr/bin/beta"}, Cwd: "/opt/beta"}},
	}
	bs := Boundaries(reg, "", procs, nil)
	if len(bs) != 3 {
		t.Fatalf("want 3 boundaries, got %d", len(bs))
	}
	by := map[string]Boundary{}
	for _, b := range bs {
		by[b.Workload] = b
	}
	if by["shared"].Verdict != VerdictShared || by["shared"].Rule != "R2" {
		t.Fatalf("shared pool: %+v", by["shared"])
	}
	if got := len(by["shared"].Tenants); got != 10 {
		t.Fatalf("want 10 pool tenants, got %d", got)
	}
	for _, n := range []string{"alpha", "beta"} {
		if by[n].Verdict != VerdictSingle {
			t.Fatalf("%s should be a single verified application: %+v", n, by[n])
		}
	}
	if by["alpha"].Slice == by["beta"].Slice {
		t.Fatal("two workloads must have two slices")
	}
	if len(by["alpha"].Tenants) != 1 || by["alpha"].Tenants[0].Key != "/opt/alpha" {
		t.Fatalf("alpha tenant: %+v", by["alpha"].Tenants)
	}
	// filtering by name returns exactly one boundary
	if one := Boundaries(reg, "beta", procs, nil); len(one) != 1 || one[0].Workload != "beta" {
		t.Fatalf("filter: %+v", one)
	}
}

// ten WordPress sites in ONE php-fpm pool: process argv shows one pool, only
// the learned file paths show the sites.
func TestBoundarySharedPoolFromLearnedPaths(t *testing.T) {
	w := cageworkload.Workload{Name: "wp", Kind: cageworkload.KindSystemd, Unit: "php-fpm.service"}
	var files []string
	for i := 0; i < 10; i++ {
		files = append(files, fmt.Sprintf("/var/www/customer%d/wp-config.php", i))
	}
	b := AssessBoundary(Input{Workload: w,
		Procs:    []Proc{{PID: 1, Exe: "/usr/sbin/php-fpm8.2", Argv: []string{"php-fpm: pool www"}, Cwd: "/"}},
		Profiles: []Profile{{SHA256: strings.Repeat("a", 64), ExePaths: []string{"/usr/sbin/php-fpm8.2"}, FilePaths: files}}})
	if b.Verdict != VerdictShared {
		t.Fatalf("got %v %+v", b.Verdict, b)
	}
	if len(b.Tenants) != 11 { // 10 application roots + the one pool name
		t.Fatalf("tenants %d, want 10 roots + 1 pool", len(b.Tenants))
	}
	if b.Executable[0].Source != "live+dossier" || len(b.Executable[0].SHA256) != 1 {
		t.Fatalf("executables: %+v", b.Executable)
	}
}

func TestBoundaryUnknownCases(t *testing.T) {
	w := cageworkload.Workload{Name: "x", Kind: cageworkload.KindSystemd, Unit: "x.service"}
	// R1: nothing readable
	b := AssessBoundary(Input{Workload: w, ProcsErr: "permission denied", DossierErr: "daemon down"})
	if b.Verdict != VerdictUnknown || b.Rule != "R1" {
		t.Fatalf("R1: %+v", b)
	}
	if !strings.Contains(strings.Join(b.Reasons, "|"), "permission denied") {
		t.Fatalf("reason must carry the cause: %v", b.Reasons)
	}
	// R3: multi-tenant runtime, one pool, no learned roots: absence is not isolation
	b = AssessBoundary(Input{Workload: w, Procs: []Proc{{PID: 1, Exe: "/usr/sbin/php-fpm8.2", Argv: []string{"php-fpm: pool www"}}}})
	if b.Verdict != VerdictUnknown || b.Rule != "R3" {
		t.Fatalf("R3: %+v", b)
	}
	// R5: empty slice
	b = AssessBoundary(Input{Workload: w, Procs: []Proc{}})
	if b.Verdict != VerdictUnknown || b.Rule != "R5" {
		t.Fatalf("R5: %+v", b)
	}
	// unreadable slice via Boundaries: an error is never an empty list
	bs := Boundaries(mustReg(t, "gone"), "", fakeProcs{}, nil)
	if bs[0].Verdict != VerdictUnknown {
		t.Fatalf("unreadable slice: %+v", bs[0])
	}
	// no sources at all
	if bs = Boundaries(mustReg(t, "none"), "", nil, nil); bs[0].Verdict != VerdictUnknown {
		t.Fatalf("no source: %+v", bs[0])
	}
}

func TestBoundaryBoundsAndSanitising(t *testing.T) {
	w := cageworkload.Workload{Name: "big", Kind: cageworkload.KindSystemd, Unit: "big.service"}
	var ps []Proc
	for i := 0; i < MaxTenants+30; i++ {
		ps = append(ps, Proc{PID: i + 1, Exe: fmt.Sprintf("/usr/bin/app%d", i), Argv: []string{fmt.Sprintf("--chdir=/srv/site%d", i)}})
	}
	b := AssessBoundary(Input{Workload: w, Procs: ps})
	if b.Verdict != VerdictShared {
		t.Fatalf("verdict must use ALL tenants even when listing is capped: %v", b.Verdict)
	}
	if len(b.Tenants) != MaxTenants || len(b.Executable) != MaxExecutables || len(b.Truncated) < 2 {
		t.Fatalf("not bounded: tenants=%d exes=%d trunc=%v", len(b.Tenants), len(b.Executable), b.Truncated)
	}
	b = AssessBoundary(Input{Workload: w, Procs: []Proc{{PID: 1, Exe: "/usr/bin/a\nFORGED", Argv: []string{"x"}}}})
	if strings.ContainsAny(b.Executable[0].Path, "\n") {
		t.Fatalf("control char survived: %q", b.Executable[0].Path)
	}
}

func TestCgroupProcsReadsFixtureAndFailsClosed(t *testing.T) {
	root := t.TempDir()
	cg := filepath.Join(root, "cg", "xhelix.slice", "xhelix-app.slice", "app.service")
	pr := filepath.Join(root, "proc")
	for _, d := range []string{cg, filepath.Join(pr, "42")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w(filepath.Join(root, "cg", "xhelix.slice", "xhelix-app.slice", "cgroup.procs"), "")
	w(filepath.Join(cg, "cgroup.procs"), "42\n")
	w(filepath.Join(pr, "42", "cmdline"), "php-fpm: pool a\x00")
	w(filepath.Join(pr, "42", "status"), "Name:\tphp-fpm\nUid:\t1001\t1001\t1001\t1001\n")
	src := CgroupProcs{CgroupRoot: filepath.Join(root, "cg"), ProcRoot: pr}
	ps, err := src.Processes("/xhelix.slice/xhelix-app.slice")
	if err != nil || len(ps) != 1 || ps[0].UID != 1001 || ps[0].Argv[0] != "php-fpm: pool a" {
		t.Fatalf("got %+v %v", ps, err)
	}
	// a pid whose /proc entry is unreadable but present -> error, not a partial list
	w(filepath.Join(cg, "cgroup.procs"), "42\n43\n")
	if err := os.MkdirAll(filepath.Join(pr, "43"), 0o755); err != nil { // no cmdline file but dir exists => ENOENT => treated as exited
		t.Fatal(err)
	}
	if ps, err = src.Processes("/xhelix.slice/xhelix-app.slice"); err != nil || len(ps) != 1 {
		t.Fatalf("exited pid must be skipped: %+v %v", ps, err)
	}
	if _, err = src.Processes("/xhelix.slice/xhelix-missing.slice"); err == nil {
		t.Fatal("a missing slice must be an error, not an empty list")
	}
}

// ------------------------------------------------------------ explain

const exeSHA = "1111111111111111111111111111111111111111111111111111111111111111"

func basis(key string, owner bool) []cagepolicy.Basis {
	return []cagepolicy.Basis{{ItemID: review.ItemID(tier.KindEgress, key), Key: key, Tier: tier.Safe, Mode: review.ModeExplicit, DecidedBy: "owner:alice", Reason: "billing api", OwnerAdded: owner, EvidenceHash: "eh"}}
}

func fixture() ExplainInput {
	w := cageworkload.Workload{Name: "shop", Kind: cageworkload.KindSystemd, Unit: "shop.service"}
	p := cagepolicy.Policy{PolicyVersion: 3, Hash: "polhash", SHA256: exeSHA, Unit: "workload:shop",
		Egress: []cagepolicy.EgressAllow{
			{IP: "192.0.2.10", Port: 443, Proto: "tcp", Names: []string{"payments.example"}, SNIs: []string{"pay.example"}, Basis: basis("egress:192.0.2.10:443", false)},
			{IP: "192.0.2.11", Port: 53, Proto: "udp", Basis: basis("egress:192.0.2.11:53", true)},
			{IP: "192.0.2.12", Port: 25, Proto: "tcp", Basis: basis("egress:192.0.2.12:25", false)}, // no observation anywhere
		},
		EgressNamed: []cagepolicy.NamedAllow{{Name: "api.example", Port: 443, Proto: "tcp", Basis: basis("egress_named:api.example:443", true)}},
		Listen:      []cagepolicy.ListenAllow{{Proto: "tcp", Port: 8080, Basis: basis("listen:tcp:8080", false)}},
		Exec:        []cagepolicy.ExecAllow{{Path: "/usr/bin/convert", SHA256: exeSHA, Basis: basis("exec:"+exeSHA+"|/usr/bin/convert", false)}},
		NotAllowed:  []cagepolicy.Denied{{ItemID: "x1", Kind: tier.KindEgress, Key: "egress:198.51.100.9:22", Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "owner:alice"}},
		Source:      cagepolicy.Source{Revision: 2, CandidateHash: "candhash"},
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	frozen := map[string]ItemEvidence{
		"egress:192.0.2.10:443":                {Key: "egress:192.0.2.10:443", Evidence: map[string]string{"connects": "812", "proto": "tcp", "windows": "120"}, FirstSeen: t0, LastSeen: t0.Add(150 * time.Hour), DecidedAt: t0.Add(200 * time.Hour), Source: "review candidate"},
		"listen:tcp:8080":                      {Key: "listen:tcp:8080", Evidence: map[string]string{"binds": "4"}, Source: "review candidate"},
		"exec:" + exeSHA + "|/usr/bin/convert": {Key: "exec:" + exeSHA + "|/usr/bin/convert", Evidence: map[string]string{"count": "9", "parents": "php-fpm"}, Source: "review candidate"},
	}
	live := map[string]ItemEvidence{
		"egress:192.0.2.11:53": {Key: "egress:192.0.2.11:53", Evidence: map[string]string{"connects": "5"}, Source: "live learned items"},
	}
	return ExplainInput{Workload: w, Policy: p, Status: "active", Frozen: frozen, Live: live, ExePaths: []string{"/usr/bin/shop"}}
}

func find(t *testing.T, ex Explanation, class, sub string) Permission {
	t.Helper()
	for _, p := range ex.Permissions {
		if p.Class == class && strings.Contains(p.Summary, sub) {
			return p
		}
	}
	t.Fatalf("no %s permission containing %q in %+v", class, sub, ex.Permissions)
	return Permission{}
}

func TestExplainProvenanceEveryClass(t *testing.T) {
	ex := Explain(fixture())
	if ex.Total != 7 || ex.Shown != 7 || ex.Truncated != "" {
		t.Fatalf("counts: %+v", ex)
	}
	// egress with frozen evidence, review decision and times
	e := find(t, ex, "egress", "192.0.2.10:443/tcp")
	if !e.Observation.Present || e.Observation.Source != "review candidate" || e.Observation.Evidence["connects"] != "812" || e.Observation.FirstSeen.IsZero() {
		t.Fatalf("egress observation: %+v", e.Observation)
	}
	if len(e.Decisions) != 1 || e.Decisions[0].DecidedBy != "owner:alice" || e.Decisions[0].DecidedAt.IsZero() || e.Decisions[0].Reason != "billing api" {
		t.Fatalf("egress decisions: %+v", e.Decisions)
	}
	if !strings.Contains(e.Responsible, short(exeSHA)) || !strings.Contains(e.Responsible, "/usr/bin/shop") || !strings.Contains(e.Responsible, "does not record which process") {
		t.Fatalf("responsible: %q", e.Responsible)
	}
	if len(e.Names) != 1 || len(e.SNIs) != 1 {
		t.Fatal("names/SNIs are shown as annotations")
	}
	// live-only evidence is labelled as such, decision time unknown
	l := find(t, ex, "egress", "192.0.2.11:53/udp")
	if l.Observation.Source != "live learned items" || !l.Decisions[0].DecidedAt.IsZero() || !l.Decisions[0].OwnerAdded {
		t.Fatalf("live/owner-added: %+v", l)
	}
	// missing evidence is SHOWN, not hidden
	m := find(t, ex, "egress", "192.0.2.12:25/tcp")
	if m.Observation.Present || !strings.HasPrefix(m.Observation.Note, "no observation") {
		t.Fatalf("missing evidence must say so: %+v", m.Observation)
	}
	// named egress owner-added with no observation
	n := find(t, ex, "egress_named", "api.example:443/tcp")
	if n.Observation.Present || !strings.Contains(n.Observation.Note, "owner-added") {
		t.Fatalf("named: %+v", n.Observation)
	}
	// listen
	if ls := find(t, ex, "listen", "tcp/8080"); ls.Observation.Evidence["binds"] != "4" {
		t.Fatalf("listen: %+v", ls)
	}
	// exec carries the parent comm
	x := find(t, ex, "exec", "/usr/bin/convert")
	if !strings.Contains(x.Responsible, "parent comm(s) seen: php-fpm") || x.Observation.Evidence["count"] != "9" {
		t.Fatalf("exec: %+v", x)
	}
	// denied item listed, with marker, never as allowed
	d := find(t, ex, "egress", "198.51.100.9:22")
	if d.Disposition != DispDenied || d.Decisions[0].Marker != cagepolicy.MarkerExplicitDeny {
		t.Fatalf("denied: %+v", d)
	}
}

func TestExplainWithoutAnyEvidenceSaysSo(t *testing.T) {
	in := fixture()
	in.Frozen, in.Live = nil, nil
	ex := Explain(in)
	for _, p := range ex.Permissions {
		if p.Observation.Present || !strings.HasPrefix(p.Observation.Note, "no observation") {
			t.Fatalf("%s must read 'no observation': %+v", p.Summary, p.Observation)
		}
	}
	if len(ex.Notes) < 2 || ex.EvidenceFrozen {
		t.Fatalf("notes: %v", ex.Notes)
	}
}

func TestExplainTruncationIsVisible(t *testing.T) {
	in := fixture()
	for i := 0; i < 500; i++ {
		in.Policy.Egress = append(in.Policy.Egress, cagepolicy.EgressAllow{IP: fmt.Sprintf("10.%d.%d.1", i/200, i%200), Port: 443, Proto: "tcp", Basis: basis(fmt.Sprintf("egress:k%d", i), false)})
	}
	in.Limit = 50
	ex := Explain(in)
	if ex.Shown != 50 || len(ex.Permissions) != 50 || ex.Total != 507 || ex.TruncatedRows != 457 || !strings.Contains(ex.Truncated, "TRUNCATED") || !strings.Contains(ex.Truncated, "457") {
		t.Fatalf("truncation: shown=%d total=%d trunc=%q", ex.Shown, ex.Total, ex.Truncated)
	}
	// default cap applies and a cap above the maximum is clamped
	in.Limit = 0
	if ex = Explain(in); ex.Shown != DefaultRowLimit {
		t.Fatalf("default limit: %d", ex.Shown)
	}
	in.Limit = 1 << 30
	if ex = Explain(in); ex.Shown > MaxRowLimit {
		t.Fatalf("limit not clamped: %d", ex.Shown)
	}
	// a decision lookup is not hidden by truncation
	in.Limit = 1
	a, err := Decide(in, "10.2.99.1:443/tcp", nil)
	if err != nil || !a.Justified || a.Dependency == nil {
		t.Fatalf("decide beyond the cap: %+v %v", a, err)
	}
}

type fakeEff struct {
	gen uint64
	ent []EffectiveEntry
	at  time.Time
	ok  bool
}

func (f fakeEff) EffectiveSet(string) (uint64, []EffectiveEntry, time.Time, bool) {
	return f.gen, f.ent, f.at, f.ok
}

func TestDecideThreeQuestions(t *testing.T) {
	in := fixture()
	stat := StaticEffective{Lookup: func(w string) (uint64, cagepolicy.Policy, bool) {
		if w != "shop" {
			return 0, cagepolicy.Policy{}, false
		}
		return 311, in.Policy, true
	}}
	a, err := Decide(in, "192.0.2.10:443/tcp", stat)
	if err != nil {
		t.Fatal(err)
	}
	if a.Owner != "shop" || a.OwnerExe != exeSHA || !a.Justified || a.Dependency == nil || a.Dependency.Summary != "192.0.2.10:443/tcp" {
		t.Fatalf("who/what: %+v", a)
	}
	if !strings.Contains(a.Transport, "TCP port 443 to exactly 192.0.2.10") || a.PolicyVersion != 3 || a.PolicyHash != "polhash" || a.PolicyStatus != "active" {
		t.Fatalf("transport/policy: %+v", a)
	}
	if a.Effective.Label != "ADVISORY" || !a.Effective.InSet || a.Effective.Generation != 311 || !a.Effective.VerifiedAt.IsZero() {
		t.Fatalf("static effective set must be ADVISORY: %+v", a.Effective)
	}
	if !strings.Contains(a.Verdict, "advisory") {
		t.Fatalf("an advisory view must never read as a verified allow: %q", a.Verdict)
	}
	// same IP and port, other protocol: NOT justified (transport is exact)
	a, _ = Decide(in, "192.0.2.10:443/udp", stat)
	if a.Justified || !strings.Contains(a.Verdict, "default deny") {
		t.Fatalf("udp must not ride on the tcp entry: %+v", a)
	}
	// a hostname annotation never matches
	if a, _ = Decide(in, "192.0.2.77:443/tcp", stat); a.Justified {
		t.Fatal("unlisted address justified")
	}
	// a verified plug-in view changes the label and the verdict
	a, _ = Decide(in, "192.0.2.10:443/tcp", fakeEff{gen: 9, ent: []EffectiveEntry{{IP: "192.0.2.10", Port: 443, Proto: "tcp", Source: "policy entry"}}, at: time.Now(), ok: true})
	if a.Effective.Label != "VERIFIED" || !strings.HasPrefix(a.Verdict, "allowed: justified") {
		t.Fatalf("verified: %+v", a)
	}
	// effective set holds the tuple but no static entry justifies it (DNS-derived)
	a, _ = Decide(in, "203.0.113.5:443/tcp", fakeEff{ent: []EffectiveEntry{{IP: "203.0.113.5", Port: 443, Proto: "tcp", Source: "name:api.example"}}, at: time.Now(), ok: true})
	if a.Justified || !a.Effective.InSet || !strings.Contains(a.Verdict, "NOT justified") || a.Effective.Matches[0].Source != "name:api.example" {
		t.Fatalf("name-derived: %+v", a)
	}
	// no effective source / not ok
	if a, _ = Decide(in, "192.0.2.10:443/tcp", nil); a.Effective.Label != "UNAVAILABLE" {
		t.Fatalf("nil source: %+v", a.Effective)
	}
	if a, _ = Decide(in, "192.0.2.10:443/tcp", fakeEff{}); a.Effective.Label != "UNAVAILABLE" || a.Effective.Available {
		t.Fatalf("not ok: %+v", a.Effective)
	}
	if _, err = Decide(in, "garbage", nil); err == nil {
		t.Fatal("bad tuple must error")
	}
	if _, _, _, err = ParseTuple("[::ffff:192.0.2.10]:443/TCP"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = ParseTuple("192.0.2.10:443/icmp"); err == nil {
		t.Fatal("protocol must be tcp or udp")
	}
}

func TestFromCandidateIndexesEveryDisposition(t *testing.T) {
	c := review.Candidate{
		Accepted:   []review.CandItem{{Key: "a", Evidence: map[string]string{"connects": "1"}}},
		Rejected:   []review.CandItem{{Key: "r"}},
		Deferred:   []review.CandItem{{Key: "d"}},
		OwnerAdded: []review.CandItem{{Key: "o"}},
	}
	m := FromCandidate(c)
	if len(m) != 4 || m["a"].Source != "review candidate" || m["a"].Evidence["connects"] != "1" {
		t.Fatalf("%+v", m)
	}
}
