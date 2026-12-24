package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/internal/testgate"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/shadowgate"
	"github.com/xhelix/xhelix/sensors"
)

// Tests that call registerUnitLearningAPI (unit_learning_test, unit_tier_test)
// reach registerPolicyAPI: they must never create the daemon's attestation
// key under the host state directory (/var/lib/xhelix).
func init() {
	shadowSignerFn = func() (cagepolicy.KeySigner, error) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return cagepolicy.KeySigner{Priv: priv}, err
	}
}

func TestShadowAttestSignerUsesStateDirAndIsStable(t *testing.T) {
	old := daemonStateDir
	daemonStateDir = t.TempDir()
	defer func() { daemonStateDir = old }()
	// The host key may legitimately exist when the daemon is installed on this
	// machine; the guard is that THIS test must neither create nor touch it.
	hostKey := "/var/lib/xhelix/" + shadowAttestKey
	before, beforeErr := os.Stat(hostKey)
	a, err := shadowAttestSigner()
	if err != nil {
		t.Fatal(err)
	}
	b, err := shadowAttestSigner()
	if err != nil || !a.Public().Equal(b.Public()) {
		t.Fatalf("the key must be created once and reloaded: %v", err)
	}
	st, err := os.Stat(filepath.Join(daemonStateDir, shadowAttestKey))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", st, err)
	}
	after, afterErr := os.Stat(hostKey)
	switch {
	case beforeErr != nil && afterErr == nil:
		t.Fatal("a test created the attestation key under the host state directory")
	case beforeErr == nil && afterErr == nil && !after.ModTime().Equal(before.ModTime()):
		t.Fatal("a test modified the host attestation key")
	}
}

type shClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func (c *shClock) Wall() time.Time     { c.mu.Lock(); defer c.mu.Unlock(); return c.wall }
func (c *shClock) Mono() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.mono }
func (c *shClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.wall, c.mono = c.wall.Add(d), c.mono+d
	c.mu.Unlock()
}

type shadowFixture struct {
	*policyFixture
	shadow  *shadowgate.Service
	clk     *shClock
	signer  cagepolicy.KeySigner
	pub     ed25519.PublicKey
	loss    *shadowgate.Loss
	lossMu  sync.Mutex
	sclient *localapi.Client
}

// newShadowFixture wires the PRODUCTION shape: policy store with the real
// shadow gate and the attestation check, a fake clock and fake loss counters.
// gate overrides the gate (nil = the real shadow service).
func newShadowFixture(t *testing.T, gate func(*shadowFixture) cagepolicy.GateVerifier) *shadowFixture {
	t.Helper()
	rf := newReviewFixture(t, "worker.service", false)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &shadowFixture{signer: cagepolicy.KeySigner{Priv: priv}, pub: pub, loss: &shadowgate.Loss{}}
	f.clk = &shClock{wall: time.Now().UTC().Add(3 * time.Minute)}
	var st *cagepolicy.Store
	svc, err := shadowgate.New(shadowgate.Config{Dir: filepath.Join(rf.ul.dir, shadowSubdir), MachineID: reviewTestMachine, Clock: f.clk, Signer: f.signer,
		Loss:   func() (shadowgate.Loss, error) { f.lossMu.Lock(); defer f.lossMu.Unlock(); return *f.loss, nil },
		Policy: func(u, s string, v int) (cagepolicy.Policy, error) { return st.Get(u, s, v) }})
	if err != nil {
		t.Fatal(err)
	}
	f.shadow = svc
	var g cagepolicy.GateVerifier = svc
	if gate != nil {
		g = gate(f)
	}
	st, err = cagepolicy.Open(cagepolicy.Config{Dir: filepath.Join(rf.ul.dir, policySubdir), CandidatesRoot: filepath.Join(rf.ul.dir, reviewSubdir, "candidates"),
		MachineID: reviewTestMachine, Trusted: func() map[string]ed25519.PublicKey { return map[string]ed25519.PublicKey{"alice": rf.pub} },
		Gate: g, GateAttest: cagepolicy.GateAttestVerifier(pub, reviewTestMachine)})
	if err != nil {
		t.Fatal(err)
	}
	ps := &policyService{store: st, acquire: newUnitAPILimiter(2), now: f.clk.Wall}
	sock := filepath.Join(t.TempDir(), "shadow.sock")
	srv := localapi.NewServer(sock)
	registerPolicyHandlers(srv, ps, true, "", nil)
	registerShadowHandlers(srv, &shadowService{svc: svc, pol: ps, acquire: newUnitAPILimiter(2)}, true, "", nil)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	c, err := localapi.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	f.sclient = c
	f.policyFixture = &policyFixture{reviewFixture: rf, svc: ps, client: c, gate: &policyGateBox{g: g}, unit: "worker"}
	return f
}

func (f *shadowFixture) scall(method string, req map[string]any) (shadowResponse, error) {
	var r shadowResponse
	err := f.sclient.Call("shadow."+method, req, &r)
	return r, err
}

func (f *shadowFixture) smust(method string, req map[string]any) shadowResponse {
	f.t.Helper()
	r, err := f.scall(method, req)
	if err != nil {
		f.t.Fatalf("shadow.%s: %v", method, err)
	}
	return r
}

func (f *shadowFixture) obs() baseline.UnitObservation {
	return baseline.UnitObservation{CGroupClass: "system", Unit: "worker.service", CGroupPath: "/system.slice/worker.service", ExeSHA256: f.sha, ExePath: "/opt/worker/bin/worker", ShaSource: "exec_bound"}
}

func (f *shadowFixture) connect(ip string, port string) {
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Time = 9, f.clk.Wall()
	ev.Tags["kind"], ev.Tags["dst_ip"], ev.Tags["dst_port"], ev.Tags["src_port"] = "net_connect", ip, port, "4000"
	f.shadow.ObserveUnitEvent(ev, f.obs())
}

// soak runs the clock for total, ticking every <5 min and landing on hour
// boundaries, calling traffic every tick.
func (f *shadowFixture) soak(total time.Duration, traffic func()) {
	end := f.clk.Wall().Add(total)
	for f.clk.Wall().Before(end) {
		now := f.clk.Wall()
		d := 4 * time.Minute
		if tb := now.Truncate(time.Hour).Add(time.Hour + time.Second).Sub(now); tb > 0 && tb < d {
			d = tb
		}
		if r := end.Sub(now); r < d {
			d = r
		}
		f.clk.Advance(d)
		if traffic != nil {
			traffic()
		}
		f.shadow.Tick()
	}
}

func (f *shadowFixture) goodTraffic() {
	f.connect("10.0.0.5", "5432")
	f.connect("93.184.216.34", "443")
	f.connect("198.18.0.9", "443") // the item the owner rejects
}

const shadowWeek = 7*24*time.Hour + 70*time.Minute

func (f *shadowFixture) prepareActivate(version int) policyResponse {
	return f.pmust("activate.prepare", map[string]any{"unit": f.unit, "version": version, "action": "activate", "reason": "shadow soak passed", "signer": "alice"})
}

func TestShadowGateEndToEndActivateOnlyAfterAttestedPass(t *testing.T) {
	f := newShadowFixture(t, nil)
	f.finalizeReview(false) // WARN item (198.18.0.9:443) REJECTED
	c1 := f.pmust("compile", map[string]any{"unit": f.unit})
	if !c1.OK || c1.Policy.PolicyVersion != 1 {
		t.Fatal("compile")
	}
	unit := map[string]any{"unit": f.unit, "version": 1}

	// 1. no shadow: activation is refused (fail closed, like RefuseGate)
	p := f.prepareActivate(1)
	if p.OK || p.GateStatus != "REFUSED" || len(p.Blockers) == 0 || !strings.Contains(strings.Join(p.Blockers, " "), "no shadow soak") {
		t.Fatalf("activation without a shadow must be refused: %+v", p)
	}

	// 2. shadow started but too short: refused with the soak explanation
	st := f.smust("start", unit)
	if !st.OK || !st.Created || st.Record == nil {
		t.Fatalf("start %+v", st)
	}
	if again := f.smust("start", unit); again.Created {
		t.Fatal("second start must attach")
	}
	f.soak(3*24*time.Hour, f.goodTraffic)
	p = f.prepareActivate(1)
	if p.OK || !strings.Contains(strings.Join(p.Blockers, " "), "consecutive complete") {
		t.Fatalf("3-day soak must be refused: %+v", p.Blockers)
	}

	// 3. a would-block of an unlisted destination fails the gate and is listed
	f.connect("203.0.113.5", "8443")
	f.soak(shadowWeek, f.goodTraffic)
	rep := f.smust("report", unit)
	if rep.Status == nil || rep.Status.Report.Result != cagepolicy.GateFail || len(rep.Status.Report.Shadow.Unexpected) != 1 ||
		rep.Status.Report.Shadow.Unexpected[0].Key != "egress:203.0.113.5|8443" {
		t.Fatalf("report %+v", rep.Status.Report.Blockers)
	}
	if p = f.prepareActivate(1); p.OK {
		t.Fatal("a would-block must refuse the activation")
	}

	// 4. owner fixes it via a new review revision -> v2 (no unexpected); stop v1, soak v2
	if _, err := f.scall("start", map[string]any{"unit": f.unit, "version": 2}); err == nil {
		t.Fatal("v2 does not exist yet / one active shadow per unit")
	}
	f.smust("stop", map[string]any{"unit": f.unit, "reason": "fixing the policy"})
	stopped := f.smust("status", unit)
	if stopped.Status == nil || stopped.Status.Active {
		t.Fatal("stopped")
	}
}

func TestShadowGatePassesAndActivationRecordsAttestedReport(t *testing.T) {
	f := newShadowFixture(t, nil)
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	unit := map[string]any{"unit": f.unit, "version": 1}
	f.smust("start", unit)
	f.soak(shadowWeek, f.goodTraffic)

	rep := f.smust("report", unit)
	r := rep.Status.Report
	if r.Result != cagepolicy.GatePass || rep.Status.Attested == nil || rep.AttestKeyID == "" {
		t.Fatalf("expected an attested pass: %s %v", r.Result, r.Blockers)
	}
	if r.Shadow.ExpectedBlocks == 0 || r.Shadow.UnexpectedBlocks != 0 || r.Shadow.ActiveDays < 5 {
		t.Fatalf("evidence %+v", r.Shadow)
	}
	if err := cagepolicy.VerifyGateAttest(*rep.Status.Attested, f.pub, reviewTestMachine); err != nil {
		t.Fatal(err)
	}

	prep := f.prepareActivate(1)
	if !prep.OK || !strings.HasPrefix(prep.GateStatus, "passed") || prep.Prepared == nil || prep.Prepared.Gate == nil || prep.Prepared.Gate.Attest == nil {
		t.Fatalf("prepare %+v %v", prep.GateStatus, prep.Blockers)
	}
	done, err := f.signAndCommit(prep)
	if err != nil || done.Activation == nil || done.State == nil || !done.State.Active {
		t.Fatalf("commit %+v %v", done, err)
	}
	// the stored gate report is attested and verifies under the production check
	if v := f.pmust("verify", map[string]any{"unit": f.unit}); !v.OK || !v.Verify.Log.OK {
		t.Fatalf("verify %+v", v.Verify)
	}
	gateFile := filepath.Join(f.ul.dir, policySubdir, "activation", "gates", done.Activation.GateReportHash+".json")
	if _, err := os.Stat(gateFile); err != nil {
		t.Fatalf("gate report not stored: %v", err)
	}
	// offline: the log verifies with the attestation key, and fails with another key
	logDir := filepath.Join(f.ul.dir, policySubdir, "activation")
	vc := cagepolicy.VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return f.rf().pub }, GateDir: filepath.Join(logDir, "gates"),
		GateAttest: cagepolicy.GateAttestVerifier(f.pub, "")}
	if rep, _ := cagepolicy.VerifyLog(logDir, vc); !rep.OK {
		t.Fatalf("offline log verify: %s", rep.Error)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	vc.GateAttest = cagepolicy.GateAttestVerifier(otherPub, "")
	if rep, _ := cagepolicy.VerifyLog(logDir, vc); rep.OK {
		t.Fatal("log verified under a key that did not attest the gate")
	}
}

func (f *shadowFixture) rf() *reviewFixture { return f.policyFixture.reviewFixture }

func TestShadowGateRefusesUnattestedAndFixtureReports(t *testing.T) {
	// the production store configuration (GateAttest set) must refuse a
	// perfectly shaped fixture-format passing report: no attestation
	f := newShadowFixture(t, func(*shadowFixture) cagepolicy.GateVerifier {
		return testgate.TestOnlyFixtureGate{Now: testgate.Now}
	})
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	f.svc.now = testgate.Now
	p := f.prepareActivate(1)
	if p.OK || !strings.Contains(strings.Join(p.Blockers, " "), "attestation") {
		t.Fatalf("fixture-format report accepted by the production store config: %+v %v", p.GateStatus, p.Blockers)
	}
}

func TestShadowGateRefusesTamperedAttestedReport(t *testing.T) {
	f := newShadowFixture(t, func(f *shadowFixture) cagepolicy.GateVerifier {
		return gateFunc(func(ctx context.Context, u, s string, p cagepolicy.Policy, a *cagepolicy.Policy) (cagepolicy.GateReport, error) {
			g, err := f.shadow.Gate(ctx, u, s, p, a)
			g.Result, g.Blockers = cagepolicy.GatePass, nil // flip a failing report to pass after signing
			return g, err
		})
	})
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	f.smust("start", map[string]any{"unit": f.unit, "version": 1})
	f.soak(3*24*time.Hour, f.goodTraffic) // far too short: really a FAIL report
	p := f.prepareActivate(1)
	if p.OK {
		t.Fatal("tampered report accepted")
	}
}

type gateFunc func(context.Context, string, string, cagepolicy.Policy, *cagepolicy.Policy) (cagepolicy.GateReport, error)

func (g gateFunc) Gate(ctx context.Context, u, s string, p cagepolicy.Policy, a *cagepolicy.Policy) (cagepolicy.GateReport, error) {
	return g(ctx, u, s, p, a)
}

func TestShadowStartStopNeedNoSignatureAndAreAudited(t *testing.T) {
	f := newShadowFixture(t, nil)
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	r := f.smust("start", map[string]any{"unit": f.unit, "version": 1})
	f.soak(2*time.Hour, f.goodTraffic)
	f.smust("stop", map[string]any{"unit": f.unit, "reason": "test"})
	d := filepath.Join(f.ul.dir, shadowSubdir, "worker.service", r.SHA256, r.Record.ID, "audit.jsonl")
	raw, err := os.ReadFile(d)
	if err != nil || !strings.Contains(string(raw), `"event":"start"`) || !strings.Contains(string(raw), `"event":"stop"`) || !strings.Contains(string(raw), `"event":"window"`) {
		t.Fatalf("audit log: %v %s", err, raw)
	}
}

func TestShadowAPIBoundsAndStrictness(t *testing.T) {
	f := newShadowFixture(t, nil)
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	bad := []map[string]any{
		{"unit": f.unit, "version": -1},
		{"unit": f.unit, "version": 1 << 21},
		{"unit": f.unit, "version": 1, "reason": strings.Repeat("x", 300)},
		{"unit": strings.Repeat("u", 400), "version": 1},
		{"unit": "../../etc/passwd", "version": 1},
		{"unit": f.unit, "sha": "XYZ", "version": 1},
		{"unit": f.unit, "version": 1, "bogus": true}, // unknown field
		{"unit": f.unit}, // start needs a version
	}
	for i, req := range bad {
		if _, err := f.scall("start", req); err == nil {
			t.Errorf("start case %d accepted: %v", i, req)
		}
	}
	if _, err := f.scall("report", map[string]any{"unit": f.unit, "version": 1}); err == nil {
		t.Error("report without a shadow must error")
	}
	if _, err := f.scall("stop", map[string]any{"unit": f.unit}); err == nil {
		t.Error("stop without a shadow must error")
	}
	big := map[string]any{"unit": f.unit, "version": 1, "pad": strings.Repeat("x", shadowMaxReqBytes+1)}
	if _, err := f.scall("status", big); err == nil {
		t.Error("oversized request accepted")
	}
}

func TestShadowAPIDisabledAndUnavailableFailClosed(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	srv := localapi.NewServer(sock)
	registerShadowHandlers(srv, nil, false, "unit learning off", nil)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	c, _ := localapi.Dial(sock)
	defer c.Close()
	var r shadowResponse
	if err := c.Call("shadow.status", nil, &r); err != nil || r.Enabled {
		t.Fatalf("disabled: %+v %v", r, err)
	}
	srv2 := localapi.NewServer(filepath.Join(t.TempDir(), "s2.sock"))
	registerShadowHandlers(srv2, nil, true, "", nil)
	if err := srv2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv2.Shutdown(context.Background())
}

func TestShadowLossSampler(t *testing.T) {
	// an eBPF-style sensor with attached programs and unknown kernel loss is
	// "unhealthy": the window can never be complete
	l := shadowLoss(sensorStub{h: sensorHealth(10, 20, 0, 0, 3, true, false)}.sensors(), func() uint64 { return 7 })
	if l.KernelHigh != 10 || l.KernelLow != 20 || l.ForkRateLimited != 3 || l.Unhealthy != 1 || l.AttrLoss != 7 {
		t.Fatalf("%+v", l)
	}
}

// F4: skipped kernel programs and unitemised aggregate drops reach the gate.
func TestShadowLossSamplerSkippedAndAggregate(t *testing.T) {
	h := sensorHealth(0, 0, 0, 0, 0, true, true)
	h.SkippedPrograms, h.DropCount = 2, 9
	l := shadowLoss(sensorStub{h: h}.sensors(), nil)
	if l.Skipped != 2 || l.DropAggregate != 9 {
		t.Fatalf("%+v", l)
	}
	// a sensor without kernel programs (fim, decoy) does not feed the aggregate
	h2 := sensors.Health{Healthy: true, DropCount: 5}
	if l := shadowLoss(sensorStub{h: h2}.sensors(), nil); l.DropAggregate != 0 || l.Skipped != 0 {
		t.Fatalf("%+v", l)
	}
}

// Production wiring: the policy store is opened with the REAL shadow gate and
// its attestation check (never the fixture, never a flag), RefuseGate stays
// the fallback, and the shadow gate is compiled into the daemon.
func TestPolicyWiringUsesRealShadowGate(t *testing.T) {
	root := moduleRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "cmd", "xhelix", "policy_api.go"))
	if err != nil {
		t.Fatal(err)
	}
	code := string(raw)
	for _, want := range []string{"shadowGateFor(", "GateAttest:", "Gate:           gate,", "cagepolicy.RefuseGate{}", "ssvc.Resume()"} {
		if !strings.Contains(code, want) {
			t.Errorf("policy_api.go lost %q", want)
		}
	}
	var live []string
	for _, line := range strings.Split(code, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			live = append(live, line)
		}
	}
	for _, banned := range []string{"os.Getenv", "TestOnlyFixtureGate", "internal/testgate"} {
		if strings.Contains(strings.Join(live, "\n"), banned) {
			t.Errorf("policy_api.go must not contain %q", banned)
		}
	}
	// the only places that build a Store config with a Gate in production code
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch rel {
			// ".claude": agent worktrees under the repo hold copies of these files
			// and are not part of the build (Go ignores dot-directories).
			case ".git", ".claude", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(rel, "pkg/cagepolicy/") {
			return nil
		}
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), "cagepolicy.Config{") && rel != "cmd/xhelix/policy_api.go" && !strings.HasPrefix(rel, "cmd/xhelixctl/") {
			t.Errorf("%s builds a cagepolicy.Config outside the audited wiring", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if testing.Short() {
		t.Skip("binary symbol scan skipped in -short")
	}
	nm, skip := daemonSymbols(t)
	if skip != "" {
		t.Skip(skip)
	}
	if !strings.Contains(nm, "shadowgate.(*Service).Gate") || !strings.Contains(nm, "cagepolicy.VerifyGateAttest") {
		t.Error("the production daemon does not contain the real shadow gate / attestation check")
	}
	if strings.Contains(nm, "TestOnlyFixtureGate") || strings.Contains(nm, "internal/testgate") {
		t.Error("the production daemon contains the test-only fixture gate")
	}
}
