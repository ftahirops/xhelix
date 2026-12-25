package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// Gate-condition table of the REAL chain (real review store, real policy
// store, real shadow service, real Ed25519 attestation and operator keys, an
// injected fake clock). Every case defeats exactly ONE condition and asserts
// that the activation does not happen and the reason is named; each is paired
// with the positive control (TestChainGateControlActivates) so a refusal
// cannot come from an unrelated defect of the fixture.
//
//	condition                                  where enforced
//	no shadow soak exists                      shadowgate.Service.Gate (ErrNoShadow)
//	< 168 consecutive complete hourly windows  shadowgate.ComputeReport (run)
//	telemetry loss restarts the soak           shadowgate ClassifyWindow / ComputeReport
//	< 5 active days (>= 50 events/day)         shadowgate.ComputeReport (ActiveDays)
//	unexpected would-block                     shadowgate.ComputeReport (Unexpected)
//	attestation by another key / unattested    cagepolicy.VerifyGateAttest via Store.runGate
//	operator signature wrong / signer unknown  cagepolicy.Store.Commit / Prepare
//	written reason missing                     cagepolicy.ValidateReason
//	signature window (15 min) expired          cagepolicy.Store.Commit
//	version monotonic (no re-activate/older)   cagepolicy.Store.decide
//	tamper after activation                    cagepolicy.Store.Verify / VerifyLog
func TestChainGateNoShadowSoakRefuses(t *testing.T) {
	f := newShadowFixture(t, nil)
	f.finalizeReview(false)
	f.pmust("compile", map[string]any{"unit": f.unit})
	p := f.prepareActivate(1)
	if p.OK || p.GateStatus != "REFUSED" || !strings.Contains(blockersOf(p), "no shadow soak") {
		t.Fatalf("%+v %v", p.GateStatus, p.Blockers)
	}
}

func chainReadyFixture(t *testing.T) *shadowFixture {
	t.Helper()
	f := newShadowFixture(t, nil)
	f.finalizeReview(false) // the WARN item is REJECTED by the owner
	if c := f.pmust("compile", map[string]any{"unit": f.unit}); !c.OK || c.Policy.PolicyVersion != 1 {
		t.Fatal("compile")
	}
	f.smust("start", map[string]any{"unit": f.unit, "version": 1})
	return f
}

func blockersOf(p policyResponse) string { return strings.Join(p.Blockers, " | ") }

func TestChainGateControlActivates(t *testing.T) {
	f := chainReadyFixture(t)
	f.soak(shadowWeek, f.goodTraffic)
	prep := f.prepareActivate(1)
	if !prep.OK {
		t.Fatalf("control must activate: %v", prep.Blockers)
	}
	done, err := f.signAndCommit(prep)
	if err != nil || done.State == nil || !done.State.Active {
		t.Fatalf("commit %v %+v", err, done)
	}
	if a := f.pmust("active", map[string]any{"unit": f.unit}); a.Active == nil || a.Active.State != "active" || a.Active.Policy == nil || a.Active.Policy.PolicyVersion != 1 {
		t.Fatalf("active %+v", a.Active)
	}
	// version monotonic: v1 again is refused (not newer than the live v1)
	again, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "again please", "signer": "alice"})
	if err == nil && again.OK {
		t.Fatal("re-activating the live version must be refused")
	}
	if err == nil || !strings.Contains(err.Error(), "not newer") {
		t.Fatalf("want a 'not newer' refusal, got %v", err)
	}
}

func TestChainGateEachSoakConditionRefusesActivation(t *testing.T) {
	loss := func(f *shadowFixture) { f.lossMu.Lock(); f.loss.KernelHigh += 5; f.lossMu.Unlock() }
	cases := []struct {
		name string
		run  func(f *shadowFixture)
		want string
	}{
		{"soak shorter than 168 windows (3 days)", func(f *shadowFixture) { f.soak(3*24*time.Hour, f.goodTraffic) }, "consecutive complete hourly windows"},
		{"soak one day short (6 days 20 hours)", func(f *shadowFixture) { f.soak(6*24*time.Hour+20*time.Hour, f.goodTraffic) }, "consecutive complete hourly windows"},
		{"telemetry loss on day 4 restarts the soak", func(f *shadowFixture) {
			f.soak(4*24*time.Hour, f.goodTraffic)
			loss(f)
			f.soak(shadowWeek-4*24*time.Hour, f.goodTraffic)
		}, "consecutive complete hourly windows"},
		{"fewer than 5 active days (traffic on at most 4 UTC days)", func(f *shadowFixture) {
			f.soak(3*24*time.Hour, f.goodTraffic)
			f.soak(shadowWeek-3*24*time.Hour, nil)
		}, "distinct day(s)"},
		{"an unexpected would-block (destination never learned)", func(f *shadowFixture) {
			f.connect("203.0.113.5", "8443")
			f.soak(shadowWeek, f.goodTraffic)
		}, "unexpected would-block"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := chainReadyFixture(t)
			c.run(f)
			p := f.prepareActivate(1)
			if p.OK || p.Prepared != nil && p.Prepared.Activation.Hash != "" {
				t.Fatalf("activation was prepared although the condition is violated: %+v", p.GateStatus)
			}
			if p.GateStatus != "REFUSED" || !strings.Contains(blockersOf(p), c.want) {
				t.Fatalf("gate %q must say %q, blockers: %s", p.GateStatus, c.want, blockersOf(p))
			}
			if a := f.pmust("active", map[string]any{"unit": f.unit}); a.Active != nil && a.Active.Policy != nil {
				t.Fatal("a refused activation left a live policy")
			}
		})
	}
}

func TestChainGateSignatureWindowReasonAndAttestationRefuse(t *testing.T) {
	prepared := func(t *testing.T) (*shadowFixture, policyResponse) {
		f := chainReadyFixture(t)
		f.soak(shadowWeek, f.goodTraffic)
		p := f.prepareActivate(1)
		if !p.OK {
			t.Fatalf("control: %v", p.Blockers)
		}
		return f, p
	}
	t.Run("signature by a key that is not the signer's", func(t *testing.T) {
		f, p := prepared(t)
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		a := p.Prepared.Activation
		a.Sign(other)
		_, err := f.pcall("activate.commit", map[string]any{"hash": a.Hash, "signature": a.Signature, "signer": "alice"})
		if err == nil || !strings.Contains(err.Error(), "signature rejected") {
			t.Fatalf("got %v", err)
		}
		if a := f.pmust("active", map[string]any{"unit": f.unit}); a.Active != nil && a.Active.Policy != nil {
			t.Fatal("live policy after a rejected signature")
		}
	})
	t.Run("signer id that is not trusted", func(t *testing.T) {
		f := chainReadyFixture(t)
		f.soak(shadowWeek, f.goodTraffic)
		_, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "shadow soak passed", "signer": "mallory"})
		if err == nil || !strings.Contains(err.Error(), "not a trusted key") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("written reason is required", func(t *testing.T) {
		f := chainReadyFixture(t)
		f.soak(shadowWeek, f.goodTraffic)
		_, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "   ", "signer": "alice"})
		if err == nil || !strings.Contains(err.Error(), "reason") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the 15 minute signature window expires", func(t *testing.T) {
		f, p := prepared(t)
		f.clk.Advance(cagepolicy.ActivationWindow + time.Minute)
		_, err := f.signAndCommit(p)
		if err == nil || !strings.Contains(err.Error(), "window expired") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a gate report attested by another key", func(t *testing.T) {
		// the store trusts only the daemon's attestation key: a report from a
		// service that signs with a different key is refused
		other, _ := newKeySignerForTest(t)
		f := newShadowFixture(t, nil)
		f.finalizeReview(false)
		f.pmust("compile", map[string]any{"unit": f.unit})
		f.smust("start", map[string]any{"unit": f.unit, "version": 1})
		f.soak(shadowWeek, f.goodTraffic)
		rep := f.smust("report", map[string]any{"unit": f.unit, "version": 1})
		if rep.Status == nil || rep.Status.Attested == nil {
			t.Fatal("no attested report")
		}
		forged := *rep.Status.Attested
		if err := cagepolicy.AttestGate(&forged, other); err != nil {
			t.Fatal(err)
		}
		if err := cagepolicy.VerifyGateAttest(forged, f.pub, reviewTestMachine); err == nil {
			t.Fatal("a report attested by another key verified under the trusted key")
		}
	})
}

func newKeySignerForTest(t *testing.T) (cagepolicy.KeySigner, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cagepolicy.KeySigner{Priv: priv}, pub
}

// After a real activation, damage to ANY stored artifact must make the store
// fail closed: `policy verify` reports it and `policy active` no longer
// reports a live policy.
func TestChainTamperAfterActivationFailsClosed(t *testing.T) {
	tamper := map[string]func(t *testing.T, root string){
		"policy file edited": func(t *testing.T, root string) { flipJSONByte(t, findOne(t, root, "policy-v0001.json")) },
		"gate report edited": func(t *testing.T, root string) { flipJSONByte(t, findOne(t, filepath.Join(root, "activation", "gates"), ".json")) },
		"activation log edited": func(t *testing.T, root string) {
			flipJSONByte(t, findOne(t, filepath.Join(root, "activation"), "activations.jsonl"))
		},
	}
	for name, fn := range tamper {
		t.Run(name, func(t *testing.T) {
			f := chainReadyFixture(t)
			f.soak(shadowWeek, f.goodTraffic)
			p := f.prepareActivate(1)
			if !p.OK {
				t.Fatal(p.Blockers)
			}
			if done, err := f.signAndCommit(p); err != nil || !done.State.Active {
				t.Fatalf("commit %v", err)
			}
			if a := f.pmust("active", map[string]any{"unit": f.unit}); a.Active == nil || a.Active.State != "active" {
				t.Fatalf("control: not active before tamper: %+v", a.Active)
			}
			fn(t, filepath.Join(f.ul.dir, policySubdir))
			a, err := f.pcall("active", map[string]any{"unit": f.unit})
			v, verr := f.pcall("verify", map[string]any{"unit": f.unit})
			live := err == nil && a.Active != nil && a.Active.Policy != nil && a.Active.State == "active"
			verified := verr == nil && v.Verify != nil && v.Verify.OK && v.Verify.Log.OK
			if live || verified {
				t.Fatalf("tampered store still serves a live policy (live=%v verified=%v) active=%+v err=%v verify=%+v", live, verified, a.Active, err, v.Verify)
			}
		})
	}
}

func findOne(t *testing.T, root, sub string) string {
	t.Helper()
	var hit string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.Contains(filepath.Base(p), sub) && !strings.HasSuffix(p, ".pin") && hit == "" {
			hit = p
		}
		return nil
	})
	if hit == "" {
		t.Fatalf("no file containing %q under %s", sub, root)
	}
	return hit
}

// flipJSONByte changes one digit/letter inside the file without changing its length.
func flipJSONByte(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(raw) / 2; i < len(raw); i++ {
		if raw[i] >= 'a' && raw[i] <= 'e' {
			raw[i]++
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("nothing to flip in %s", path)
}
