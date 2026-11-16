package secretrelease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type gateFunc func(context.Context, workloadidentity.ObservedProcess, Grant, func(context.Context) error) error

func (f gateFunc) WithAllowedRelease(c context.Context, id workloadidentity.ObservedProcess, g Grant, fn func(context.Context) error) error {
	return f(c, id, g, fn)
}

var admitGate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
	return fn(gateCtx)
})

type fixture struct {
	engine     *Engine
	journal    *alert.DurableJournal
	journalCfg alert.DurableConfig
	broker     *credbroker.Broker
	cfg        Config
	key        ed25519.PrivateKey
	id         workloadidentity.ObservedProcess
	sf         *credbroker.SealedFile
	signed     SignedGrant
	now        time.Time
}

// Unit cases exercise the private transaction with synthetic identity. The public
// registry-owning API is exercised separately in registry_integration_linux_test.go.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	key := bytes.Repeat([]byte{7}, 32)
	sealer, err := credbroker.NewAESGCMSealer(key, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	broker := credbroker.NewBroker(sealer, 0)
	sf, err := broker.Seal([]byte("fixture-sensitive-value"), credbroker.Meta{Class: credbroker.ClassAPIKey, Purpose: "query"})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := ObjectHash(sf)
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	b := Binding{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "shop", Role: "web"}, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Generation: 3, ManifestHash: strings.Repeat("b", 64), UID: 1000, SecretID: "db/reader", Purpose: "query", ObjectHash: hash}
	ref := workloadidentity.ProcessRef{PID: 1234, StartBootNS: 10, CgroupID: 99}
	id := workloadidentity.ObservedProcess{NodeID: b.NodeID, BootID: b.BootID, RegistryRevision: 5, BindingExpiresAt: now.Add(time.Hour), Observation: workloadidentity.Observation{ProcessRef: ref, UID: b.UID, BootID: b.BootID, EventBootNS: uint64(99 * time.Second)}, Workload: model.WorkloadContext{Authenticated: true, Organization: b.Scope.Organization, Tenant: b.Scope.Tenant, Application: b.Scope.Application, BindingRole: b.Scope.Role, Role: b.Scope.Role, DeploymentDigest: b.DeploymentDigest, Generation: b.Generation, ManifestHash: b.ManifestHash, Signer: "deployment-authority"}}
	g := Grant{Binding: b, Process: ref, Nonce: strings.Repeat("c", 32), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	signed, err := Sign(g, "security-approver", private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{NodeID: b.NodeID, BootID: b.BootID, Policy: Policy{Version: 1, Authorities: map[string]Authority{"security-approver": {PublicKey: pub, Floors: []Binding{b}}}}}
	journalCfg := alert.DurableConfig{Path: filepath.Join(t.TempDir(), "receipts.db"), MaxRecords: 100, MaxBytes: 1 << 20}
	journal, err := alert.OpenDurableJournal(journalCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	engine, err := New(cfg, broker, journal, admitGate, &workloadidentity.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{engine: engine, journal: journal, journalCfg: journalCfg, broker: broker, cfg: cfg, key: private, id: id, sf: sf, signed: signed, now: now}
	engine.now = func() time.Time { return f.now }
	engine.bootNow = func() (uint64, error) { return uint64(100 * time.Second), nil }
	return f
}
func TestReleaseRequiresDurableAuthorizationBeforeDelivery(t *testing.T) {
	f := newFixture(t)
	var borrowed []byte
	delivered := 0
	err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(deliveryCtx context.Context, pt []byte) error {
		delivered++
		borrowed = pt
		if string(pt) != "fixture-sensitive-value" {
			t.Fatal("wrong release")
		}
		if f.journal.Stats().Records != 1 {
			t.Fatal("secret returned before durable authorization")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if delivered != 1 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("delivery count/buffer lifetime violated")
	}
	records, err := f.journal.Recent(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || bytes.Contains(records[0].Alert, []byte("fixture-sensitive-value")) || !bytes.Contains(records[0].Alert, []byte("delivery and external credential revocation unproven")) {
		t.Fatal("receipt leaked value or overstated delivery")
	}
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("replayed grant delivered"); return nil }); err == nil {
		t.Fatal("replay accepted")
	}
	if err := f.journal.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := alert.OpenDurableJournal(f.journalCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	e, err := New(f.cfg, f.broker, restarted, admitGate, &workloadidentity.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	e.now = f.engine.now
	e.bootNow = f.engine.bootNow
	if err := e.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("restart replay delivered"); return nil }); err == nil {
		t.Fatal("restart replay accepted")
	}
}
func TestGrantIdentitySignatureAndAuthorityFailuresNeverDeliver(t *testing.T) {
	cases := map[string]func(*fixture){
		"tenant":          func(f *fixture) { f.id.Workload.Tenant = "other" },
		"role":            func(f *fixture) { f.id.Workload.Role = "db-worker" },
		"binding-role":    func(f *fixture) { f.id.Workload.BindingRole = "" },
		"generation":      func(f *fixture) { f.id.Workload.Generation++ },
		"digest":          func(f *fixture) { f.id.Workload.DeploymentDigest = "sha256:" + strings.Repeat("d", 64) },
		"manifest":        func(f *fixture) { f.id.Workload.ManifestHash = strings.Repeat("d", 64) },
		"pid":             func(f *fixture) { f.id.Observation.PID++ },
		"birth":           func(f *fixture) { f.id.Observation.StartBootNS++ },
		"cgroup":          func(f *fixture) { f.id.Observation.CgroupID++ },
		"uid":             func(f *fixture) { f.id.Observation.UID++ },
		"unknown":         func(f *fixture) { f.id.Workload.Authenticated = false },
		"ambiguous":       func(f *fixture) { f.id.Observation.Ambiguous = true },
		"stale":           func(f *fixture) { f.id.Observation.EventBootNS = uint64(60 * time.Second) },
		"future":          func(f *fixture) { f.id.Observation.EventBootNS = uint64(101 * time.Second) },
		"boot":            func(f *fixture) { f.id.BootID = "different" },
		"node":            func(f *fixture) { f.id.NodeID = "different" },
		"expired":         func(f *fixture) { f.now = f.signed.Grant.ExpiresAt },
		"binding-expired": func(f *fixture) { f.id.BindingExpiresAt = f.now },
		"unsigned":        func(f *fixture) { f.signed.Signature = "" },
		"untrusted":       func(f *fixture) { f.signed.Signer = "deployment-authority" },
		"tampered":        func(f *fixture) { f.signed.Grant.Binding.SecretID = "db/admin" },
		"authority-floor": func(f *fixture) {
			g := f.signed.Grant
			g.Binding.SecretID = "db/admin"
			var err error
			f.signed, err = Sign(g, f.signed.Signer, f.key)
			if err != nil {
				t.Fatal(err)
			}
		},
		"metadata": func(f *fixture) { copy := *f.sf; copy.Meta.Purpose = "dump"; f.sf = &copy },
		"ciphertext": func(f *fixture) {
			copy := *f.sf
			copy.Ciphertext = append([]byte(nil), copy.Ciphertext...)
			copy.Ciphertext[15] ^= 1
			f.sf = &copy
		},
		"legacy": func(f *fixture) { copy := *f.sf; copy.Meta.Version = 1; f.sf = &copy },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("unauthorized delivery"); return nil }); err == nil {
				t.Fatal("invalid release accepted")
			}
			if f.journal.Stats().Records != 0 {
				t.Fatal("invalid request consumed authorization receipt")
			}
		})
	}
}
func TestClosedJournalGateFailureAndCancellationDeny(t *testing.T) {
	for _, mode := range []string{"closed-journal", "gate-denied", "gate-omitted", "canceled", "expiry-during-gate", "binding-expiry-during-gate"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "closed-journal":
				f.journal.Close()
			case "gate-denied":
				f.engine.gate = gateFunc(func(context.Context, workloadidentity.ObservedProcess, Grant, func(context.Context) error) error {
					return errors.New("incident restricted")
				})
			case "gate-omitted":
				f.engine.gate = gateFunc(func(context.Context, workloadidentity.ObservedProcess, Grant, func(context.Context) error) error {
					return nil
				})
			case "canceled":
				cancel()
			case "expiry-during-gate":
				f.engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
					f.now = f.signed.Grant.ExpiresAt
					return fn(gateCtx)
				})
			case "binding-expiry-during-gate":
				f.id.BindingExpiresAt = f.now.Add(time.Second)
				f.engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
					f.now = f.id.BindingExpiresAt
					return fn(gateCtx)
				})
			}
			if err := f.engine.releaseObserved(ctx, f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("failed gate delivered plaintext"); return nil }); err == nil {
				t.Fatal("failure ignored")
			}
		})
	}
}
func TestDeliveryErrorConsumesGrantAndClearsBuffer(t *testing.T) {
	f := newFixture(t)
	sentinel := errors.New("socket failed")
	var borrowed []byte
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(deliveryCtx context.Context, pt []byte) error { borrowed = pt; return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("delivery failure discarded", err)
	}
	if !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("error left plaintext buffer")
	}
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("failed delivery retried grant"); return nil }); err == nil {
		t.Fatal("retry accepted")
	}
}
func TestConcurrentReplayHasAtMostOneDelivery(t *testing.T) {
	f := newFixture(t)
	var delivered atomic.Int32
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { delivered.Add(1); return nil })
			if err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if delivered.Load() != 1 || successes.Load() != 1 {
		t.Fatal("concurrent capability reused", delivered.Load(), successes.Load())
	}
}
func TestPolicyIsDetachedAndNonceCannotBeReissuedWithNewBody(t *testing.T) {
	f := newFixture(t)
	a := f.cfg.Policy.Authorities[f.signed.Signer]
	a.Floors[0].SecretID = "db/admin"
	a.PublicKey[0] ^= 1
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal("caller mutation changed installed policy", err)
	}
	g := f.signed.Grant
	g.ExpiresAt = g.ExpiresAt.Add(time.Second)
	reissued, err := Sign(g, f.signed.Signer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if ID(reissued) != ID(f.signed) {
		t.Fatal("same nonce acquired second capability identity")
	}
	if err := f.engine.releaseObserved(context.Background(), f.id, reissued, f.sf, func(context.Context, []byte) error { t.Fatal("reissued nonce delivered"); return nil }); err == nil {
		t.Fatal("same nonce/body change bypassed consumption")
	}
}

func TestReceiptCapacityAndPostCommitExpiryNeverRelease(t *testing.T) {
	t.Run("full", func(t *testing.T) {
		f := newFixture(t)
		journal, err := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "small.db"), MaxRecords: 1, MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		defer journal.Close()
		f.engine.journal = journal
		if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		g := f.signed.Grant
		g.Nonce = strings.Repeat("d", 32)
		fresh, err := Sign(g, f.signed.Signer, f.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.engine.releaseObserved(context.Background(), f.id, fresh, f.sf, func(context.Context, []byte) error { t.Fatal("full journal allowed release"); return nil }); err == nil {
			t.Fatal("capacity failure ignored")
		}
	})
	t.Run("expired-after-acceptance", func(t *testing.T) {
		f := newFixture(t)
		f.engine.now = func() time.Time {
			if f.journal.Stats().Records > 0 {
				return f.signed.Grant.ExpiresAt
			}
			return f.now
		}
		if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("expiry during durable IO ignored"); return nil }); err == nil {
			t.Fatal("postcommit expiry accepted")
		}
		if f.journal.Stats().Records != 1 {
			t.Fatal("accepted capability was not consumed")
		}
	})
}
func TestApprovedObjectHashDoesNotReplaceCryptographicAuthentication(t *testing.T) {
	f := newFixture(t)
	f.sf.Ciphertext[len(f.sf.Ciphertext)-1] ^= 1
	hash, err := ObjectHash(f.sf)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	a := cfg.Policy.Authorities[f.signed.Signer]
	a.Floors[0].ObjectHash = hash
	cfg.Policy.Authorities[f.signed.Signer] = a
	g := f.signed.Grant
	g.Binding.ObjectHash = hash
	signed, err := Sign(g, f.signed.Signer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, f.broker, f.journal, admitGate, &workloadidentity.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	e.now = f.engine.now
	e.bootNow = f.engine.bootNow
	if err := e.releaseObserved(context.Background(), f.id, signed, f.sf, func(context.Context, []byte) error { t.Fatal("bad GCM tag released secret"); return nil }); err == nil {
		t.Fatal("object hash treated as authentication")
	}
	if f.journal.Stats().Records != 1 {
		t.Fatal("pre-release capability was not consumed")
	}
}
func TestGateCannotEscapeRepeatOrHideCallbackFailure(t *testing.T) {
	for _, mode := range []string{"escape", "repeat", "swallow"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			var saved func(context.Context) error
			deliveries := 0
			f.engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
				switch mode {
				case "escape":
					saved = fn
					return nil
				case "repeat":
					_ = fn(gateCtx)
					_ = fn(gateCtx)
					return nil
				default:
					_ = fn(gateCtx)
					return nil
				}
			})
			err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error {
				deliveries++
				if mode == "swallow" {
					return errors.New("delivery failed")
				}
				return nil
			})
			if err == nil {
				t.Fatal("gate protocol failure hidden")
			}
			if saved != nil {
				if err := saved(context.Background()); err == nil {
					t.Fatal("escaped callback allowed")
				}
			}
			if deliveries > 1 || (mode == "escape" && deliveries != 0) {
				t.Fatal("gate repeated/escaped delivery")
			}
		})
	}
}
func TestExplicitConstructorDependenciesAndGrantBounds(t *testing.T) {
	f := newFixture(t)
	if _, err := New(f.cfg, f.broker, f.journal, nil, &workloadidentity.Registry{}); err == nil {
		t.Fatal("missing gate allowed")
	}
	if _, err := New(f.cfg, f.broker, f.journal, admitGate, nil); err == nil {
		t.Fatal("missing registry allowed")
	}
	var typedNil gateFunc
	if _, err := New(f.cfg, f.broker, f.journal, typedNil, &workloadidentity.Registry{}); err == nil {
		t.Fatal("typed nil gate allowed")
	}
	for _, change := range []func(*Grant){
		func(g *Grant) { g.ExpiresAt = g.IssuedAt.Add(16 * time.Minute) },
		func(g *Grant) { g.Nonce = "" },
		func(g *Grant) { g.Binding.Scope.Role = "" },
		func(g *Grant) { g.Binding.ObjectHash = strings.Repeat("g", 64) },
		func(g *Grant) { g.Process.CgroupID = 0 },
	} {
		g := f.signed.Grant
		change(&g)
		if _, err := Sign(g, f.signed.Signer, f.key); err == nil {
			t.Fatal("invalid grant signed")
		}
	}
	oversized := *f.sf
	oversized.Meta.Purpose = strings.Repeat("x", 257)
	if _, err := ObjectHash(&oversized); err == nil {
		t.Fatal("oversized native metadata accepted")
	}
}

func TestDeliveryPanicClearsBorrowedBufferAndConsumesApproval(t *testing.T) {
	f := newFixture(t)
	var borrowed []byte
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_ = f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(deliveryCtx context.Context, pt []byte) error { borrowed = pt; panic("fixture delivery panic") })
	}()
	if !panicked || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("panic or plaintext buffer lifetime changed")
	}
	if err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(context.Context, []byte) error { t.Fatal("panicking delivery reused grant"); return nil }); err == nil {
		t.Fatal("panicking delivery approval renewed")
	}
}
