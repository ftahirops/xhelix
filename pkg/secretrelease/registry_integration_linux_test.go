//go:build linux

package secretrelease

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Kernel and peer evidence are synthetic here. This proves the private registry-to-release join,
// not live socket/process identity or supported-kernel collection.
func TestObservedRegistryRoleControlsSecretGrantAndDelivery(t *testing.T) {
	f := newFixture(t)
	b := f.signed.Grant.Binding
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: b.NodeID, BootID: b.BootID, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployment": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: b.Scope, BootID: b.BootID, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	observe := func() {
		t.Helper()
		at, err := runtimecontext.BootNS()
		if err != nil {
			t.Fatal(err)
		}
		event := model.NewEvent("ebpf.file", model.SeverityInfo)
		event.PID = f.id.Observation.PID
		event.UID = b.UID
		event.CGroupID = 99
		event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: b.BootID, StartBootNS: 10, EventBootNS: at}
		registry.ObserveAndEnrich(&event)
	}
	observe()
	intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: b.NodeID, BootID: b.BootID, Scope: b.Scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, Role: b.Scope.Role, Action: "bind", Sequence: 1, IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{f.id.Observation.ProcessRef}}, "deployment", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Apply(intent); err != nil {
		t.Fatal(err)
	}
	b.ManifestHash = workloadidentity.Hash(intent)
	authority := f.cfg.Policy.Authorities[f.signed.Signer]
	authority.Floors[0] = b
	f.cfg.Policy.Authorities[f.signed.Signer] = authority
	engine, err := New(f.cfg, f.broker, f.journal, admitGate, registry)
	if err != nil {
		t.Fatal(err)
	}
	engine.now = f.engine.now
	grant := f.signed.Grant
	grant.Binding = b
	signed, err := Sign(grant, f.signed.Signer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := runtimecontext.BootNS()
	if err != nil {
		t.Fatal(err)
	}
	delivered := 0
	peer := Peer{PID: f.id.Observation.PID, UID: b.UID, PinnedAtBootNS: pin}
	admission := func() error {
		return engine.releasePeer(context.Background(), peer, signed, f.sf, func(context.Context, []byte) error { delivered++; return nil }, func(workloadidentity.ObservedProcess) error { return nil })
	}
	if err := admission(); err == nil {
		t.Fatal("pre-pin evidence released a secret")
	}
	observe()
	if err := admission(); err != nil {
		t.Fatal(err)
	}
	if delivered != 1 {
		t.Fatal("expected one admitted release")
	}
	// Once recorded, neither new evidence nor a new registry callback renews the
	// approval. A separately signed fresh capability would be needed.
	observe()
	if err := admission(); err == nil {
		t.Fatal("new observation renewed consumed permission")
	}
	if delivered != 1 {
		t.Fatal("consumed approval released again")
	}
	// A still-valid unconsumed capability must not use cached identity after revoke.
	freshGrant := grant
	freshGrant.Nonce = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	fresh, err := Sign(freshGrant, f.signed.Signer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	revoke := intent.Manifest
	revoke.Action = "revoke"
	revoke.Processes = nil
	revoke.Sequence = 2
	revoke.PreviousHash = workloadidentity.Hash(intent)
	signedRevoke, err := workloadidentity.Sign(revoke, "deployment", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Apply(signedRevoke); err != nil {
		t.Fatal(err)
	}
	if err := engine.releasePeer(context.Background(), peer, fresh, f.sf, func(context.Context, []byte) error {
		t.Fatal("revoked binding released with cached evidence")
		return nil
	}, func(workloadidentity.ObservedProcess) error { return nil }); err == nil {
		t.Fatal("revocation bypassed")
	}

}

// A trusted approval for tenant B is still unusable by a live process that the
// workload registry binds to tenant A. The approval's own scope fields cannot
// select the authenticated workload identity. This uses the public registry
// join and native release transaction with synthetic kernel observations; it
// does not qualify a live BPF producer or Unix socket transport.
func TestCrossTenantRequestFieldsCannotSelectAnotherTenantSecret(t *testing.T) {
	f := newFixture(t)
	base := f.signed.Grant.Binding
	tenantA := base
	tenantA.Scope.Tenant = "tenant-a"
	tenantB := base
	tenantB.Scope.Tenant = "tenant-b"

	workloadPub, workloadPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := workloadidentity.Open(workloadidentity.Config{
		Path:   filepath.Join(t.TempDir(), "cross-tenant-identity.json"),
		NodeID: tenantA.NodeID,
		BootID: tenantA.BootID,
		Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{
			"tenant-a-deployment": {PublicKey: workloadPub, Floors: []workloadidentity.Floor{{
				Scope: tenantA.Scope, BootID: tenantA.BootID, CgroupIDs: []uint64{f.id.Observation.CgroupID},
			}}},
		}},
	})
	if err != nil {
		t.Fatalf("open tenant identity registry: %v", err)
	}
	defer registry.Close()

	observe := func() {
		t.Helper()
		at, err := runtimecontext.BootNS()
		if err != nil {
			t.Fatal(err)
		}
		event := model.NewEvent("ebpf.file", model.SeverityInfo)
		event.PID = f.id.Observation.PID
		event.UID = tenantA.UID
		event.CGroupID = f.id.Observation.CgroupID
		event.KernelIdentity = &model.KernelIdentity{
			Observed: true, BootID: tenantA.BootID,
			StartBootNS: f.id.Observation.StartBootNS, EventBootNS: at,
		}
		registry.ObserveAndEnrich(&event)
	}
	observe()
	manifestTime := time.Now().UTC().Add(-time.Second)
	manifest, err := workloadidentity.Sign(workloadidentity.Manifest{
		NodeID: tenantA.NodeID, BootID: tenantA.BootID, Scope: tenantA.Scope,
		Generation: tenantA.Generation, DeploymentDigest: tenantA.DeploymentDigest,
		Role: tenantA.Scope.Role, Action: "bind", Sequence: 1,
		IssuedAt: manifestTime, ExpiresAt: manifestTime.Add(time.Hour),
		Processes: []workloadidentity.ProcessRef{f.id.Observation.ProcessRef},
	}, "tenant-a-deployment", workloadPriv)
	if err != nil {
		t.Fatalf("sign tenant A workload intent: %v", err)
	}
	if _, err := registry.Apply(manifest); err != nil {
		t.Fatalf("apply tenant A workload intent: %v", err)
	}
	pinTime, err := runtimecontext.BootNS()
	if err != nil {
		t.Fatal(err)
	}
	observe()
	tenantA.ManifestHash = workloadidentity.Hash(manifest)

	approvalAuthority := f.cfg.Policy.Authorities[f.signed.Signer]
	approvalAuthority.Floors = []Binding{tenantA, tenantB}
	cfg := f.cfg
	cfg.Policy.Authorities = map[string]Authority{f.signed.Signer: approvalAuthority}
	engine, err := New(cfg, f.broker, f.journal, admitGate, registry)
	if err != nil {
		t.Fatalf("create native release engine: %v", err)
	}
	engine.now = f.engine.now

	peer := Peer{PID: f.id.Observation.PID, UID: tenantA.UID, PinnedAtBootNS: pinTime}
	check := func(id workloadidentity.ObservedProcess) error {
		if id.Observation.ProcessRef != f.id.Observation.ProcessRef {
			return errors.New("test process identity changed")
		}
		return nil
	}
	delivered := 0
	deliver := func(_ context.Context, plaintext []byte) error {
		delivered++
		if string(plaintext) != "fixture-sensitive-value" {
			return errors.New("unexpected released value")
		}
		return nil
	}

	// The same tenant's exact signed grant is accepted.
	grantA := f.signed.Grant
	grantA.Binding = tenantA
	grantA.Nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	signedA, err := Sign(grantA, f.signed.Signer, f.key)
	if err != nil {
		t.Fatalf("sign tenant A grant: %v", err)
	}
	if err := engine.releasePeer(context.Background(), peer, signedA, f.sf, deliver, check); err != nil {
		t.Fatalf("tenant A's own secret grant was denied: %v", err)
	}
	if delivered != 1 {
		t.Fatalf("tenant A release count = %d, want 1", delivered)
	}

	// An application can submit a validly signed tenant B grant, but the
	// transport peer remains the tenant A process pinned above. That mismatch
	// must fail before plaintext delivery even though the grant itself is valid.
	grantB := f.signed.Grant
	grantB.Binding = tenantB
	grantB.Nonce = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	signedB, err := Sign(grantB, f.signed.Signer, f.key)
	if err != nil {
		t.Fatalf("sign tenant B grant: %v", err)
	}
	if err := engine.releasePeer(context.Background(), peer, signedB, f.sf, deliver, check); err == nil {
		t.Fatal("tenant A process received tenant B's secret grant")
	}
	if delivered != 1 {
		t.Fatalf("cross-tenant attempt delivered plaintext; deliveries=%d", delivered)
	}
	if got := f.journal.Stats().Records; got != 1 {
		t.Fatalf("cross-tenant attempt was recorded as an accepted release: records=%d", got)
	}
}

// This uses a real isolated pidfd/proc/cgroup boundary with synthetic kernel
// events. It does not load BPF or establish production role confinement.
func TestPublicReleaseRequiresLivePinThroughDelivery(t *testing.T) {
	for _, mode := range []string{"revoke", "exit-during-gate", "observer-closed", "pin-closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			observer, pin, stop := livePeerFixture(t)
			snapshot, err := pin.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			b := f.signed.Grant.Binding
			b.BootID = snapshot.BootID
			b.UID = snapshot.Peer.UID
			ref := workloadidentity.ProcessRef{PID: snapshot.Peer.PID, StartBootNS: 1, CgroupID: snapshot.CgroupID}
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "live-role.json"), NodeID: b.NodeID, BootID: b.BootID, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployment": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: b.Scope, BootID: b.BootID, CgroupIDs: []uint64{ref.CgroupID}}}}}}})
			if err != nil {
				t.Fatal(err)
			}
			defer registry.Close()
			observe := func() {
				t.Helper()
				at, err := runtimecontext.BootNS()
				if err != nil {
					t.Fatal(err)
				}
				event := model.NewEvent("ebpf.file", model.SeverityInfo)
				event.PID = ref.PID
				event.UID = b.UID
				event.CGroupID = ref.CgroupID
				event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: b.BootID, StartBootNS: ref.StartBootNS, EventBootNS: at}
				registry.ObserveAndEnrich(&event)
			}
			observe()
			now := time.Now().UTC()
			intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: b.NodeID, BootID: b.BootID, Scope: b.Scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, Role: b.Scope.Role, Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{ref}}, "deployment", key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registry.Apply(intent); err != nil {
				t.Fatal(err)
			}
			observe()
			b.ManifestHash = workloadidentity.Hash(intent)
			cfg := f.cfg
			cfg.BootID = b.BootID
			authority := cfg.Policy.Authorities[f.signed.Signer]
			authority.Floors[0] = b
			cfg.Policy.Authorities[f.signed.Signer] = authority
			engine, err := New(cfg, f.broker, f.journal, admitGate, registry)
			if err != nil {
				t.Fatal(err)
			}
			g := f.signed.Grant
			g.Binding = b
			g.Process = ref
			g.IssuedAt = now.Add(-time.Second)
			g.ExpiresAt = now.Add(time.Minute)
			approval, err := Sign(g, f.signed.Signer, f.key)
			if err != nil {
				t.Fatal(err)
			}
			delivered := 0
			if err := engine.Release(context.Background(), pin, approval, f.sf, func(deliveryCtx context.Context, pt []byte) error {
				delivered++
				if string(pt) != "fixture-sensitive-value" {
					t.Fatal("wrong native release")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if delivered != 1 || f.journal.Stats().Records != 1 {
				t.Fatal("public native transaction did not record/deliver once")
			}
			if err := engine.Release(context.Background(), pin, approval, f.sf, func(context.Context, []byte) error { t.Fatal("native approval replayed"); return nil }); err == nil {
				t.Fatal("native replay accepted")
			}
			g.Nonce = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
			fresh, err := Sign(g, f.signed.Signer, f.key)
			if err != nil {
				t.Fatal(err)
			}
			wantRecords := int64(1)
			switch mode {
			case "revoke":
				revoke := intent.Manifest
				revoke.Action = "revoke"
				revoke.Processes = nil
				revoke.Sequence = 2
				revoke.PreviousHash = workloadidentity.Hash(intent)
				signedRevoke, err := workloadidentity.Sign(revoke, "deployment", key)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := registry.Apply(signedRevoke); err != nil {
					t.Fatal(err)
				}
			case "exit-during-gate":
				wantRecords = 2
				engine.gate = gateFunc(func(gateCtx context.Context, _ workloadidentity.ObservedProcess, _ Grant, fn func(context.Context) error) error {
					stop()
					return fn(gateCtx)
				})
			case "observer-closed":
				if err := observer.Close(); err != nil {
					t.Fatal(err)
				}
			case "pin-closed":
				if err := pin.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := engine.Release(context.Background(), pin, fresh, f.sf, func(context.Context, []byte) error { t.Fatal("invalidated native peer delivered"); return nil }); err == nil {
				t.Fatal("invalidated native peer accepted")
			}
			if f.journal.Stats().Records != wantRecords {
				t.Fatal("unexpected capability consumption boundary", f.journal.Stats())
			}
		})
	}
}
