//go:build linux

package secretrelease

import (
	"context"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// This fixture tests the final typed ownership/marker composition with a real
// protected ownership store and explicitly synthetic upstream physical evidence.
// It does not construct the public provider or qualify native V3 kernel release.
func replicaGateStageFixture(t *testing.T) (*NativeGate, *NativeReplicaProvider, workloadidentity.ObservedReplicaProcess, NativeGrantV3) {
	t.Helper()
	id, _, _, _ := replicaPhysicalFixture(t)
	signed, _, _ := nativeGrantV3Fixture(t)
	grant := signed.Grant
	b := id.Binding.Payload
	grant.Target = b.Target
	grant.RoleEpoch = b.RoleEpoch
	grant.Generation = b.Generation
	grant.DeploymentDigest = b.DeploymentDigest
	grant.GenerationApprovalDigest = b.GenerationDigest
	grant.BindingID = b.BindingID
	grant.LifetimeAdmissionDigest = workloadidentity.HashLifetimeBindingV2(id.Binding)
	grant.VerifiedOriginDigest = id.Lease.Payload.OriginDigest
	grant.Process = b.Process
	grant.UID = b.UID
	f := newFixture(t)
	f.id.NodeID = id.NodeID
	f.id.BootID = id.BootID
	f.signed.Grant.Binding.SecretID = grant.SecretID
	f.signed.Grant.Binding.ObjectHash = grant.ObjectHash
	store, _ := nativeFence(t, f, admitGate)
	ownerCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	provider := &NativeReplicaProvider{ctx: ownerCtx, cancel: cancel, active: make(map[uint64]*replicaAdmissionToken)}
	gate := &NativeGate{cfg: NativeGateConfig{NodeID: id.NodeID, BootID: id.BootID, Controller: "xhelix", Instance: strings.Repeat("a", 32), ReplicaProvider: provider}, store: store}
	return gate, provider, id, grant
}

func TestReplicaNativeGateFinalStageRequiresActualLiveOneUseMarker(t *testing.T) {
	for _, mode := range []string{"allowed", "missing", "escaped", "reused", "changed-grant", "different-provider", "canceled-caller", "canceled-provider"} {
		t.Run(mode, func(t *testing.T) {
			gate, provider, id, grant := replicaGateStageFixture(t)
			calls := 0
			action := func(ctx context.Context, _ workloadidentity.ObservedReplicaProcess) error { calls++; return ctx.Err() }
			if mode == "missing" {
				if err := gate.withReplicaAuthority(context.Background(), id, grant, action); err == nil || calls != 0 {
					t.Fatal("missing actual callback marker admitted action", err, calls)
				}
				return
			}
			var escaped context.Context
			err := provider.withReplicaAdmission(context.Background(), &PinnedPeer{}, id, grant, func(ctx context.Context, _ workloadidentity.ObservedReplicaProcess) error {
				if mode == "escaped" {
					escaped = ctx
					return nil
				}
				candidate := grant
				caller, stop := context.WithCancel(ctx)
				defer stop()
				switch mode {
				case "changed-grant":
					candidate.Nonce = strings.Repeat("2", 32)
				case "different-provider":
					replacement, cancel := context.WithCancel(context.Background())
					defer cancel()
					gate.cfg.ReplicaProvider = &NativeReplicaProvider{ctx: replacement, active: make(map[uint64]*replicaAdmissionToken)}
				case "canceled-caller":
					stop()
				case "canceled-provider":
					provider.cancel()
				}
				first := gate.withReplicaAuthority(caller, id, candidate, action)
				if mode == "reused" {
					if first != nil || calls != 1 {
						t.Fatal("first actual marker use failed", first, calls)
					}
					if second := gate.withReplicaAuthority(caller, id, candidate, action); second == nil || calls != 1 {
						t.Fatal("marker replay admitted action", second, calls)
					}
					return nil
				}
				return first
			})
			if mode == "escaped" {
				err = gate.withReplicaAuthority(escaped, id, grant, action)
			}
			if mode == "allowed" || mode == "reused" {
				if err != nil || calls != 1 {
					t.Fatal("live final-stage admission failed", err, calls)
				}
			} else if err == nil || calls != 0 {
				t.Fatal("invalid marker admitted action", err, calls)
			}
			if gate.store.Status().Active != 0 {
				t.Fatal("final-stage ownership use leaked")
			}
		})
	}
}

func TestReplicaNativeGateScopesHoldsFromActualIdentityAndRetainsRevocation(t *testing.T) {
	for _, mode := range []string{"host", "application", "role", "sibling-role", "during-action"} {
		t.Run(mode, func(t *testing.T) {
			gate, provider, id, grant := replicaGateStageFixture(t)
			actual := id.Binding.Payload.Target.Scope
			hold := nativecontrol.Scope{Kind: "application", Subject: nativecontrol.Subject{Organization: actual.Organization, Tenant: actual.Tenant, Application: actual.Application, Role: actual.Role}}
			switch mode {
			case "host":
				hold = nativecontrol.Scope{Kind: "host"}
			case "application":
				hold.Role = ""
			case "sibling-role":
				hold.Role = "unrelated-role"
			}
			open := func() {
				t.Helper()
				if _, err := gate.store.OpenHold(hold, "detector", "reviewed incident restriction", "replica-stage-test"); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "during-action" {
				open()
			}
			calls := 0
			err := provider.withReplicaAdmission(context.Background(), &PinnedPeer{}, id, grant, func(ctx context.Context, _ workloadidentity.ObservedReplicaProcess) error {
				return gate.withReplicaAuthority(ctx, id, grant, func(owned context.Context, _ workloadidentity.ObservedReplicaProcess) error {
					calls++
					if mode == "during-action" {
						open()
						if owned.Err() == nil {
							t.Fatal("ownership hold waited for cancellation scheduling")
						}
						return nil
					}
					return owned.Err()
				})
			})
			if mode == "sibling-role" {
				if err != nil || calls != 1 {
					t.Fatal("unrelated role hold withdrew actual role", err, calls)
				}
			} else if mode == "during-action" {
				if err == nil || calls != 1 {
					t.Fatal("mid-action revocation returned clean", err, calls)
				}
			} else if err == nil || calls != 0 {
				t.Fatal("actual identity hold bypassed", err, calls)
			}
			if gate.store.Status().Active != 0 {
				t.Fatal("held ownership use leaked")
			}
		})
	}
}

func TestReplicaNativeGateRejectsMissingPublicComposition(t *testing.T) {
	_, _, id, grant := replicaGateStageFixture(t)
	_ = id
	for _, gate := range []*NativeGate{nil, {}, {cfg: NativeGateConfig{ReplicaProvider: &NativeReplicaProvider{}}}} {
		if err := gate.WithAllowedReplicaRelease(context.Background(), &PinnedPeer{}, grant, func(context.Context, workloadidentity.ObservedReplicaProcess) error {
			t.Fatal("incomplete public gate admitted action")
			return nil
		}); err == nil {
			t.Fatal("incomplete public composition accepted")
		}
	}
}

func TestReplicaNativeGateConstructorRejectsProviderPointerClaim(t *testing.T) {
	f := newNativeFixture(t, admitGate)
	cfg := f.cfg
	cfg.ReplicaProvider = &NativeReplicaProvider{ctx: context.Background()}
	if candidate, err := NewNativeGate(cfg, f.store, f.registry, f.observer, f.probe, admitGate); err == nil {
		_ = candidate.Close(context.Background())
		t.Fatal("provider pointer claim bypassed actual dependencies")
	}
}
