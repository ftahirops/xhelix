package secretrelease

import (
	"context"
	"fmt"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// WithAllowedReplicaRelease composes the actual concrete provider, current
// health and exact resource ownership. The provider derives identity itself;
// request fields never select the incident subject. Resource signature/floors,
// durable nonce consumption and final synchronous delivery are separate engine
// responsibilities. This method never adapts V3 identity into a legacy Grant.
func (g *NativeGate) WithAllowedReplicaRelease(ctx context.Context, pin *PinnedPeer, grant NativeGrantV3, action func(context.Context, workloadidentity.ObservedReplicaProcess) error) error {
	if g == nil || ctx == nil || pin == nil || action == nil || g.fence == nil || g.store == nil || g.cfg.ReplicaProvider == nil {
		return fmt.Errorf("actual native replica dependencies and callback required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	provider := g.cfg.ReplicaProvider
	if err := provider.validateAffinity(g.workloads, g.observer, g.probe, g.cfg.MeasuredConfinement, g.cfg.NodeID, g.cfg.BootID); err != nil {
		return err
	}
	if !pin.ownedBy(g.observer) {
		return fmt.Errorf("native replica socket observer differs from actual provider")
	}
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("replica_health_admission")
	}
	return g.fence.WithHealthy(ctx, func(healthy context.Context) error {
		if err := healthy.Err(); err != nil {
			return err
		}
		if audit := nativeAuditFrom(healthy); audit != nil {
			audit.stage("replica_confinement_admission")
		}
		if g.cfg.WithReplicaIncidentAdmission == nil {
			return fmt.Errorf("typed V3 behavior incident admission unavailable")
		}
		return provider.WithAllowedReplicaRelease(healthy, pin, grant, func(confined context.Context, id workloadidentity.ObservedReplicaProcess) error {
			if confined == nil {
				return fmt.Errorf("actual replica provider context required")
			}
			combined, cancel := intersectAdmission(healthy, confined)
			defer cancel()
			combined = propagateReplicaAdmission(combined, confined)
			return g.cfg.WithReplicaIncidentAdmission(combined, id, grant, func(incident context.Context) error {
				if incident == nil {
					return fmt.Errorf("typed V3 incident context required")
				}
				joined, cancel := intersectAdmission(combined, incident)
				defer cancel()
				if err := joined.Err(); err != nil {
					return err
				}
				return g.withReplicaAuthority(joined, id, grant, action)
			})
		})
	})
}

// Called only inside the actual provider's joined callback. Keeping this stage
// separate permits testing real scoped ownership/cancellation without claiming
// that synthetic process evidence qualifies the physical kernel provider.
func (g *NativeGate) withReplicaAuthority(ctx context.Context, id workloadidentity.ObservedReplicaProcess, grant NativeGrantV3, action func(context.Context, workloadidentity.ObservedReplicaProcess) error) error {
	if g == nil || ctx == nil || action == nil || g.store == nil || g.cfg.ReplicaProvider == nil {
		return fmt.Errorf("actual replica ownership admission required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	node, boot := g.store.Identity()
	target := id.Binding.Payload.Target
	if node != g.cfg.NodeID || boot != g.cfg.BootID || id.NodeID != node || id.BootID != boot || target.NodeID != node || target.BootID != boot {
		return fmt.Errorf("replica native authority target differs from actual identity")
	}
	if err := matchReplicaGrantIdentity(id, grant); err != nil {
		return err
	}
	scope := target.Scope
	subject := nativecontrol.Subject{Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, Role: scope.Role}
	want := nativecontrol.Expectation{Resource: grant.SecretID, ObjectHash: grant.ObjectHash, Controller: g.cfg.Controller, Instance: g.cfg.Instance}
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("replica_native_ownership")
	}
	return g.store.WithAuthority(ctx, subject, want, func(owned context.Context) error {
		if owned == nil {
			return fmt.Errorf("native ownership context required")
		}
		combined, cancel := intersectAdmission(ctx, owned)
		defer cancel()
		combined = propagateReplicaAdmission(combined, ctx)
		if err := combined.Err(); err != nil {
			return err
		}
		if audit := nativeAuditFrom(combined); audit != nil {
			audit.stage("replica_admission_marker")
		}
		if err := g.cfg.ReplicaProvider.takeReplicaAdmission(combined, id, grant); err != nil {
			return err
		}
		if err := combined.Err(); err != nil {
			return err
		}
		if err := action(combined, id); err != nil {
			return err
		}
		return combined.Err()
	})
}
