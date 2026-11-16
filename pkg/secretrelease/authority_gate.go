package secretrelease

import (
	"context"
	"fmt"
	"reflect"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// AuthorityGate adds persistent ownership and native-release holds to an
// independently implemented mandatory health/confinement guard. It is not a
// replacement for verified confinement, trusted telemetry or provider revocation.
type AuthorityGate struct {
	store                *nativecontrol.Store
	controller, instance string
	guard                Gate
}

func gateAvailable(g Gate) bool {
	if g == nil {
		return false
	}
	v := reflect.ValueOf(g)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		return !v.IsNil()
	}
	return true
}

// Native resource names are exact signed SecretIDs, never caller-selected paths.
// The configured owner instance must be shared with the ownership-lease issuer.
func NewAuthorityGate(store *nativecontrol.Store, controller, instance string, healthConfinement Gate) (*AuthorityGate, error) {
	if store == nil || !bounded(controller, 128) || !hexValue(instance, 32) || !gateAvailable(healthConfinement) {
		return nil, fmt.Errorf("ownership store, exact controller instance and health/confinement guard required")
	}
	status := store.Status()
	if status.Revision == 0 || status.Closing || status.Closed || status.Error != "" {
		return nil, fmt.Errorf("native ownership store unavailable")
	}
	return &AuthorityGate{store: store, controller: controller, instance: instance, guard: healthConfinement}, nil
}

func (g *AuthorityGate) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, grant Grant, action func(context.Context) error) error {
	if g == nil || g.store == nil || action == nil || !gateAvailable(g.guard) {
		return fmt.Errorf("native ownership gate unavailable")
	}
	node, boot := g.store.Identity()
	if !id.Workload.Authenticated || id.NodeID != node || id.BootID != boot || grant.Binding.NodeID != node || grant.Binding.BootID != boot {
		return fmt.Errorf("native ownership gate identity mismatch")
	}
	w := id.Workload
	subject := nativecontrol.Subject{Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Role: w.BindingRole}
	want := nativecontrol.Expectation{Resource: grant.Binding.SecretID, ObjectHash: grant.Binding.ObjectHash, Controller: g.controller, Instance: g.instance}
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("native_ownership")
	}
	return g.store.WithAuthority(ctx, subject, want, func(authorityCtx context.Context) error {
		return g.guard.WithAllowedRelease(authorityCtx, id, grant, func(guardCtx context.Context) error {
			if guardCtx == nil {
				return fmt.Errorf("health/confinement admission context required")
			}
			combined, cancel := intersectAdmission(authorityCtx, guardCtx)
			defer cancel()
			combined = propagateMeasuredAdmission(combined, guardCtx)
			if err := combined.Err(); err != nil {
				return err
			}
			return action(combined)
		})
	})
}
