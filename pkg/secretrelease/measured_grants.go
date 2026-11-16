package secretrelease

import (
	"context"
	"fmt"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func measuredGrantProvider(gate Gate) (*AppArmorConfinement, error) {
	native, ok := gate.(*NativeGate)
	if !ok || native == nil || native.cfg.MeasuredConfinement == nil {
		return nil, fmt.Errorf("measured role grants require the exact native confinement provider")
	}
	return native.cfg.MeasuredConfinement, nil
}

func validateMeasuredResourceFloor(f RoleBindingFloor, node, boot string, gate Gate) error {
	if err := f.validate(); err != nil {
		return err
	}
	provider, err := measuredGrantProvider(gate)
	if err != nil {
		return err
	}
	floor, ok := provider.GetRoleFloor(f.FloorDigest)
	if !ok || floor.Role.NodeID != node || floor.Role.BootID != boot || floor.Role.UID == 0 {
		return fmt.Errorf("measured resource floor lacks exact approved node/boot role")
	}
	return nil
}

func (e *Engine) measuredGrantAllowed(ctx context.Context, id workloadidentity.ObservedProcess, g Grant, authority Authority) error {
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("measured_resource_floor")
	}
	if g.Version != 2 {
		return fmt.Errorf("version-2 measured grant required")
	}
	allowed := false
	for _, floor := range authority.RoleFloors {
		if floor.FloorDigest == g.RoleFloorDigest && floor.SecretID == g.Binding.SecretID && floor.Purpose == g.Binding.Purpose && floor.ObjectHash == g.Binding.ObjectHash {
			allowed = true
			break
		}
	}
	if !allowed {
		setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
		return fmt.Errorf("measured secret approval exceeds exact role/resource floor")
	}
	provider, err := measuredGrantProvider(e.gate)
	if err != nil {
		return err
	}
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("measured_binding")
	}
	return provider.CheckMeasuredBindingContext(ctx, id, g, g.RoleFloorDigest)
}
