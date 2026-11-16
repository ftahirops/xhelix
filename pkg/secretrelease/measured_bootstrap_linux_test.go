//go:build linux

package secretrelease

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"
)

func TestMeasuredBootstrapAllowsPreProcessRoleFloorButSeparatesAuthorities(t *testing.T) {
	path, document := bootstrapFixture(t)
	m := measuredConfinement(t)
	var legacy Policy
	raw, err := os.ReadFile(document.GrantPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	authority := legacy.Authorities["approver"]
	resource := authority.Floors[0]
	authority.Floors = nil
	authority.RoleFloors = []RoleBindingFloor{{FloorDigest: ConfinementRoleFloorDigest(m.floor), SecretID: resource.SecretID, Purpose: resource.Purpose, ObjectHash: resource.ObjectHash}}
	policy := Policy{Version: 2, Authorities: map[string]Authority{"approver": authority}}
	writeBootstrapTestJSON(t, document.GrantPolicyPath, policy)
	writeBootstrapTestJSON(t, document.ConfinementPolicyPath, m.cfg)
	loaded, err := LoadBootstrapPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Release.Policy.Authorities["approver"].Floors) != 0 || len(loaded.Release.Policy.Authorities["approver"].RoleFloors) != 1 {
		t.Fatal("pre-process floor became a wildcard manifest permission")
	}
	for name, public := range map[string]ed25519.PublicKey{"launcher": m.cfg.LauncherKeys[m.floor.LauncherSigner], "binding": m.cfg.BindingKeys["deployer"], "policy": m.cfg.PolicyKeys["reviewer"]} {
		t.Run(name, func(t *testing.T) {
			changed := authority
			changed.PublicKey = public
			writeBootstrapTestJSON(t, document.GrantPolicyPath, Policy{Version: 2, Authorities: map[string]Authority{"approver": changed}})
			if _, err := LoadBootstrapPolicy(path); err == nil {
				t.Fatal("deployment/launcher/reviewer key also authorized secret grants")
			}
		})
	}
}
