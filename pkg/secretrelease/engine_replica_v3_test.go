package secretrelease

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func replicaResourcePolicyFixture(t *testing.T) (ReplicaResourcePolicy, SignedNativeGrantV3, time.Time) {
	t.Helper()
	signed, key, at := nativeGrantV3Fixture(t)
	g := signed.Grant
	floor := ReplicaResourceFloor{Target: g.Target, RoleEpoch: g.RoleEpoch, Generation: g.Generation, GenerationApprovalDigest: g.GenerationApprovalDigest, DeploymentDigest: g.DeploymentDigest, ConfinementFloorDigest: strings.Repeat("2", 64), SecretID: g.SecretID, Purpose: g.Purpose, ObjectHash: g.ObjectHash}
	p := ReplicaResourcePolicy{Version: 3, Authorities: map[string]ReplicaResourceAuthority{"resource": {PublicKey: key.Public().(ed25519.PublicKey), Floors: []ReplicaResourceFloor{floor}}}}
	return p, signed, at
}
func TestReplicaResourcePolicyCloneAndExactSignerFloor(t *testing.T) {
	p, signed, at := replicaResourcePolicyFixture(t)
	cloned, err := cloneReplicaResourcePolicy(p, signed.Grant.Target.NodeID, signed.Grant.Target.BootID)
	if err != nil {
		t.Fatal(err)
	}
	p.Authorities["resource"].Floors[0].SecretID = "mutated"
	p.Authorities["resource"].PublicKey[0] ^= 0xff
	if cloned.Authorities["resource"].Floors[0].SecretID == "mutated" {
		t.Fatal("cloned policy aliases caller floor")
	}
	if err := (&Engine{replicaPolicy: &cloned}).validateReplicaGrant(signed, at); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ReplicaResourcePolicy){
		"signer": func(p *ReplicaResourcePolicy) {
			delete(p.Authorities, "resource")
			p.Authorities["other"] = ReplicaResourceAuthority{PublicKey: cloned.Authorities["resource"].PublicKey, Floors: cloned.Authorities["resource"].Floors}
		},
		"target":     func(p *ReplicaResourcePolicy) { p.Authorities["resource"].Floors[0].Target.Scope.Tenant = "other" },
		"role-epoch": func(p *ReplicaResourcePolicy) { p.Authorities["resource"].Floors[0].RoleEpoch++ },
		"generation": func(p *ReplicaResourcePolicy) { p.Authorities["resource"].Floors[0].Generation++ },
		"confinement-floor": func(p *ReplicaResourcePolicy) {
			p.Authorities["resource"].Floors[0].ConfinementFloorDigest = strings.Repeat("9", 64)
		},
		"approval": func(p *ReplicaResourcePolicy) {
			p.Authorities["resource"].Floors[0].GenerationApprovalDigest = strings.Repeat("9", 64)
		},
		"deployment": func(p *ReplicaResourcePolicy) {
			p.Authorities["resource"].Floors[0].DeploymentDigest = "sha256:" + strings.Repeat("9", 64)
		},
		"secret":  func(p *ReplicaResourcePolicy) { p.Authorities["resource"].Floors[0].SecretID = "secret/other" },
		"purpose": func(p *ReplicaResourcePolicy) { p.Authorities["resource"].Floors[0].Purpose = "write-database" },
		"object": func(p *ReplicaResourcePolicy) {
			p.Authorities["resource"].Floors[0].ObjectHash = strings.Repeat("9", 64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, _ := cloneReplicaResourcePolicy(cloned, signed.Grant.Target.NodeID, signed.Grant.Target.BootID)
			mutate(&candidate)
			if err := (&Engine{replicaPolicy: &candidate}).validateReplicaGrant(signed, at); err == nil {
				t.Fatal("unapproved V3 resource grant accepted")
			}
		})
	}
	if _, err := cloneReplicaResourcePolicy(cloned, signed.Grant.Target.NodeID, "11111111-1111-4111-8111-111111111111"); err == nil {
		t.Fatal("policy for another boot accepted")
	}
}
func TestReplicaResourcePolicyRequiresExplicitTrustedBoundedAuthority(t *testing.T) {
	p, signed, _ := replicaResourcePolicyFixture(t)
	for name, change := range map[string]func(*ReplicaResourcePolicy){"zero-version": func(p *ReplicaResourcePolicy) { p.Version = 0 }, "empty": func(p *ReplicaResourcePolicy) { p.Authorities = nil }, "bad-key": func(p *ReplicaResourcePolicy) {
		a := p.Authorities["resource"]
		a.PublicKey = a.PublicKey[:2]
		p.Authorities["resource"] = a
	}, "bad-floor": func(p *ReplicaResourcePolicy) {
		a := p.Authorities["resource"]
		a.Floors[0].ObjectHash = "bad"
		p.Authorities["resource"] = a
	}} {
		t.Run(name, func(t *testing.T) {
			candidate, _ := cloneReplicaResourcePolicy(p, signed.Grant.Target.NodeID, signed.Grant.Target.BootID)
			change(&candidate)
			if _, err := cloneReplicaResourcePolicy(candidate, signed.Grant.Target.NodeID, signed.Grant.Target.BootID); err == nil {
				t.Fatal("invalid resource authority accepted")
			}
		})
	}
}
