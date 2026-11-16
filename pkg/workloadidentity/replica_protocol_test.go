package workloadidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type replicaProtocolFixture struct {
	at                    time.Time
	policy                ReplicaTrustPolicy
	policyKey, bindingKey ed25519.PrivateKey
	generation            SignedGenerationApprovalV2
	role                  SignedRoleStateV2
	binding               SignedLifetimeBindingV2
	mode                  SignedReplicaModeTransitionV2
	lease                 SignedReplicaAuthorizationLeaseV3
	roleLease             SignedRoleAuthorizationLeaseV2
}

func newReplicaProtocolFixture(t *testing.T) replicaProtocolFixture {
	t.Helper()
	f := replicaProtocolFixture{at: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC), policyKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32)), bindingKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))}
	target := ReplicaTarget{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "reader"}}
	fence := ReplicaFence{StoreInstance: strings.Repeat("a", 64), ExpectedRevision: 9007199254740993, ExpectedHash: strings.Repeat("b", 64)}
	gen := GenerationApprovalV2{Version: 2, Target: target, RoleEpoch: 7, Generation: 9007199254740993, DeploymentDigest: "sha256:" + strings.Repeat("c", 64), UID: 10001, GID: 10001, ConfinementFloorDigest: strings.Repeat("d", 64), HelperSHA256: strings.Repeat("e", 64), AppSHA256: strings.Repeat("f", 64), CgroupIDs: []uint64{17, 18}, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}
	var err error
	f.generation, err = SignGenerationApprovalV2(gen, "policy", f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	ref := ReplicaGenerationRef{Generation: gen.Generation, Digest: HashGenerationApprovalV2(f.generation)}
	f.role, err = SignRoleStateV2(RoleStateV2{Version: 2, Target: target, RoleEpoch: 7, Sequence: 1, Action: "allow", GenerationHighWater: gen.Generation, AllowedGenerations: []ReplicaGenerationRef{ref}, Fence: fence, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}, "policy", f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	proc := ProcessRef{PID: 1234, StartBootNS: 9007199254740995, CgroupID: 17}
	f.binding, err = SignLifetimeBindingV2(LifetimeBindingV2{Version: 2, Target: target, RoleEpoch: 7, BindingID: strings.Repeat("1", 64), Generation: gen.Generation, GenerationDigest: ref.Digest, DeploymentDigest: gen.DeploymentDigest, Process: proc, StartTicks: 98765, UID: gen.UID, GID: gen.GID, SessionNonce: strings.Repeat("2", 64), Sequence: 1, Action: "bind", Fence: fence, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}, "binding", f.bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	f.mode, err = SignReplicaModeTransitionV2(ReplicaModeTransitionV2{Version: 2, Target: target, RoleEpoch: 7, From: "legacy_v1", To: "replica_v2", LegacyHash: strings.Repeat("3", 64), Fence: fence, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}, "policy", f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	f.lease, err = SignReplicaAuthorizationLeaseV3(ReplicaAuthorizationLeaseV3{Version: 3, Target: target, RoleEpoch: 7, BindingID: f.binding.Payload.BindingID, Generation: gen.Generation, GenerationDigest: ref.Digest, LifetimeDigest: HashLifetimeBindingV2(f.binding), OriginDigest: strings.Repeat("4", 64), Process: proc, SessionNonce: f.binding.Payload.SessionNonce, LeaseSequence: 1, Fence: fence, IssuedAt: f.at, NotBefore: f.at, ExpiresAt: f.at.Add(time.Hour)}, "binding", f.bindingKey)
	if err != nil {
		t.Fatal(err)
	}
	f.roleLease, err = SignRoleAuthorizationLeaseV2(RoleAuthorizationLeaseV2{Version: 2, Target: target, RoleEpoch: 7, RoleStateHash: HashRoleStateV2(f.role), RoleStateSequence: 1, GenerationHighWater: gen.Generation, AllowedGenerations: []ReplicaGenerationRef{ref}, LeaseSequence: 1, Fence: fence, IssuedAt: f.at, NotBefore: f.at, ExpiresAt: f.at.Add(time.Hour)}, "policy", f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	floor := ReplicaTrustFloor{Target: target, RoleEpoch: 7, Generations: []ReplicaGenerationFloor{{Generation: gen.Generation, GenerationDigest: ref.Digest, DeploymentDigest: gen.DeploymentDigest, UID: gen.UID, GID: gen.GID, ConfinementFloorDigest: gen.ConfinementFloorDigest, HelperSHA256: gen.HelperSHA256, AppSHA256: gen.AppSHA256, CgroupIDs: []uint64{17, 18}}}}
	f.policy = ReplicaTrustPolicy{Version: 2, Keys: map[string]ReplicaTrustGrant{"policy": {PublicKey: f.policyKey.Public().(ed25519.PublicKey), Purposes: []ReplicaPurpose{ReplicaPurposeRole, ReplicaPurposeGeneration, ReplicaPurposeMode, ReplicaPurposeRoleLease}, Floors: []ReplicaTrustFloor{floor}, MaxValidity: time.Hour, NotBefore: f.at.Add(-time.Hour), NotAfter: f.at.Add(24 * time.Hour)}, "binding": {PublicKey: f.bindingKey.Public().(ed25519.PublicKey), Purposes: []ReplicaPurpose{ReplicaPurposeBinding, ReplicaPurposeLease}, Floors: []ReplicaTrustFloor{floor}, MaxValidity: time.Hour, NotBefore: f.at.Add(-time.Hour), NotAfter: f.at.Add(24 * time.Hour)}}}
	return f
}

func TestReplicaProtocolAllPurposeRoundTripsAndExactLargeIntegers(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	checks := []struct {
		name  string
		value any
		check func([]byte) error
	}{
		{"generation", f.generation, func(b []byte) error {
			s, e := DecodeGenerationApprovalV2(b)
			if e != nil {
				return e
			}
			return VerifyGenerationApprovalV2(s, f.policy, f.at)
		}},
		{"role", f.role, func(b []byte) error {
			s, e := DecodeRoleStateV2(b)
			if e != nil {
				return e
			}
			return VerifyRoleStateV2(s, f.policy, f.at)
		}},
		{"binding", f.binding, func(b []byte) error {
			s, e := DecodeLifetimeBindingV2(b)
			if e != nil {
				return e
			}
			return VerifyLifetimeBindingV2(s, f.policy, f.at)
		}},
		{"mode", f.mode, func(b []byte) error {
			s, e := DecodeReplicaModeTransitionV2(b)
			if e != nil {
				return e
			}
			return VerifyReplicaModeTransitionV2(s, f.policy, f.at)
		}},
		{"lease", f.lease, func(b []byte) error {
			s, e := DecodeReplicaAuthorizationLeaseV3(b)
			if e != nil {
				return e
			}
			return VerifyReplicaAuthorizationLeaseV3(s, f.policy, f.at)
		}},
		{"rolelease", f.roleLease, func(b []byte) error {
			s, e := DecodeRoleAuthorizationLeaseV2(b)
			if e != nil {
				return e
			}
			return VerifyRoleAuthorizationLeaseV2(s, f.policy, f.at)
		}},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			raw, e := json.Marshal(tc.value)
			if e != nil {
				t.Fatal(e)
			}
			if e = tc.check(raw); e != nil {
				t.Fatal(e)
			}
		})
	}
	raw, _ := json.Marshal(f.binding)
	s, err := DecodeLifetimeBindingV2(raw)
	if err != nil || s.Payload.Generation != 9007199254740993 || s.Payload.Process.StartBootNS != 9007199254740995 || s.Payload.Fence.ExpectedRevision != 9007199254740993 {
		t.Fatal("uint64 precision lost", err)
	}
	initial := HashLifetimeBindingV2(f.binding)
	changed := f.binding
	changed.Signature = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 64))
	if HashLifetimeBindingV2(changed) != initial {
		t.Fatal("digest includes replaceable signature bytes")
	}
	changed.Signer = "other"
	if HashLifetimeBindingV2(changed) == initial {
		t.Fatal("digest does not bind signer")
	}
}

func TestReplicaProtocolStrictDecodeRejectsAmbiguousAndMixedWire(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	raw, _ := json.Marshal(f.binding)
	mutations := map[string][]byte{
		"unknown":          bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"unknown":1,`), 1),
		"duplicate":        bytes.Replace(raw, []byte(`"signer":"binding"`), []byte(`"signer":"binding","signer":"policy"`), 1),
		"escapedduplicate": bytes.Replace(raw, []byte(`"signer":"binding"`), []byte(`"signer":"binding","\u0073igner":"binding"`), 1),
		"casealias":        bytes.Replace(raw, []byte(`"node_id":"node"`), []byte(`"node_id":"node","NODE_ID":"node"`), 1),
		"null":             bytes.Replace(raw, []byte(`"previous_hash":""`), []byte(`"previous_hash":null`), 1),
		"wrongversion":     bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":1`), 1),
		"upperhex":         bytes.Replace(raw, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("A", 64)), 1),
		"trailing":         append(append([]byte{}, raw...), []byte(` {}`)...),
		"oversized":        bytes.Repeat([]byte(" "), MaxReplicaProtocolBytes+1),
	}
	legacy, _ := json.Marshal(SignedManifest{Manifest: Manifest{Version: 1}})
	mutations["legacy"] = legacy
	for name, data := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, e := DecodeLifetimeBindingV2(data); e == nil {
				t.Fatal("ambiguous/mixed encoding accepted")
			}
		})
	}
	if _, e := DecodeReplicaAuthorizationLeaseV3(raw); e == nil {
		t.Fatal("binding accepted as lease")
	}
}

func TestReplicaProtocolExactDelegationAndKeyPurposeDeny(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	for _, name := range []string{"unknownsigner", "wrongpurpose", "crossscope", "wrongboot", "wrongepoch", "wrongcgroup", "wronguid", "wronggenerationdigest", "keyalias", "duration", "badkey", "badfloor"} {
		t.Run(name, func(t *testing.T) {
			p, err := cloneReplicaTrustPolicy(f.policy)
			if err != nil {
				t.Fatal(err)
			}
			s := f.binding
			switch name {
			case "unknownsigner":
				s.Signer = "missing"
			case "wrongpurpose":
				g := p.Keys["binding"]
				g.Purposes = []ReplicaPurpose{ReplicaPurposeLease}
				p.Keys["binding"] = g
			case "crossscope":
				s.Payload.Target.Scope.Tenant = "victim"
			case "wrongboot":
				s.Payload.Target.BootID = "11111111-1111-1111-1111-111111111111"
			case "wrongepoch":
				s.Payload.RoleEpoch++
			case "wrongcgroup":
				s.Payload.Process.CgroupID = 19
			case "wronguid":
				s.Payload.UID++
			case "wronggenerationdigest":
				s.Payload.GenerationDigest = strings.Repeat("0", 64)
			case "keyalias":
				g := p.Keys["binding"]
				g.PublicKey = f.policyKey.Public().(ed25519.PublicKey)
				p.Keys["binding"] = g
			case "duration":
				g := p.Keys["binding"]
				g.MaxValidity = time.Minute
				p.Keys["binding"] = g
			case "badkey":
				g := p.Keys["binding"]
				g.PublicKey = nil
				p.Keys["binding"] = g
			case "badfloor":
				g := p.Keys["binding"]
				g.Floors[0].Generations[0].CgroupIDs = nil
				p.Keys["binding"] = g
			}
			if name == "crossscope" || name == "wrongboot" || name == "wrongepoch" || name == "wrongcgroup" || name == "wronguid" || name == "wronggenerationdigest" {
				s.Signature, err = replicaProtocolSign(ReplicaPurposeBinding, s.Payload, s.Signer, f.bindingKey)
				if err != nil {
					t.Fatal(err)
				}
			}
			if VerifyLifetimeBindingV2(s, p, f.at) == nil {
				t.Fatal("out-of-floor intent accepted")
			}
		})
	}
	// A valid signature over another purpose is not usable under this domain.
	s := f.binding
	raw, _ := replicaProtocolPayload(ReplicaPurposeLease, s.Payload, s.Signer)
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.bindingKey, raw))
	if VerifyLifetimeBindingV2(s, f.policy, f.at) == nil {
		t.Fatal("cross-purpose signature accepted")
	}
}

func TestReplicaProtocolTimesTerminalShapesAndImmutableOrigin(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	for _, at := range []time.Time{time.Time{}, f.at.Add(-time.Nanosecond), f.at.Add(time.Hour)} {
		if VerifyLifetimeBindingV2(f.binding, f.policy, at) == nil {
			t.Fatal("inactive time accepted")
		}
	}
	p := f.binding.Payload
	p.Action = "revoke"
	p.Sequence = 2
	p.PreviousHash = HashLifetimeBindingV2(f.binding)
	p.InitialDigest = HashLifetimeBindingV2(f.binding)
	revoke, e := SignLifetimeBindingV2(p, "binding", f.bindingKey)
	if e != nil || VerifyLifetimeBindingV2(revoke, f.policy, f.at) != nil {
		t.Fatal("terminal revoke syntax denied", e)
	}
	if HashLifetimeBindingV2(revoke) == p.InitialDigest {
		t.Fatal("lifecycle transition overwrote origin digest")
	}
	p.Sequence = 3
	if _, e := SignLifetimeBindingV2(p, "binding", f.bindingKey); e == nil {
		t.Fatal("arbitrary postrevoke sequence accepted")
	}
	role := f.role.Payload
	role.Action = "revoke"
	role.AllowedGenerations = []ReplicaGenerationRef{}
	if _, e := SignRoleStateV2(role, "policy", f.policyKey); e != nil {
		t.Fatal("valid role revoke shape", e)
	}
	lease := f.lease.Payload
	lease.NotBefore = f.at.Add(time.Minute)
	s, e := SignReplicaAuthorizationLeaseV3(lease, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if VerifyReplicaAuthorizationLeaseV3(s, f.policy, f.at) == nil || VerifyReplicaAuthorizationLeaseV3(s, f.policy, lease.NotBefore) != nil {
		t.Fatal("lease not-before ignored")
	}
	lease.Version = 2
	if _, e := SignReplicaAuthorizationLeaseV3(lease, "binding", f.bindingKey); e == nil {
		t.Fatal("legacy version silently upgraded")
	}
}

func TestReplicaProtocolInputMutationAndSiblingDoNotChangeOrigin(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	original := HashGenerationApprovalV2(f.generation)
	p := f.generation.Payload
	p.CgroupIDs = append([]uint64(nil), p.CgroupIDs...)
	s, e := SignGenerationApprovalV2(p, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	p.CgroupIDs[0] = 999
	if HashGenerationApprovalV2(s) != original {
		t.Fatal("signer retained mutable caller slice")
	}
	a := HashLifetimeBindingV2(f.binding)
	b := f.binding.Payload
	b.BindingID = strings.Repeat("9", 64)
	b.Process.PID++
	b.Process.CgroupID = 18
	b.SessionNonce = strings.Repeat("8", 64)
	sibling, e := SignLifetimeBindingV2(b, "binding", f.bindingKey)
	if e != nil || VerifyLifetimeBindingV2(sibling, f.policy, f.at) != nil {
		t.Fatal("exact approved sibling syntax denied", e)
	}
	if HashLifetimeBindingV2(f.binding) != a || HashLifetimeBindingV2(sibling) == a {
		t.Fatal("sibling changed immutable initial identity")
	}
	// This proves stable message identity only; simultaneous live ledger/kernel
	// eligibility belongs to separate state and disposable-kernel acceptance.
}

func TestReplicaProtocolHistoricalSignaturesDoNotKeepRetiredAuthorityCurrent(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	p, err := cloneReplicaTrustPolicy(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	g := p.Keys["binding"]
	g.RetiredAt = f.at.Add(time.Minute)
	p.Keys["binding"] = g
	if err := VerifyLifetimeBindingV2(f.binding, p, f.at); err != nil {
		t.Fatal("historical acceptance no longer auditable", err)
	}
	if err := VerifyLifetimeBindingV2(f.binding, p, g.RetiredAt); err == nil {
		t.Fatal("backdated payload retained retired signing authority")
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeBinding, f.binding.Payload.Target, 7, f.binding.Payload.GenerationDigest, g.RetiredAt); err == nil {
		t.Fatal("retired historical origin remains current")
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeBinding, f.binding.Payload.Target, 7, f.binding.Payload.GenerationDigest, f.at); err != nil {
		t.Fatal(err)
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeRole, f.binding.Payload.Target, 7, "", f.at); err == nil {
		t.Fatal("current key escaped purpose")
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeBinding, f.binding.Payload.Target, 7, "", f.at); err == nil {
		t.Fatal("current key escaped exact generation")
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeBinding, f.binding.Payload.Target, 7, strings.Repeat("0", 64), f.at); err == nil {
		t.Fatal("current key escaped generation delegation")
	}
	// Authority liveness alone deliberately does not re-check the old payload's
	// operation TTL. Current ledger leases remain a separate mandatory gate.
	g.RetiredAt = time.Time{}
	p.Keys["binding"] = g
	if err := VerifyLifetimeBindingV2(f.binding, p, f.at.Add(2*time.Hour)); err == nil {
		t.Fatal("expired binding intent accepted as current payload")
	}
	if err := ReplicaAuthorityCurrent(p, "binding", ReplicaPurposeBinding, f.binding.Payload.Target, 7, f.binding.Payload.GenerationDigest, f.at.Add(2*time.Hour)); err != nil {
		t.Fatal("key liveness was conflated with historical payload TTL", err)
	}
	for _, mode := range []string{"before", "after", "retiredearly", "retiredlate", "unbounded"} {
		t.Run(mode, func(t *testing.T) {
			q, _ := cloneReplicaTrustPolicy(f.policy)
			k := q.Keys["binding"]
			switch mode {
			case "before":
				k.NotBefore = time.Time{}
			case "after":
				k.NotAfter = k.NotBefore
			case "retiredearly":
				k.RetiredAt = k.NotBefore
			case "retiredlate":
				k.RetiredAt = k.NotAfter.Add(time.Second)
			case "unbounded":
				k.NotAfter = k.NotBefore.Add(367 * 24 * time.Hour)
			}
			q.Keys["binding"] = k
			if ValidateReplicaTrustPolicy(q) == nil {
				t.Fatal("malformed key lifecycle accepted")
			}
		})
	}
}

func TestReplicaProtocolSortedBoundedSetsAndNoImplicitVersionUpgrade(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	for _, ids := range [][]uint64{nil, {17, 17}, {18, 17}, {0, 17}} {
		p := f.generation.Payload
		p.CgroupIDs = ids
		if _, err := SignGenerationApprovalV2(p, "policy", f.policyKey); err == nil {
			t.Fatal("noncanonical cgroup set accepted", ids)
		}
	}
	p := f.binding.Payload
	p.Version = 1
	if _, err := SignLifetimeBindingV2(p, "binding", f.bindingKey); err == nil {
		t.Fatal("V1 payload silently upgraded")
	}
	p = f.binding.Payload
	p.Target.NodeID = "bad\x01node"
	if _, err := SignLifetimeBindingV2(p, "binding", f.bindingKey); err == nil {
		t.Fatal("control character identity accepted")
	}
	p = f.binding.Payload
	p.Target.NodeID = string([]byte{0xff})
	if _, err := SignLifetimeBindingV2(p, "binding", f.bindingKey); err == nil {
		t.Fatal("invalid UTF8 identity accepted")
	}
	role := f.role.Payload
	role.AllowedGenerations = append(role.AllowedGenerations, role.AllowedGenerations[0])
	role.OverlapExpiresAt = f.at.Add(time.Minute)
	if _, err := SignRoleStateV2(role, "policy", f.policyKey); err == nil {
		t.Fatal("duplicate generation set accepted")
	}
	role = f.role.Payload
	role.AllowedGenerations = append([]ReplicaGenerationRef{}, role.AllowedGenerations...)
	role.AllowedGenerations = append(role.AllowedGenerations, ReplicaGenerationRef{Generation: role.GenerationHighWater + 1, Digest: strings.Repeat("0", 64)})
	role.GenerationHighWater++
	role.OverlapExpiresAt = f.at.Add(time.Minute)
	if _, err := SignRoleStateV2(role, "policy", f.policyKey); err != nil {
		t.Fatal("explicit sorted overlap syntax denied", err)
	}
}

func TestReplicaProtocolProtectedPolicyStrictDecodeAndClone(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	raw, err := json.Marshal(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeReplicaTrustPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyLifetimeBindingV2(f.binding, p, f.at) != nil {
		t.Fatal("decoded exact authority lost")
	}
	for _, data := range [][]byte{
		bytes.Replace(raw, []byte(`"not_before":`), []byte(`"NOT_BEFORE":`), 1),
		bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1),
		bytes.Replace(raw, []byte(`"keys":{`), []byte(`"keys":{"intruder":{"unknown":true},`), 1),
		bytes.Repeat([]byte(" "), MaxReplicaTrustPolicyBytes+1),
	} {
		if _, err := DecodeReplicaTrustPolicy(data); err == nil {
			t.Fatal("ambiguous/unbounded protected policy accepted")
		}
	}
	clone, err := cloneReplicaTrustPolicy(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	g := clone.Keys["binding"]
	g.PublicKey[0] ^= 1
	g.Floors[0].Generations[0].CgroupIDs[0] = 999
	if VerifyLifetimeBindingV2(f.binding, f.policy, f.at) != nil {
		t.Fatal("cloned policy aliased source authority")
	}
}

func TestReplicaProtocolCryptographicallyValidMalformedIntentStillDenies(t *testing.T) {
	f := newReplicaProtocolFixture(t)
	for _, name := range []string{"badhex", "badsequence", "expired", "missingticks", "zeroUID", "wrongversion"} {
		t.Run(name, func(t *testing.T) {
			s := f.binding
			switch name {
			case "badhex":
				s.Payload.BindingID = strings.Repeat("A", 64)
			case "badsequence":
				s.Payload.Sequence = 2
				s.Payload.PreviousHash = strings.Repeat("1", 64)
			case "expired":
				s.Payload.ExpiresAt = f.at
			case "missingticks":
				s.Payload.StartTicks = 0
			case "zeroUID":
				s.Payload.UID = 0
			case "wrongversion":
				s.Payload.Version = 1
			}
			raw, err := replicaProtocolPayload(ReplicaPurposeBinding, s.Payload, s.Signer)
			if err != nil {
				t.Fatal(err)
			}
			s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.bindingKey, raw))
			if VerifyLifetimeBindingV2(s, f.policy, f.at) == nil {
				t.Fatal("signature admitted malformed authority")
			}
		})
	}
}
