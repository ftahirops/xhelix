package workloadidentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func modeRecoveryProtocolFixture(t *testing.T) (replicaProtocolFixture, SignedReplicaModeRecoveryV2, ed25519.PrivateKey) {
	t.Helper()
	f := newReplicaProtocolFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, 32))
	grant := f.policy.Keys["policy"]
	grant.PublicKey = key.Public().(ed25519.PublicKey)
	grant.Purposes = []ReplicaPurpose{ReplicaPurposeModeRecovery}
	grant.MaxValidity = MaxReplicaModeRecoveryLifetime
	f.policy.Keys["recovery"] = grant
	digest, e := ReplicaModeTransitionEnvelopeDigestV2(f.mode)
	if e != nil {
		t.Fatal(e)
	}
	p := ReplicaModeRecoveryV2{Version: 2, Target: f.mode.Payload.Target, RoleEpoch: f.mode.Payload.RoleEpoch, PriorTransitionDigest: digest, LegacyHash: f.mode.Payload.LegacyHash, WithdrawalDigest: strings.Repeat("6", 64), Fence: ReplicaFence{StoreInstance: f.mode.Payload.Fence.StoreInstance, ExpectedRevision: 9007199254740994, ExpectedHash: strings.Repeat("7", 64)}, IssuedAt: f.at, ExpiresAt: f.at.Add(10 * time.Minute)}
	s, e := SignReplicaModeRecoveryV2(p, "recovery", key)
	if e != nil {
		t.Fatal(e)
	}
	return f, s, key
}
func TestReplicaModeRecoveryProtocolRoundTripPurposeAndDomain(t *testing.T) {
	f, s, key := modeRecoveryProtocolFixture(t)
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodeReplicaModeRecoveryV2(raw)
	if e != nil {
		t.Fatal(e)
	}
	if got.Payload.Fence.ExpectedRevision != 9007199254740994 || !replicaMigrationEqual(got, s) {
		t.Fatal("strict codec lost exact recovery intent")
	}
	if e = VerifyReplicaModeRecoveryV2(got, f.policy, f.at); e != nil {
		t.Fatal(e)
	}
	unsigned := s
	unsigned.Signature = ""
	body, _ := json.Marshal(unsigned)
	want := append([]byte("xhelix.workload.mode_recovery.v2\x00"), body...)
	sig, _ := base64.StdEncoding.DecodeString(s.Signature)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), want, sig) {
		t.Fatal("recovery signature domain changed")
	}
	h := sha256.Sum256(want)
	if HashReplicaModeRecoveryV2(s) != hex.EncodeToString(h[:]) {
		t.Fatal("recovery hash not signing-domain bound")
	}
	wrong, _ := replicaProtocolPayload(ReplicaPurposeMode, s.Payload, s.Signer)
	forged := s
	forged.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, wrong))
	if VerifyReplicaModeRecoveryV2(forged, f.policy, f.at) == nil {
		t.Fatal("ordinary Mode domain signature authorized recovery")
	}
	if _, e = DecodeReplicaModeTransitionV2(raw); e == nil {
		t.Fatal("recovery reinterpreted as original Mode")
	}
	grant := f.policy.Keys["recovery"]
	grant.Purposes = []ReplicaPurpose{ReplicaPurposeMode}
	f.policy.Keys["recovery"] = grant
	if VerifyReplicaModeRecoveryV2(s, f.policy, f.at) == nil {
		t.Fatal("Mode-only authority gained recovery purpose")
	}
}
func TestReplicaModeRecoveryFullPriorEnvelopeDigestBindsSignatureAndPreservesHistoricalShape(t *testing.T) {
	f, _, _ := modeRecoveryProtocolFixture(t)
	digest, e := ReplicaModeTransitionEnvelopeDigestV2(f.mode)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(f.mode)
	want := sha256.Sum256(append([]byte("xhelix.workload.mode_transition-envelope-digest.v2\x00"), raw...))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatal("prior envelope digest omitted signature/domain")
	}
	changed := f.mode
	changed.Signature = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, ed25519.SignatureSize))
	other, e := ReplicaModeTransitionEnvelopeDigestV2(changed)
	if e != nil || other == digest || HashReplicaModeTransitionV2(changed) != HashReplicaModeTransitionV2(f.mode) {
		t.Fatal("full envelope digest failed to distinguish signature from old payload-only hash", e)
	}
	for _, signature := range []string{"", f.mode.Signature + "\n", strings.Repeat("A", 1<<20)} {
		bad := f.mode
		bad.Signature = signature
		if _, e = ReplicaModeTransitionEnvelopeDigestV2(bad); e == nil {
			t.Fatal("unbounded/noncanonical prior signature accepted")
		}
	}
	// No current authority/time argument exists: original signed Mode remains
	// historical evidence; coordinator independently verifies its acceptance.
	if _, e = ReplicaModeTransitionEnvelopeDigestV2(f.mode); e != nil {
		t.Fatal(e)
	}
}
func TestReplicaModeRecoveryMutationAndExactDelegation(t *testing.T) {
	f, s, _ := modeRecoveryProtocolFixture(t)
	changes := []func(*ReplicaModeRecoveryV2){
		func(p *ReplicaModeRecoveryV2) { p.Target.NodeID = "other" }, func(p *ReplicaModeRecoveryV2) { p.Target.BootID = "11234567-89ab-cdef-0123-456789abcdef" }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Organization = "other" }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Tenant = "other" }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Application = "other" }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Role = "other" }, func(p *ReplicaModeRecoveryV2) { p.RoleEpoch++ }, func(p *ReplicaModeRecoveryV2) { p.PriorTransitionDigest = strings.Repeat("8", 64) }, func(p *ReplicaModeRecoveryV2) { p.LegacyHash = strings.Repeat("8", 64) }, func(p *ReplicaModeRecoveryV2) { p.WithdrawalDigest = strings.Repeat("8", 64) }, func(p *ReplicaModeRecoveryV2) { p.Fence.StoreInstance = strings.Repeat("8", 64) }, func(p *ReplicaModeRecoveryV2) { p.Fence.ExpectedRevision++ }, func(p *ReplicaModeRecoveryV2) { p.Fence.ExpectedHash = strings.Repeat("8", 64) }, func(p *ReplicaModeRecoveryV2) { p.IssuedAt = p.IssuedAt.Add(-time.Second) }, func(p *ReplicaModeRecoveryV2) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
	}
	for i, change := range changes {
		bad := s
		change(&bad.Payload)
		if VerifyReplicaModeRecoveryV2(bad, f.policy, f.at) == nil {
			t.Fatalf("signed recovery field mutation %d admitted", i)
		}
	}
	grant := f.policy.Keys["recovery"]
	grant.Floors[0].RoleEpoch++
	f.policy.Keys["recovery"] = grant
	if VerifyReplicaModeRecoveryV2(s, f.policy, f.at) == nil {
		t.Fatal("recovery exceeded exact role epoch delegation")
	}
}
func TestReplicaModeRecoveryCurrentTimeRetirementAndMaterialSeparation(t *testing.T) {
	f, s, key := modeRecoveryProtocolFixture(t)
	for _, at := range []time.Time{f.at.Add(-time.Nanosecond), s.Payload.ExpiresAt, f.at.Add(time.Hour)} {
		if VerifyReplicaModeRecoveryV2(s, f.policy, at) == nil {
			t.Fatal("inactive recovery time admitted")
		}
	}
	grant := f.policy.Keys["recovery"]
	grant.RetiredAt = f.at.Add(time.Second)
	f.policy.Keys["recovery"] = grant
	if VerifyReplicaModeRecoveryV2(s, f.policy, f.at.Add(time.Second)) == nil {
		t.Fatal("retired recovery key authorized new append")
	}
	if e := VerifyReplicaModeRecoveryV2(s, f.policy, f.at); e != nil {
		t.Fatal("historical recovery acceptance erased", e)
	}
	grant.RetiredAt = time.Time{}
	grant.MaxValidity = time.Minute
	f.policy.Keys["recovery"] = grant
	if VerifyReplicaModeRecoveryV2(s, f.policy, f.at) == nil {
		t.Fatal("delegated lifetime ignored")
	}
	grant.MaxValidity = MaxReplicaModeRecoveryLifetime
	grant.NotBefore = f.at.Add(time.Second)
	f.policy.Keys["recovery"] = grant
	if VerifyReplicaModeRecoveryV2(s, f.policy, f.at.Add(2*time.Second)) == nil {
		t.Fatal("recovery backdated before key delegation")
	}
	grant.NotBefore = f.at.Add(-time.Hour)
	grant.PublicKey = f.bindingKey.Public().(ed25519.PublicKey)
	f.policy.Keys["recovery"] = grant
	wrong, e := SignReplicaModeRecoveryV2(s.Payload, s.Signer, f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if VerifyReplicaModeRecoveryV2(wrong, f.policy, f.at) == nil {
		t.Fatal("binding key material doubled as independent recovery authority")
	}
	_ = key
}
func TestReplicaModeRecoveryExplicitBoundsAndStrictCodec(t *testing.T) {
	f, s, key := modeRecoveryProtocolFixture(t)
	oversized := s
	oversized.Signature = strings.Repeat("A", 1<<20)
	if VerifyReplicaModeRecoveryV2(oversized, f.policy, f.at) == nil {
		t.Fatal("typed oversized signature accepted")
	}
	badPayloads := []func(*ReplicaModeRecoveryV2){func(p *ReplicaModeRecoveryV2) { p.Version = 0 }, func(p *ReplicaModeRecoveryV2) { p.Version = 3 }, func(p *ReplicaModeRecoveryV2) { p.RoleEpoch = 0 }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Role = "" }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Tenant = "bad\xff" }, func(p *ReplicaModeRecoveryV2) { p.PriorTransitionDigest = "" }, func(p *ReplicaModeRecoveryV2) { p.LegacyHash = strings.Repeat("A", 64) }, func(p *ReplicaModeRecoveryV2) { p.WithdrawalDigest = "z" }, func(p *ReplicaModeRecoveryV2) { p.Fence.StoreInstance = "" }, func(p *ReplicaModeRecoveryV2) { p.Fence.ExpectedRevision = math.MaxUint64 }, func(p *ReplicaModeRecoveryV2) {
		p.ExpiresAt = p.IssuedAt.Add(MaxReplicaModeRecoveryLifetime + time.Nanosecond)
	}, func(p *ReplicaModeRecoveryV2) { p.IssuedAt = p.IssuedAt.In(time.FixedZone("offset", 3600)) }, func(p *ReplicaModeRecoveryV2) { p.Target.Scope.Role = strings.Repeat("a", 1<<20) }}
	for i, change := range badPayloads {
		p := s.Payload
		change(&p)
		if _, e := SignReplicaModeRecoveryV2(p, s.Signer, key); e == nil {
			t.Fatalf("invalid recovery payload %d signed", i)
		}
	}
	raw, _ := json.Marshal(s)
	badJSON := [][]byte{nil, bytes.Repeat([]byte("a"), MaxReplicaProtocolBytes+1), []byte(strings.Replace(string(raw), `"payload":`, `"Payload":`, 1)), []byte(strings.Replace(string(raw), `"version":2`, `"version":2,"version":2`, 1)), []byte(strings.Replace(string(raw), `"target":{`, `"target":null,"unused":{`, 1)), []byte(strings.Replace(string(raw), `"role_epoch":7`, `"role_epoch":7.0`, 1)), append(append([]byte(nil), raw...), []byte(` {}`)...), []byte(strings.Replace(string(raw), `"node_id":"node"`, "\"node_id\":\"bad\xff\"", 1)), []byte(strings.Replace(string(raw), `"signature":`, `"unknown":true,"signature":`, 1))}
	for i, data := range badJSON {
		if _, e := DecodeReplicaModeRecoveryV2(data); e == nil {
			t.Fatalf("ambiguous recovery JSON %d accepted", i)
		}
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var payloadFields map[string]json.RawMessage
	_ = json.Unmarshal(fields["payload"], &payloadFields)
	delete(payloadFields, "withdrawal_digest")
	fields["payload"], _ = json.Marshal(payloadFields)
	missing, _ := json.Marshal(fields)
	if _, e := DecodeReplicaModeRecoveryV2(missing); e == nil {
		t.Fatal("missing withdrawal witness accepted")
	}
}
