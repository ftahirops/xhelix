// Fixed legacy wire vectors captured before replica protocol development.
// TEST KEY ONLY: seed bytes 00..1f, public key A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=.
// Canonical bytes, SHA256 and signatures were independently checked with
// Python cryptography Ed25519. No refresh flag or production key is involved.
// Do not replace these expectations to make a new wire version pass: use an
// isolated versioned API/domain and an explicit migration instead.
package workloadidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

const legacyGoldenWorkloadBody = `{"manifest":{"version":1,"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app"},"generation":9007199254740995,"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"reader","action":"bind","sequence":1,"issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z","processes":[{"pid":44,"process_start_boot_ns":9007199254740993,"cgroup_id":18446744073709551615}]},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`
const legacyGoldenWorkloadHash = `06857cd6da7ac64051373e5576e8f238038ccf91502fcbb9fb77c1fb71bb6a1b`
const legacyGoldenWorkloadSignature = `ruZZzFkteRwUEOVNFSt6kUU1baETnM7TWpjJ6x1uBaFQp4yLim5TStb4DSTX4aQwjQVDrQyqmPVxnqKFCc5PAQ==`

func legacyGoldenIntentFixture(t *testing.T) (SignedManifest, ed25519.PrivateKey) {
	t.Helper()
	var signed SignedManifest
	if e := json.Unmarshal([]byte(legacyGoldenWorkloadBody), &signed); e != nil {
		t.Fatal(e)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	if got := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)); got != "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=" {
		t.Fatal("public test seed changed")
	}
	return signed, key
}
func TestLegacyGoldenWorkloadIntentV1Wire(t *testing.T) {
	unsigned, key := legacyGoldenIntentFixture(t)
	signed, e := Sign(unsigned.Manifest, unsigned.Signer, key)
	if e != nil {
		t.Fatal(e)
	}
	expected := append([]byte("xhelix.workload.intent.v1\x00"), []byte(legacyGoldenWorkloadBody)...)
	if got := payload(signed); !bytes.Equal(got, expected) {
		t.Fatalf("legacy workload canonical bytes/domain changed:\n%s", got)
	}
	if got := Hash(signed); got != legacyGoldenWorkloadHash {
		t.Fatalf("legacy workload hash changed: %s", got)
	}
	if signed.Signature != legacyGoldenWorkloadSignature {
		t.Fatalf("legacy workload signature changed: %s", signed.Signature)
	}
	policy := Policy{Version: 1, Signers: map[string]TrustGrant{signed.Signer: {PublicKey: key.Public().(ed25519.PublicKey), Floors: []Floor{{Scope: signed.Manifest.Scope, BootID: signed.Manifest.BootID, CgroupIDs: []uint64{18446744073709551615}}}}}}
	if e := verify(signed, policy, signed.Manifest.NodeID, signed.Manifest.IssuedAt.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
}
func TestLegacyGoldenWorkloadSignAlwaysProducesV1ButVerifierRejectsOtherWireVersions(t *testing.T) {
	unsigned, key := legacyGoldenIntentFixture(t)
	// Legacy Sign is a V1 constructor, not a generic protocol-version dispatcher.
	for _, version := range []int{-1, 0, 1, 2, 3, 99} {
		m := unsigned.Manifest
		m.Version = version
		signed, e := Sign(m, unsigned.Signer, key)
		if e != nil {
			t.Fatalf("legacy V1 constructor input %d: %v", version, e)
		}
		if signed.Manifest.Version != 1 || signed.Signature != legacyGoldenWorkloadSignature || Hash(signed) != legacyGoldenWorkloadHash {
			t.Fatalf("legacy normalization changed for input version %d", version)
		}
	}
	for _, version := range []int{-1, 0, 2, 3, 99} {
		m := unsigned.Manifest
		m.Version = version
		if e := m.validate(m.IssuedAt); e == nil {
			t.Fatalf("legacy wire parser accepted version %d", version)
		}
		wire := unsigned
		wire.Manifest = m
		wire.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload(wire)))
		policy := Policy{Version: 1, Signers: map[string]TrustGrant{wire.Signer: {PublicKey: key.Public().(ed25519.PublicKey), Floors: []Floor{{Scope: m.Scope, BootID: m.BootID, CgroupIDs: []uint64{18446744073709551615}}}}}}
		if e := verify(wire, policy, m.NodeID, m.IssuedAt.Add(time.Second)); e == nil {
			t.Fatalf("legacy verifier admitted cryptographically signed unsupported wire version %d", version)
		}
	}
}

const legacyGoldenRevokeBody = `{"manifest":{"version":1,"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app","role":"reader"},"generation":9007199254740995,"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"reader","action":"revoke","sequence":2,"previous_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z","processes":null},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`
const legacyGoldenRevokeHash = `784e9eaa992c75e3ba6edf34e6152db0ecbf954b77d6a2e49b5d0e3d753e75e3`
const legacyGoldenRevokeSignature = `oIE4Uy6D9+RCpH7Jx5Hug+Cl3t/iB07V0ajUwDPUlvUf0nRf+VyrhbCkv45ZdkkU23sqbiMLXEnaF1gSyR/gBw==`

func TestLegacyGoldenWorkloadRevokeV1WireAndNilProcessNormalization(t *testing.T) {
	_, key := legacyGoldenIntentFixture(t)
	for _, processes := range [][]ProcessRef{nil, {}} {
		var unsigned SignedManifest
		if e := json.Unmarshal([]byte(legacyGoldenRevokeBody), &unsigned); e != nil {
			t.Fatal(e)
		}
		unsigned.Manifest.Processes = processes
		signed, e := Sign(unsigned.Manifest, unsigned.Signer, key)
		if e != nil {
			t.Fatal(e)
		}
		expected := append([]byte("xhelix.workload.intent.v1\x00"), []byte(legacyGoldenRevokeBody)...)
		if !bytes.Equal(payload(signed), expected) || Hash(signed) != legacyGoldenRevokeHash || signed.Signature != legacyGoldenRevokeSignature {
			t.Fatal("legacy revoke bytes/hash/signature or empty-process normalization changed")
		}
	}
}
