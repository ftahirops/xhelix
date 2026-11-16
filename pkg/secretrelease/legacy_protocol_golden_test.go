// Fixed legacy wire vectors captured before replica protocol development.
// TEST KEY ONLY: seed bytes 00..1f, public key A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=.
// Canonical bytes, SHA256 and signatures were independently checked with
// Python cryptography Ed25519. No refresh flag or production key is involved.
// Do not replace these expectations to make a new wire version pass: use an
// isolated versioned API/domain and an explicit migration instead.
package secretrelease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/model"
)

type legacyWireGolden struct{ body, domain, digest, signature string }

var legacyGoldenGrantV1 = legacyWireGolden{
	body:      `{"grant":{"version":1,"binding":{"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app","role":"reader"},"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":9007199254740995,"manifest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uid":10001,"secret_id":"db/reader","purpose":"query\u003c\u003e\u0026\u2028","object_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},"process":{"pid":44,"process_start_boot_ns":9007199254740993,"cgroup_id":18446744073709551615},"nonce":"44444444444444444444444444444444","issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z"},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`,
	domain:    `xhelix.secret.release-grant.v1`,
	digest:    `3a075bb02cb6370de2cff64468b75f7a12c69e6b9fed1f6ac66fd166dd306f5b`,
	signature: `Q2S0Dz/vUdv1fOnN3Z7iQmjXMz95tCC0ffERviDqu06g7MAA9YK+ZG1HnvBMxf2VtH+gKvU7TuWifgQmuu6rDQ==`,
}
var legacyGoldenGrantV2 = legacyWireGolden{
	body:      `{"grant":{"role_floor_digest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","version":2,"binding":{"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app","role":"reader"},"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","generation":9007199254740995,"manifest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uid":10001,"secret_id":"db/reader","purpose":"query\u003c\u003e\u0026\u2028","object_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},"process":{"pid":44,"process_start_boot_ns":9007199254740993,"cgroup_id":18446744073709551615},"nonce":"44444444444444444444444444444444","issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z"},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`,
	domain:    `xhelix.secret.release-grant.v2`,
	digest:    `c44ca756107fbe8ae111cf48328116300e065be613c6c09934cd1b585db7b0f4`,
	signature: `LcHgp8u6qETmAHsKEt7BfxVMRsbm0oayuI/NaGL71GqpVklh65scL1Ki9BKE6TbDNZ8xnXpNRmHm+a/9e+rjBg==`,
}
var legacyGoldenReceiptV1 = legacyWireGolden{
	body:      `{"launch":{"version":1,"binding":{"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app","role":"reader"},"generation":9007199254740995,"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","manifest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uid":10001},"process":{"pid":44,"process_start_boot_ns":9007199254740993,"cgroup_id":18446744073709551615},"start_ticks":9007199254741001,"policy_digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","method":"xhelix.pre-exec-single-thread-inherit.v1","issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z"},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`,
	domain:    `xhelix.confinement.launch-signature.v1`,
	digest:    `66dedf6d6bedd4aa98bc9d664ddec3cc93485bb88caa2f0d2cc0bb6f295aad9b`,
	signature: `o7w3nluvr7spNGlMdSo2qmjhNkPUm83KNc1t/AF5Wgi+frj0R5r22vdJkP1oYdSt7UZvQbvY9AOV3aZFP81ODA==`,
}
var legacyGoldenReceiptV2 = legacyWireGolden{
	body:      `{"launch":{"version":2,"binding":{"node_id":"node\u003c\u003e\u0026\u2028","boot_id":"11111111-1111-4111-8111-111111111111","scope":{"organization":"org\u003c\u003e\u0026\u2028","tenant":"tenant","application":"app","role":"reader"},"generation":9007199254740995,"deployment_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","manifest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uid":10001},"process":{"pid":44,"process_start_boot_ns":9007199254740993,"cgroup_id":18446744073709551615},"start_ticks":9007199254741001,"policy_digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","method":"xhelix.measured-pinned-exec.v2","issued_at":"2026-11-15T12:34:56.123456789Z","expires_at":"2026-11-15T12:44:56.123456789Z","evidence":{"parent_process":{"pid":42,"process_start_boot_ns":9007199254740900,"cgroup_id":11},"parent_start_ticks":9007199254740900,"watchdog_process":{"pid":43,"process_start_boot_ns":9007199254740901,"cgroup_id":11},"watchdog_start_ticks":9007199254740901,"watchdog_exe_device":2049,"watchdog_exe_inode":9007199254740999,"floor_digest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","binding_digest":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","session_nonce":"3333333333333333333333333333333333333333333333333333333333333333","helper_sha256":"1111111111111111111111111111111111111111111111111111111111111111","app_sha256":"2222222222222222222222222222222222222222222222222222222222222222","exe_device":2049,"exe_inode":9007199254740997,"real_uid":10001,"effective_uid":10001,"saved_uid":10001,"filesystem_uid":10001,"real_gid":10002,"effective_gid":10002,"saved_gid":10002,"filesystem_gid":10002,"no_new_privileges":true,"cap_effective":0,"cap_permitted":0,"cap_inheritable":0,"cap_ambient":0,"cap_bounding":0,"exec_method":"execveat-pinned-elf.v1"}},"signer":"fixture\u003c\u003e\u0026\u2028","signature":""}`,
	domain:    `xhelix.confinement.launch-signature.v2`,
	digest:    `36c1cd98c6b81391ef34a340b270af1f0ec008daa39117c7117f3bc474a1a9e5`,
	signature: `10r82sT8KziQQiSqPXQabOE2wPrvdEF23mKsDndMb7aemgwHBr0QyR7DoiIAno3yKcgpMUV1lhwl7IVMiNC+Aw==`,
}

const legacyGoldenCapabilityID = `a4f0b73dc513603fdd707552ec9ee8832b15558a7127d6f4ce565255534a6658`

func legacyGoldenSecretKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=" {
		t.Fatal("public fixture seed changed")
	}
	return key
}
func legacyGoldenGrant(t *testing.T, vector legacyWireGolden) SignedGrant {
	t.Helper()
	var unsigned SignedGrant
	if e := json.Unmarshal([]byte(vector.body), &unsigned); e != nil {
		t.Fatal(e)
	}
	signed, e := Sign(unsigned.Grant, unsigned.Signer, legacyGoldenSecretKey(t))
	if e != nil {
		t.Fatal(e)
	}
	return signed
}
func legacyGoldenCheck(t *testing.T, v legacyWireGolden, actual []byte, signature string) {
	t.Helper()
	expected := append([]byte(v.domain+"\x00"), []byte(v.body)...)
	if !bytes.Equal(actual, expected) {
		t.Fatalf("legacy canonical bytes/domain changed:\n%s", actual)
	}
	sum := sha256.Sum256(actual)
	if hex.EncodeToString(sum[:]) != v.digest {
		t.Fatal("legacy canonical hash changed")
	}
	if signature != v.signature {
		t.Fatalf("legacy signature changed: %s", signature)
	}
	sig, e := base64.StdEncoding.DecodeString(v.signature)
	if e != nil {
		t.Fatal(e)
	}
	if !ed25519.Verify(legacyGoldenSecretKey(t).Public().(ed25519.PublicKey), expected, sig) {
		t.Fatal("fixed vector no longer verifies")
	}
}
func TestLegacyGoldenNativeGrantV1V2Wire(t *testing.T) {
	for _, vector := range []legacyWireGolden{legacyGoldenGrantV1, legacyGoldenGrantV2} {
		signed := legacyGoldenGrant(t, vector)
		legacyGoldenCheck(t, vector, payload(signed), signed.Signature)
		if ID(signed) != legacyGoldenCapabilityID {
			t.Fatalf("single-use legacy identity changed: %s", ID(signed))
		}
	}
}
func TestLegacyGoldenCapabilityIdentityDoesNotPartitionNonceByWireVersionOrBody(t *testing.T) {
	original := legacyGoldenGrant(t, legacyGoldenGrantV1)
	for _, version := range []int{-1, 0, 1, 2, 3, 99} {
		changed := original
		changed.Grant.Version = version
		changed.Grant.RoleFloorDigest = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
		changed.Grant.Binding.Scope.Tenant = "another-tenant"
		changed.Grant.Binding.SecretID = "db/admin"
		if ID(changed) != legacyGoldenCapabilityID {
			t.Fatalf("version/body change %d partitioned one logical capability nonce", version)
		}
	}
	// ID is only a consumption key; these unsupported/mutated objects are not
	// signed or admitted. Sign and the real engine still reject invalid input.
}
func TestLegacyGoldenLaunchReceiptV1V2Wire(t *testing.T) {
	for _, vector := range []legacyWireGolden{legacyGoldenReceiptV1, legacyGoldenReceiptV2} {
		var unsigned SignedConfinementLaunch
		if e := json.Unmarshal([]byte(vector.body), &unsigned); e != nil {
			t.Fatal(e)
		}
		signed, e := SignConfinementLaunch(unsigned.Launch, unsigned.Signer, legacyGoldenSecretKey(t))
		if e != nil {
			t.Fatal(e)
		}
		signature := signed.Signature
		signed.Signature = ""
		actualDomain := confinementLaunchSignatureDomain(signed.Launch.Version)
		legacyGoldenCheck(t, vector, confinementPayload(actualDomain, signed), signature)
		wrongDomain := "xhelix.confinement.launch-signature.v2"
		if signed.Launch.Version == 2 {
			wrongDomain = "xhelix.confinement.launch-signature.v1"
		}
		sig, _ := base64.StdEncoding.DecodeString(signature)
		if ed25519.Verify(legacyGoldenSecretKey(t).Public().(ed25519.PublicKey), confinementPayload(wrongDomain, signed), sig) {
			t.Fatal("receipt signature crossed version domains")
		}
	}
}
func TestLegacyGoldenExplicitVersionAndDefaultRules(t *testing.T) {
	key := legacyGoldenSecretKey(t)
	v1 := legacyGoldenGrant(t, legacyGoldenGrantV1)
	for _, version := range []int{0, 1} {
		g := v1.Grant
		g.Version = version
		signed, e := Sign(g, v1.Signer, key)
		if e != nil || signed.Grant.Version != 1 || signed.Signature != legacyGoldenGrantV1.signature {
			t.Fatalf("legacy native default changed for %d: %v", version, e)
		}
	}
	for _, version := range []int{-1, 3, 99} {
		g := v1.Grant
		g.Version = version
		if _, e := Sign(g, v1.Signer, key); e == nil {
			t.Fatalf("legacy grant accepted unsupported version %d", version)
		}
	}
	mixed := v1.Grant
	mixed.RoleFloorDigest = legacyGoldenGrant(t, legacyGoldenGrantV2).Grant.RoleFloorDigest
	if _, e := Sign(mixed, v1.Signer, key); e == nil {
		t.Fatal("V1 grant silently accepted measured V2 field")
	}
	var receipt SignedConfinementLaunch
	if e := json.Unmarshal([]byte(legacyGoldenReceiptV1.body), &receipt); e != nil {
		t.Fatal(e)
	}
	for _, version := range []int{0, 1} {
		r := receipt.Launch
		r.Version = version
		signed, e := SignConfinementLaunch(r, receipt.Signer, key)
		if e != nil || signed.Launch.Version != 1 || signed.Signature != legacyGoldenReceiptV1.signature {
			t.Fatalf("legacy receipt default changed for %d: %v", version, e)
		}
	}
	for _, version := range []int{-1, 3, 99} {
		r := receipt.Launch
		r.Version = version
		if _, e := SignConfinementLaunch(r, receipt.Signer, key); e == nil {
			t.Fatalf("legacy receipt accepted unsupported version %d", version)
		}
	}
	var measured SignedConfinementLaunch
	if e := json.Unmarshal([]byte(legacyGoldenReceiptV2.body), &measured); e != nil {
		t.Fatal(e)
	}
	for _, version := range []int{0, 1} {
		r := measured.Launch
		r.Version = version
		if _, e := SignConfinementLaunch(r, measured.Signer, key); e == nil {
			t.Fatal("measured evidence silently downcast into V1 receipt")
		}
	}
}
func TestLegacyGoldenNonceConsumptionCannotBeReissuedAcrossNativeVersions(t *testing.T) {
	// Signatures/authority still require the real engine's independent checks.
	// This exercises the shared durable single-use identity after validation,
	// including preserving the first receipt when the other version differs.
	v1, v2 := legacyGoldenGrant(t, legacyGoldenGrantV1), legacyGoldenGrant(t, legacyGoldenGrantV2)
	if v1.Grant.Nonce != v2.Grant.Nonce || v1.Signature == v2.Signature {
		t.Fatal("fixture must have same nonce with distinct version signatures")
	}
	for index, order := range [][]SignedGrant{{v1, v2}, {v2, v1}} {
		journal, e := alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(t.TempDir(), "capability.sqlite")})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = journal.Close() })
		first := model.Alert{RuleID: "legacy.fixture", Event: model.Event{ID: [16]byte{1}, Time: order[0].Grant.IssuedAt, Raw: order[0], Tags: map[string]string{"durable_alert_id": legacyGoldenCapabilityID}}}
		second := model.Alert{RuleID: "legacy.fixture", Event: model.Event{ID: [16]byte{2}, Time: order[1].Grant.IssuedAt, Raw: order[1], Tags: map[string]string{"durable_alert_id": legacyGoldenCapabilityID}}}
		inserted, e := journal.AcceptFirst(context.Background(), ID(order[0]), first)
		if e != nil || !inserted {
			t.Fatalf("order %d first receipt: %v", index, e)
		}
		inserted, e = journal.AcceptFirst(context.Background(), ID(order[1]), second)
		if e != nil || inserted {
			t.Fatalf("order %d cross-version nonce acquired second receipt: %v", index, e)
		}
		rows, e := journal.Recent(context.Background(), 10)
		if e != nil || len(rows) != 1 || rows[0].ID != legacyGoldenCapabilityID {
			t.Fatalf("nonce receipts changed: %+v %v", rows, e)
		}
		expected, e := json.Marshal(first)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(rows[0].Alert, expected) {
			t.Fatal("cross-version replay overwrote first receipt")
		}
		if e := journal.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
