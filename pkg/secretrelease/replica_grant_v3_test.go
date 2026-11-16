package secretrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeGrantV3Fixture(t *testing.T) (SignedNativeGrantV3, ed25519.PrivateKey, time.Time) {
	t.Helper()
	at := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{51}, 32))
	g := NativeGrantV3{Version: 3, Target: workloadidentity.ReplicaTarget{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}}, RoleEpoch: 9007199254740993, Generation: 9007199254740995, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), GenerationApprovalDigest: strings.Repeat("b", 64), ConfinementFloorDigest: strings.Repeat("2", 64), BindingID: strings.Repeat("c", 64), LifetimeAdmissionDigest: strings.Repeat("d", 64), VerifiedOriginDigest: strings.Repeat("e", 64), Process: workloadidentity.ProcessRef{PID: 1234, StartBootNS: 9007199254740997, CgroupID: 9007199254740999}, UID: 10001, SecretID: "secret/main", Purpose: "read-database", ObjectHash: strings.Repeat("f", 64), Nonce: strings.Repeat("1", 32), IssuedAt: at, ExpiresAt: at.Add(10 * time.Minute)}
	s, err := SignNativeGrantV3(g, "resource", key)
	if err != nil {
		t.Fatal(err)
	}
	return s, key, at
}

func TestNativeGrantV3RoundTripExactLargeIntegersAndLegacyNonceNamespace(t *testing.T) {
	s, key, at := nativeGrantV3Fixture(t)
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeNativeGrantV3(raw)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != s || decoded.Grant.RoleEpoch != 9007199254740993 || decoded.Grant.Generation != 9007199254740995 || decoded.Grant.Process.StartBootNS != 9007199254740997 || decoded.Grant.Process.CgroupID != 9007199254740999 {
		t.Fatal("V3 identity lost integer precision")
	}
	if err := VerifyNativeGrantV3(decoded, key.Public().(ed25519.PublicKey), at); err != nil {
		t.Fatal(err)
	}
	legacy := Grant{Version: 1, Binding: Binding{NodeID: s.Grant.Target.NodeID, BootID: s.Grant.Target.BootID, Scope: s.Grant.Target.Scope, DeploymentDigest: s.Grant.DeploymentDigest, Generation: s.Grant.Generation, ManifestHash: s.Grant.LifetimeAdmissionDigest, UID: s.Grant.UID, SecretID: s.Grant.SecretID, Purpose: s.Grant.Purpose, ObjectHash: s.Grant.ObjectHash}, Process: s.Grant.Process, Nonce: s.Grant.Nonce, IssuedAt: s.Grant.IssuedAt, ExpiresAt: s.Grant.ExpiresAt}
	for _, version := range []int{1, 2} {
		legacy.Version = version
		if version == 2 {
			legacy.RoleFloorDigest = strings.Repeat("2", 64)
		}
		old, err := Sign(legacy, s.Signer, key)
		if err != nil {
			t.Fatal(err)
		}
		if ID(old) != NativeGrantV3ID(s) {
			t.Fatal("new version created fresh capability nonce")
		}
		if old.Signature == s.Signature {
			t.Fatal("signature domain was reused")
		}
	}
	// Independent literal contract guards the metadata layout/domain too; the
	// existing legacy golden tests additionally protect old payload bytes.
	canonical := `{"Node":"node","Boot":"01234567-89ab-cdef-0123-456789abcdef","Signer":"resource","Nonce":"11111111111111111111111111111111"}`
	h := sha256.Sum256(append([]byte("xhelix.secret.release-id.v1\x00"), []byte(canonical)...))
	if NativeGrantV3ID(s) != hex.EncodeToString(h[:]) {
		t.Fatal("legacy consumption metadata contract changed")
	}
	changed := s
	changed.Grant.BindingID = strings.Repeat("3", 64)
	changed.Grant.Purpose = "different-purpose"
	changed.Grant.SecretID = "different-resource"
	changed.Grant.RoleEpoch++
	if NativeGrantV3ID(changed) != NativeGrantV3ID(s) {
		t.Fatal("replica/resource change reset consumption identity")
	}
	changed = s
	changed.Signer = "other"
	if NativeGrantV3ID(changed) == NativeGrantV3ID(s) {
		t.Fatal("signer missing from consumption identity")
	}
}

func TestNativeGrantV3SignatureBindsEveryAuthorityDimension(t *testing.T) {
	s, key, at := nativeGrantV3Fixture(t)
	mutations := map[string]func(*NativeGrantV3){
		"node":               func(g *NativeGrantV3) { g.Target.NodeID = "other" },
		"boot":               func(g *NativeGrantV3) { g.Target.BootID = "11111111-1111-1111-1111-111111111111" },
		"org":                func(g *NativeGrantV3) { g.Target.Scope.Organization = "other" },
		"tenant":             func(g *NativeGrantV3) { g.Target.Scope.Tenant = "other" },
		"app":                func(g *NativeGrantV3) { g.Target.Scope.Application = "other" },
		"role":               func(g *NativeGrantV3) { g.Target.Scope.Role = "other" },
		"epoch":              func(g *NativeGrantV3) { g.RoleEpoch++ },
		"generation":         func(g *NativeGrantV3) { g.Generation++ },
		"deployment":         func(g *NativeGrantV3) { g.DeploymentDigest = "sha256:" + strings.Repeat("0", 64) },
		"generationapproval": func(g *NativeGrantV3) { g.GenerationApprovalDigest = strings.Repeat("0", 64) },
		"binding":            func(g *NativeGrantV3) { g.BindingID = strings.Repeat("0", 64) },
		"lifetime":           func(g *NativeGrantV3) { g.LifetimeAdmissionDigest = strings.Repeat("0", 64) },
		"origin":             func(g *NativeGrantV3) { g.VerifiedOriginDigest = strings.Repeat("0", 64) },
		"pid":                func(g *NativeGrantV3) { g.Process.PID++ },
		"birth":              func(g *NativeGrantV3) { g.Process.StartBootNS++ },
		"cgroup":             func(g *NativeGrantV3) { g.Process.CgroupID++ },
		"uid":                func(g *NativeGrantV3) { g.UID++ },
		"secret":             func(g *NativeGrantV3) { g.SecretID = "different" },
		"purpose":            func(g *NativeGrantV3) { g.Purpose = "different" },
		"object":             func(g *NativeGrantV3) { g.ObjectHash = strings.Repeat("0", 64) },
		"nonce":              func(g *NativeGrantV3) { g.Nonce = strings.Repeat("2", 32) },
		"issued":             func(g *NativeGrantV3) { g.IssuedAt = g.IssuedAt.Add(-time.Second) },
		"expiry":             func(g *NativeGrantV3) { g.ExpiresAt = g.ExpiresAt.Add(time.Second) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := s
			mutate(&changed.Grant)
			if VerifyNativeGrantV3(changed, key.Public().(ed25519.PublicKey), at) == nil {
				t.Fatal("changed authority dimension retained signature")
			}
		})
	}
	changed := s
	changed.Signer = "other"
	if VerifyNativeGrantV3(changed, key.Public().(ed25519.PublicKey), at) == nil {
		t.Fatal("signer not signed")
	}
	wrong := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{52}, 32))
	if VerifyNativeGrantV3(s, wrong.Public().(ed25519.PublicKey), at) == nil || VerifyNativeGrantV3(s, nil, at) == nil {
		t.Fatal("wrong/missing key accepted")
	}
	for _, domain := range []string{"xhelix.secret.release-grant.v1\x00", "xhelix.secret.release-grant.v2\x00", "xhelix.workload.lifetime_binding.v2\x00"} {
		changed := s
		changed.Signature = ""
		raw, _ := json.Marshal(changed)
		changed.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(domain), raw...)))
		if VerifyNativeGrantV3(changed, key.Public().(ed25519.PublicKey), at) == nil {
			t.Fatal("foreign signature domain accepted")
		}
	}
}

func TestNativeGrantV3StrictDecodeAndNoLegacyDowncast(t *testing.T) {
	s, _, _ := nativeGrantV3Fixture(t)
	raw, _ := json.Marshal(s)
	cases := map[string][]byte{
		"unknown":          bytes.Replace(raw, []byte(`"grant":{`), []byte(`"grant":{"unknown":true,`), 1),
		"duplicate":        bytes.Replace(raw, []byte(`"signer":"resource"`), []byte(`"signer":"resource","signer":"resource"`), 1),
		"escapedduplicate": bytes.Replace(raw, []byte(`"signer":"resource"`), []byte(`"signer":"resource","\u0073igner":"resource"`), 1),
		"casealias":        bytes.Replace(raw, []byte(`"node_id":"node"`), []byte(`"node_id":"node","NODE_ID":"node"`), 1),
		"null":             bytes.Replace(raw, []byte(`"binding_id":"`+s.Grant.BindingID+`"`), []byte(`"binding_id":null`), 1),
		"upperhex":         bytes.Replace(raw, []byte(s.Grant.BindingID), []byte(strings.ToUpper(s.Grant.BindingID)), 1),
		"legacyversion":    bytes.Replace(raw, []byte(`"version":3`), []byte(`"version":2`), 1),
		"futureversion":    bytes.Replace(raw, []byte(`"version":3`), []byte(`"version":4`), 1),
		"trailing":         append(append([]byte{}, raw...), []byte(" {}")...),
		"oversize":         bytes.Repeat([]byte(" "), MaxNativeGrantV3Bytes+1),
		"empty":            nil,
		"oldshape":         []byte(`{"grant":{"version":2,"binding":{}},"signer":"resource","signature":""}`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeNativeGrantV3(data); err == nil {
				t.Fatal("ambiguous/mixed wire accepted")
			}
		})
	}
	var old SignedGrant
	if strictSocketJSON(raw, &old) == nil {
		t.Fatal("V3 payload accepted by legacy strict decoder")
	}
}

func TestNativeGrantV3MalformedSignedIntentAndValidityDeny(t *testing.T) {
	s, key, at := nativeGrantV3Fixture(t)
	mutations := map[string]func(*NativeGrantV3){
		"versionzero":    func(g *NativeGrantV3) { g.Version = 0 },
		"versiontwo":     func(g *NativeGrantV3) { g.Version = 2 },
		"rootUID":        func(g *NativeGrantV3) { g.UID = 0 },
		"missingrole":    func(g *NativeGrantV3) { g.Target.Scope.Role = "" },
		"wildcard":       func(g *NativeGrantV3) { g.SecretID = "*" },
		"blankpurpose":   func(g *NativeGrantV3) { g.Purpose = " " },
		"control":        func(g *NativeGrantV3) { g.Target.NodeID = "bad\tname" },
		"padding":        func(g *NativeGrantV3) { g.Target.Scope.Tenant = "tenant " },
		"badUTF8":        func(g *NativeGrantV3) { g.Purpose = string([]byte{0xff}) },
		"overbound":      func(g *NativeGrantV3) { g.SecretID = strings.Repeat("x", 257) },
		"nonce":          func(g *NativeGrantV3) { g.Nonce = "short" },
		"zeroepoch":      func(g *NativeGrantV3) { g.RoleEpoch = 0 },
		"zerogeneration": func(g *NativeGrantV3) { g.Generation = 0 },
		"rootpid":        func(g *NativeGrantV3) { g.Process.PID = 1 },
		"largepid":       func(g *NativeGrantV3) { g.Process.PID = 1 << 31 },
		"zerobirth":      func(g *NativeGrantV3) { g.Process.StartBootNS = 0 },
		"zerocgroup":     func(g *NativeGrantV3) { g.Process.CgroupID = 0 },
		"longTTL":        func(g *NativeGrantV3) { g.ExpiresAt = g.IssuedAt.Add(MaxNativeGrantV3Lifetime + time.Nanosecond) },
		"zeroTTL":        func(g *NativeGrantV3) { g.ExpiresAt = g.IssuedAt },
		"nonUTC":         func(g *NativeGrantV3) { g.IssuedAt = g.IssuedAt.In(time.FixedZone("offset", 3600)) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			g := s.Grant
			mutate(&g)
			if _, err := SignNativeGrantV3(g, s.Signer, key); err == nil {
				t.Fatal("signer silently normalized invalid intent")
			}
			changed := SignedNativeGrantV3{Grant: g, Signer: s.Signer}
			raw, err := nativeGrantV3Payload(changed)
			if err != nil {
				return
			}
			changed.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
			if VerifyNativeGrantV3(changed, key.Public().(ed25519.PublicKey), at) == nil {
				t.Fatal("valid signature laundered malformed intent")
			}
		})
	}
	for _, when := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), s.Grant.ExpiresAt} {
		if VerifyNativeGrantV3(s, key.Public().(ed25519.PublicKey), when) == nil {
			t.Fatal("invalid verification interval accepted")
		}
	}
	for _, sig := range []string{"", s.Signature + "\n", strings.TrimRight(s.Signature, "="), base64.StdEncoding.EncodeToString(make([]byte, 63))} {
		changed := s
		changed.Signature = sig
		if VerifyNativeGrantV3(changed, key.Public().(ed25519.PublicKey), at) == nil {
			t.Fatal("noncanonical signature accepted")
		}
	}
	if _, err := SignNativeGrantV3(s.Grant, s.Signer, nil); err == nil {
		t.Fatal("missing signing key accepted")
	}
}
