package runtimecontext

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func replicaRuntimeFixture(t *testing.T) (SignedReplicaFrameV2, ed25519.PrivateKey) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, 32))
	f := ReplicaFrameV2{Version: 2, NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Replica: ReplicaBindingClaimsV2{BindingID: strings.Repeat("a", 64), RoleEpoch: 9007199254740993, Generation: 9007199254740995, GenerationApprovalDigest: strings.Repeat("b", 64), LifetimeAdmissionDigest: strings.Repeat("c", 64)}, Process: workloadidentity.ProcessRef{PID: 42, StartBootNS: 9007199254740997, CgroupID: 9007199254740999}, Session: strings.Repeat("a", 32), Sequence: 1, EventBootNS: 9007199254741001, Stage: "begin", Context: Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}}
	s, err := SignReplicaFrameV2(f, "runtime-v2", key)
	if err != nil {
		t.Fatal(err)
	}
	return s, key
}
func TestReplicaRuntimeV2RoundTripStagesAndExactIntegerIdentity(t *testing.T) {
	s, key := replicaRuntimeFixture(t)
	for _, stage := range []string{"begin", "operation", "end", "ping", "heartbeat", "handoff"} {
		t.Run(stage, func(t *testing.T) {
			f := s.Frame
			f.Stage = stage
			if stage != "begin" {
				f.Sequence = 2
			}
			switch stage {
			case "operation":
				f.Operation = &Operation{ID: strings.Repeat("d", 32), Kind: "secret", Outcome: "attempt", Secret: &Secret{ID: "db/main", Purpose: "query", Provider: "native"}}
			case "end":
				f.EndOutcome = "unknown"
			case "ping":
				f.Context = Context{}
			case "handoff":
				f.HandoffTarget = &workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}
			}
			signed, err := SignReplicaFrameV2(f, s.Signer, key)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeReplicaFrameV2(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, signed) || VerifyReplicaFrameV2(got, key.Public().(ed25519.PublicKey)) != nil {
				t.Fatal("V2 signed roundtrip changed")
			}
			if got.Frame.Replica.RoleEpoch != 9007199254740993 || got.Frame.Replica.Generation != 9007199254740995 || got.Frame.Process.StartBootNS != 9007199254740997 || got.Frame.Process.CgroupID != 9007199254740999 {
				t.Fatal("identity uint64 precision lost")
			}
			if len(HashReplicaFrameV2(got)) != 64 {
				t.Fatal("canonical V2 hash unavailable")
			}
		})
	}
	// A same-PID job is still a separate explicit context, never inferred from
	// the process or the claimed BindingID. The receiver must verify ownership.
	f := s.Frame
	f.Context.Kind = "job"
	f.Context.ID = strings.Repeat("e", 32)
	job, err := SignReplicaFrameV2(f, s.Signer, key)
	if err != nil || HashReplicaFrameV2(job) == HashReplicaFrameV2(s) {
		t.Fatal("job and request reports alias", err)
	}
}

func TestReplicaRuntimeV2SignatureBindsClaimsAndPurpose(t *testing.T) {
	s, key := replicaRuntimeFixture(t)
	for name, change := range map[string]func(*ReplicaFrameV2){
		"node": func(f *ReplicaFrameV2) { f.NodeID = "other" }, "boot": func(f *ReplicaFrameV2) { f.BootID = "11111111-1111-1111-1111-111111111111" },
		"binding": func(f *ReplicaFrameV2) { f.Replica.BindingID = strings.Repeat("0", 64) }, "epoch": func(f *ReplicaFrameV2) { f.Replica.RoleEpoch++ }, "generation": func(f *ReplicaFrameV2) { f.Replica.Generation++ }, "generation-approval": func(f *ReplicaFrameV2) { f.Replica.GenerationApprovalDigest = strings.Repeat("0", 64) }, "lifetime": func(f *ReplicaFrameV2) { f.Replica.LifetimeAdmissionDigest = strings.Repeat("0", 64) },
		"pid": func(f *ReplicaFrameV2) { f.Process.PID++ }, "birth": func(f *ReplicaFrameV2) { f.Process.StartBootNS++ }, "cgroup": func(f *ReplicaFrameV2) { f.Process.CgroupID++ }, "session": func(f *ReplicaFrameV2) { f.Session = strings.Repeat("0", 32) }, "clock": func(f *ReplicaFrameV2) { f.EventBootNS++ }, "module": func(f *ReplicaFrameV2) { f.Context.Module = "other" }, "workflow": func(f *ReplicaFrameV2) { f.Context.Workflow = "GET /other" }, "execution": func(f *ReplicaFrameV2) { f.Context.ID = strings.Repeat("0", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			v := s
			change(&v.Frame)
			if VerifyReplicaFrameV2(v, key.Public().(ed25519.PublicKey)) == nil {
				t.Fatal("claim mutation kept valid signature")
			}
		})
	}
	for _, domain := range []string{"xhelix.runtime.report.v1\x00", "xhelix.workload.lifetime_binding.v2\x00", "xhelix.secret.release-grant.v3\x00"} {
		v := s
		v.Signature = ""
		raw, _ := json.Marshal(v)
		v.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(domain), raw...)))
		if VerifyReplicaFrameV2(v, key.Public().(ed25519.PublicKey)) == nil {
			t.Fatal("foreign purpose signature accepted")
		}
	}
	v := s
	v.Signer = "other"
	if VerifyReplicaFrameV2(v, key.Public().(ed25519.PublicKey)) == nil {
		t.Fatal("signer not signed")
	}
	wrong := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, 32))
	if VerifyReplicaFrameV2(s, wrong.Public().(ed25519.PublicKey)) == nil || VerifyReplicaFrameV2(s, nil) == nil {
		t.Fatal("wrong/missing provided key accepted")
	}
	for _, signature := range []string{"", s.Signature + "\n", strings.TrimRight(s.Signature, "="), base64.StdEncoding.EncodeToString(make([]byte, 63))} {
		v := s
		v.Signature = signature
		if VerifyReplicaFrameV2(v, key.Public().(ed25519.PublicKey)) == nil {
			t.Fatal("noncanonical signature accepted")
		}
	}
}

func TestReplicaRuntimeV2StrictWireRejectsScopeAndAliases(t *testing.T) {
	s, key := replicaRuntimeFixture(t)
	raw, _ := json.Marshal(s)
	claimsRaw, _ := json.Marshal(s.Frame.Replica)
	for name, data := range map[string][]byte{
		"scope":             bytes.Replace(raw, []byte(`"frame":{`), []byte(`"frame":{"scope":{"organization":"victim","tenant":"victim","application":"victim"},`), 1),
		"duplicate":         bytes.Replace(raw, []byte(`"signer":"runtime-v2"`), []byte(`"signer":"runtime-v2","signer":"runtime-v2"`), 1),
		"escaped-duplicate": bytes.Replace(raw, []byte(`"signer":"runtime-v2"`), []byte(`"signer":"runtime-v2","\u0073igner":"runtime-v2"`), 1),
		"case-alias":        bytes.Replace(raw, []byte(`"node_id":"node"`), []byte(`"node_id":"node","NODE_ID":"node"`), 1),
		"unknown":           bytes.Replace(raw, []byte(`"context":{`), []byte(`"context":{"module_verified":true,`), 1),
		"null":              bytes.Replace(raw, append([]byte(`"replica":`), claimsRaw...), []byte(`"replica":null`), 1),
		"legacy-version":    bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":1`), 1),
		"trailing":          append(append([]byte{}, raw...), []byte(` {}`)...),
		"oversized":         bytes.Repeat([]byte(" "), MaxFrame+1),
		"deep":              []byte(strings.Repeat("[", 18) + "0" + strings.Repeat("]", 18)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeReplicaFrameV2(data); err == nil {
				t.Fatal("ambiguous/unauthorized wire fields accepted")
			}
		})
	}
	var legacy SignedFrame
	if decode(raw, &legacy) == nil {
		t.Fatal("V2 wire fell back to legacy schema")
	}
	valid := s.Frame
	valid.HandoffToken = strings.Repeat("d", 32)
	if _, err := SignReplicaFrameV2(valid, s.Signer, key); err != nil {
		t.Fatalf("valid begin handoff token rejected: %v", err)
	}
	valid = s.Frame
	valid.Stage = "handoff"
	valid.HandoffTarget = &workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}
	if _, err := SignReplicaFrameV2(valid, s.Signer, key); err != nil {
		t.Fatalf("valid exact handoff target rejected: %v", err)
	}
}

func TestReplicaRuntimeV2InvalidSignedShapesCannotBeNormalized(t *testing.T) {
	s, key := replicaRuntimeFixture(t)
	for name, change := range map[string]func(*ReplicaFrameV2){
		"versionzero": func(f *ReplicaFrameV2) { f.Version = 0 }, "versionone": func(f *ReplicaFrameV2) { f.Version = 1 }, "versionthree": func(f *ReplicaFrameV2) { f.Version = 3 },
		"bad-node": func(f *ReplicaFrameV2) { f.NodeID = " node" }, "bad-boot": func(f *ReplicaFrameV2) { f.BootID = "boot" }, "bad-module": func(f *ReplicaFrameV2) { f.Context.Module = "unsafe\tmodule" }, "bad-utf8": func(f *ReplicaFrameV2) { f.Context.Workflow = string([]byte{255}) }, "long-workflow": func(f *ReplicaFrameV2) { f.Context.Workflow = strings.Repeat("x", 257) },
		"upper-hex": func(f *ReplicaFrameV2) { f.Replica.BindingID = strings.Repeat("A", 64) }, "missing-generation": func(f *ReplicaFrameV2) { f.Replica.Generation = 0 }, "missing-epoch": func(f *ReplicaFrameV2) { f.Replica.RoleEpoch = 0 }, "missing-approval": func(f *ReplicaFrameV2) { f.Replica.GenerationApprovalDigest = "" }, "missing-lifetime": func(f *ReplicaFrameV2) { f.Replica.LifetimeAdmissionDigest = "" },
		"pid-one": func(f *ReplicaFrameV2) { f.Process.PID = 1 }, "pid-overflow": func(f *ReplicaFrameV2) { f.Process.PID = 1 << 31 }, "zero-cgroup": func(f *ReplicaFrameV2) { f.Process.CgroupID = 0 }, "prebirth": func(f *ReplicaFrameV2) { f.EventBootNS = f.Process.StartBootNS - 1 },
		"session": func(f *ReplicaFrameV2) { f.Session = "" }, "seqzero": func(f *ReplicaFrameV2) { f.Sequence = 0 }, "begin-sequence": func(f *ReplicaFrameV2) { f.Context.BeginSequence = 2 }, "handoff": func(f *ReplicaFrameV2) { f.Stage = "handoff" }, "end-outside-end": func(f *ReplicaFrameV2) { f.EndOutcome = "success" }, "missing-end": func(f *ReplicaFrameV2) { f.Stage = "end" }, "operation-stage": func(f *ReplicaFrameV2) { f.Stage = "operation" },
	} {
		t.Run(name, func(t *testing.T) {
			f := s.Frame
			change(&f)
			if _, err := SignReplicaFrameV2(f, s.Signer, key); err == nil {
				t.Fatal("invalid frame signed or silently upgraded")
			}
			v := SignedReplicaFrameV2{Frame: f, Signer: s.Signer}
			raw, err := replicaRuntimePayload(v)
			if err != nil {
				return
			}
			v.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
			if VerifyReplicaFrameV2(v, key.Public().(ed25519.PublicKey)) == nil {
				t.Fatal("signature laundered malformed shape")
			}
		})
	}
	if _, err := SignReplicaFrameV2(s.Frame, s.Signer, nil); err == nil {
		t.Fatal("missing signing key accepted")
	}
}

func TestReplicaRuntimeV2CloneAndSensitiveMetadataOnly(t *testing.T) {
	s, key := replicaRuntimeFixture(t)
	f := s.Frame
	f.Stage = "operation"
	f.Sequence = 2
	db := &Database{System: "postgres", Database: "shop", Principal: "reader", Object: "orders", Verb: "SELECT", StatementShape: strings.Repeat("a", 64)}
	f.Operation = &Operation{ID: strings.Repeat("d", 32), Kind: "database", Outcome: "attempt", Database: db}
	signed, err := SignReplicaFrameV2(f, s.Signer, key)
	if err != nil {
		t.Fatal(err)
	}
	db.Object = "secrets"
	f.Operation.Outcome = "success"
	if signed.Frame.Operation.Database.Object != "orders" || signed.Frame.Operation.Outcome != "attempt" || VerifyReplicaFrameV2(signed, key.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("signed report aliased caller metadata")
	}
	f = s.Frame
	f.Stage = "operation"
	f.Sequence = 2
	secret := &Secret{ID: "db/main", Purpose: "query", Provider: "broker"}
	f.Operation = &Operation{Kind: "secret", Outcome: "attempt", Secret: secret}
	signed, err = SignReplicaFrameV2(f, s.Signer, key)
	if err != nil {
		t.Fatal(err)
	}
	secret.Purpose = "dump"
	if signed.Frame.Operation.Secret.Purpose != "query" {
		t.Fatal("secret pointer not cloned")
	}
	f = s.Frame
	f.Stage = "end"
	f.Sequence = 2
	f.EndOutcome = "success"
	http := &HTTPResponse{Status: 200, StatusSource: "explicit", HandlerReturned: true, BytesKnown: true}
	f.HTTP = http
	signed, err = SignReplicaFrameV2(f, s.Signer, key)
	if err != nil {
		t.Fatal(err)
	}
	http.Status = 503
	if signed.Frame.HTTP.Status != 200 || VerifyReplicaFrameV2(signed, key.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("HTTP pointer not cloned")
	}
	f.HTTP.Status = 200
	f.EndOutcome = "error"
	if _, err := SignReplicaFrameV2(f, s.Signer, key); err == nil {
		t.Fatal("contradictory HTTP completion signed")
	}
	raw, _ := json.Marshal(signed)
	raw = bytes.Replace(raw, []byte(`"http":{`), []byte(`"http":{"body":"secret",`), 1)
	if _, err := DecodeReplicaFrameV2(raw); err == nil {
		t.Fatal("HTTP body entered telemetry schema")
	}
}

func TestReplicaRuntimeV2PreservesLegacyFramePayloadAndSignatureBytes(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, 32))
	f := Frame{Version: 1, NodeID: "node", BootID: "boot", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}, Generation: 1, Process: workloadidentity.ProcessRef{PID: 42, StartBootNS: 10, CgroupID: 99}, Session: strings.Repeat("a", 32), Sequence: 1, EventBootNS: 20, Stage: "begin", Context: Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}}
	s, err := Sign(f, "runtime-v1", key)
	if err != nil {
		t.Fatal(err)
	}
	wire := `{"frame":{"version":1,"node_id":"node","boot_id":"boot","scope":{"organization":"org","tenant":"tenant","application":"app","role":"worker"},"generation":1,"process":{"pid":42,"process_start_boot_ns":10,"cgroup_id":99},"session":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sequence":1,"event_boot_ns":20,"stage":"begin","context":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","begin_sequence":1,"kind":"request","workflow":"GET /orders","module":"orders"}},"signer":"runtime-v1","signature":""}`
	expected := append([]byte("xhelix.runtime.report.v1\x00"), []byte(wire)...)
	if !bytes.Equal(payload(s), expected) {
		t.Fatal("legacy payload bytes changed")
	}
	if s.Signature != base64.StdEncoding.EncodeToString(ed25519.Sign(key, expected)) {
		t.Fatal("legacy signature bytes changed")
	}
	h := sha256.Sum256(expected)
	if Hash(s) != hex.EncodeToString(h[:]) {
		t.Fatal("legacy report hash changed")
	}
	raw, _ := json.Marshal(s)
	if _, err := DecodeReplicaFrameV2(raw); err == nil {
		t.Fatal("V1 report accepted as V2")
	}
}
