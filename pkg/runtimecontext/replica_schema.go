package runtimecontext

// Replica runtime V2 is signed telemetry, not an identity resolver. BindingID,
// generation and process fields are assertions that the receiver MUST compare
// with the binding derived from real peer credentials and protected registry
// evidence. There is deliberately no client-supplied tenant/application scope.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const ReplicaRuntimeVersion = 2
const replicaRuntimeDomain = "xhelix.runtime.replica-report.v2\x00"

// Mutable lease/revision hashes are selected by the receiver, not supplied as
// session identity: independently authorized renewal cannot silently rebind a
// session, and it need not change this immutable lifetime identity.
type ReplicaBindingClaimsV2 struct {
	BindingID                string `json:"binding_id"`
	RoleEpoch                uint64 `json:"role_epoch"`
	Generation               uint64 `json:"generation"`
	GenerationApprovalDigest string `json:"generation_approval_digest"`
	LifetimeAdmissionDigest  string `json:"lifetime_admission_digest"`
}
type ReplicaFrameV2 struct {
	Version       int                         `json:"version"`
	NodeID        string                      `json:"node_id"`
	BootID        string                      `json:"boot_id"`
	Replica       ReplicaBindingClaimsV2      `json:"replica"`
	Process       workloadidentity.ProcessRef `json:"process"`
	Session       string                      `json:"session"`
	Sequence      uint64                      `json:"sequence"`
	EventBootNS   uint64                      `json:"event_boot_ns"`
	HTTP          *HTTPResponse               `json:"http,omitempty"`
	EndOutcome    string                      `json:"end_outcome,omitempty"`
	HandoffTarget *workloadidentity.Scope     `json:"handoff_target,omitempty"`
	HandoffToken  string                      `json:"handoff_token,omitempty"`
	Stage         string                      `json:"stage"`
	Context       Context                     `json:"context"`
	Operation     *Operation                  `json:"operation,omitempty"`
}
type SignedReplicaFrameV2 struct {
	Frame     ReplicaFrameV2 `json:"frame"`
	Signer    string         `json:"signer"`
	Signature string         `json:"signature"`
}

func replicaRuntimeText(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}
func replicaRuntimeHex(v string, length int) bool {
	if len(v) != length || v != strings.ToLower(v) {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func replicaRuntimeBoot(v string) bool {
	return len(v) == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-' && replicaRuntimeHex(strings.ReplaceAll(v, "-", ""), 32)
}

// ValidateReplicaFrameV2 checks bounded shape only, not current ownership,
// trusted clock freshness, sequence replay or truth of an operation/module.
func ValidateReplicaFrameV2(f ReplicaFrameV2) error { return f.validate() }
func (f ReplicaFrameV2) validate() error {
	r := f.Replica
	if f.Version != 2 || !replicaRuntimeText(f.NodeID, 128) || !replicaRuntimeBoot(f.BootID) || !replicaRuntimeHex(r.BindingID, 64) || r.RoleEpoch == 0 || r.Generation == 0 || !replicaRuntimeHex(r.GenerationApprovalDigest, 64) || !replicaRuntimeHex(r.LifetimeAdmissionDigest, 64) || f.Process.PID <= 1 || f.Process.PID > math.MaxInt32 || f.Process.StartBootNS == 0 || f.Process.CgroupID == 0 || !replicaRuntimeHex(f.Session, 32) || f.Sequence == 0 || f.Sequence == math.MaxUint64 || f.EventBootNS < f.Process.StartBootNS {
		return fmt.Errorf("invalid replica runtime V2 source/lifetime identity")
	}
	switch f.Stage {
	case "begin", "operation", "end", "ping", "heartbeat", "handoff":
	default:
		return fmt.Errorf("unsupported replica runtime V2 stage")
	}
	if f.Stage == "handoff" {
		if f.HandoffTarget == nil || f.HandoffToken != "" || f.Operation != nil {
			return fmt.Errorf("replica handoff requires an exact target scope only")
		}
		if err := validateHandoffScope(*f.HandoffTarget); err != nil {
			return err
		}
	} else if f.HandoffTarget != nil {
		return fmt.Errorf("replica handoff target outside handoff stage")
	}
	if f.HandoffToken != "" && (f.Stage != "begin" || !validID(f.HandoffToken)) {
		return fmt.Errorf("replica handoff token only allowed on begin")
	}
	if f.Stage != "end" && f.EndOutcome != "" {
		return fmt.Errorf("replica completion outcome outside end")
	}
	if f.Stage == "end" && f.EndOutcome != "success" && f.EndOutcome != "error" && f.EndOutcome != "canceled" && f.EndOutcome != "unknown" {
		return fmt.Errorf("explicit replica execution completion outcome required")
	}
	if f.HTTP != nil {
		if f.Stage != "end" || f.Context.Kind != "request" {
			return fmt.Errorf("replica HTTP completion requires request end")
		}
		if err := f.HTTP.validate(); err != nil {
			return err
		}
		if f.EndOutcome != f.HTTP.Outcome() {
			return fmt.Errorf("replica HTTP completion outcome mismatch")
		}
	}
	if f.Stage == "ping" {
		if f.Operation != nil || f.Context != (Context{}) || f.HTTP != nil {
			return fmt.Errorf("replica ping carries execution payload")
		}
		return nil
	}
	if !replicaRuntimeHex(f.Context.ID, 32) || f.Context.BeginSequence == 0 || f.Context.BeginSequence > f.Sequence || !replicaRuntimeText(f.Context.Workflow, 256) || !replicaRuntimeText(f.Context.Module, 256) || (f.Context.Kind != "request" && f.Context.Kind != "job") {
		return fmt.Errorf("invalid exact replica execution context")
	}
	if f.Stage == "begin" && f.Context.BeginSequence != f.Sequence {
		return fmt.Errorf("replica begin sequence mismatch")
	}
	if (f.Stage == "operation") != (f.Operation != nil) {
		return fmt.Errorf("replica operation payload/stage mismatch")
	}
	if f.Operation != nil {
		o := f.Operation
		if err := o.validate(); err != nil {
			return err
		}
		if o.ID != "" && !replicaRuntimeHex(o.ID, 32) {
			return fmt.Errorf("canonical replica operation ID required")
		}
		if d := o.Database; d != nil {
			for _, v := range []string{d.System, d.Database, d.Principal, d.Object, d.Verb} {
				if !replicaRuntimeText(v, 512) {
					return fmt.Errorf("bounded canonical replica database metadata required")
				}
			}
			if d.StatementShape != "" && !replicaRuntimeHex(d.StatementShape, 64) {
				return fmt.Errorf("canonical replica statement shape required")
			}
		}
		if s := o.Secret; s != nil {
			for _, v := range []string{s.ID, s.Purpose, s.Provider} {
				if !replicaRuntimeText(v, 512) {
					return fmt.Errorf("bounded canonical replica secret metadata required")
				}
			}
		}
	}
	return nil
}

func replicaRuntimeClone(f ReplicaFrameV2) ReplicaFrameV2 {
	if f.HandoffTarget != nil {
		target := *f.HandoffTarget
		f.HandoffTarget = &target
	}
	if f.HTTP != nil {
		h := *f.HTTP
		f.HTTP = &h
	}
	if f.Operation != nil {
		o := *f.Operation
		if o.Database != nil {
			d := *o.Database
			o.Database = &d
		}
		if o.Secret != nil {
			s := *o.Secret
			o.Secret = &s
		}
		f.Operation = &o
	}
	return f
}
func replicaRuntimePayload(s SignedReplicaFrameV2) ([]byte, error) {
	s.Signature = ""
	raw, err := json.Marshal(s)
	if err != nil || len(raw)+base64.StdEncoding.EncodedLen(ed25519.SignatureSize) > MaxFrame {
		return nil, fmt.Errorf("replica runtime V2 frame exceeds byte budget")
	}
	return append([]byte(replicaRuntimeDomain), raw...), nil
}
func replicaRuntimeSignature(v string) ([]byte, error) {
	if len(v) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, fmt.Errorf("bounded replica runtime V2 signature required")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(v)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != v {
		return nil, fmt.Errorf("canonical replica runtime V2 signature required")
	}
	return sig, nil
}

// SignReplicaFrameV2 never changes the caller's version or claims provenance.
func SignReplicaFrameV2(f ReplicaFrameV2, signer string, key ed25519.PrivateKey) (SignedReplicaFrameV2, error) {
	if err := f.validate(); err != nil {
		return SignedReplicaFrameV2{}, err
	}
	if !replicaRuntimeText(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return SignedReplicaFrameV2{}, fmt.Errorf("explicit replica telemetry signing key required")
	}
	s := SignedReplicaFrameV2{Frame: replicaRuntimeClone(f), Signer: signer}
	raw, err := replicaRuntimePayload(s)
	if err != nil {
		return SignedReplicaFrameV2{}, err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return s, nil
}

// HashReplicaFrameV2 identifies the canonical report payload, including signer,
// in its own V2 namespace. It is not signature/identity verification. Like the
// V1 report hash it excludes replaceable signature bytes; Verify is mandatory.
func HashReplicaFrameV2(s SignedReplicaFrameV2) string {
	if s.Frame.validate() != nil || !replicaRuntimeText(s.Signer, 128) {
		return ""
	}
	raw, err := replicaRuntimePayload(s)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// VerifyReplicaFrameV2 checks only the exact provided key and bounded schema.
// The receiver must separately derive/revalidate the actual replica and signer
// delegation and retain adapter_reported fidelity, never kernel operation proof.
func VerifyReplicaFrameV2(s SignedReplicaFrameV2, key ed25519.PublicKey) error {
	if err := s.Frame.validate(); err != nil {
		return err
	}
	if !replicaRuntimeText(s.Signer, 128) || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("explicit replica telemetry verification key required")
	}
	sig, err := replicaRuntimeSignature(s.Signature)
	if err != nil {
		return err
	}
	raw, err := replicaRuntimePayload(s)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, raw, sig) {
		return fmt.Errorf("invalid replica runtime V2 signature")
	}
	return nil
}

// DecodeReplicaFrameV2 never falls back to legacy Frame decoding. Scope,
// handoff fields and every unknown/duplicate/case-aliased spelling are rejected.
func DecodeReplicaFrameV2(raw []byte) (SignedReplicaFrameV2, error) {
	var s SignedReplicaFrameV2
	if len(raw) == 0 || len(raw) > MaxFrame || !utf8.Valid(raw) {
		return s, fmt.Errorf("bounded UTF-8 replica frame required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := replicaRuntimeJSONValue(d, 0); err != nil {
		return s, err
	}
	if _, err := d.Token(); err != io.EOF {
		return s, fmt.Errorf("trailing replica frame data")
	}
	var tree any
	d = json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&tree); err != nil {
		return s, err
	}
	if err := replicaRuntimeExactFields(tree, reflect.TypeOf(s)); err != nil {
		return s, err
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, err
	}
	if err := s.Frame.validate(); err != nil {
		return s, err
	}
	if !replicaRuntimeText(s.Signer, 128) {
		return s, fmt.Errorf("replica signer required")
	}
	_, err := replicaRuntimeSignature(s.Signature)
	return s, err
}
func replicaRuntimeJSONValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("replica JSON nesting exceeds limit")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := t.(json.Delim); ok {
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := k.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate replica JSON field")
				}
				seen[name] = true
				if err := replicaRuntimeJSONValue(d, depth+1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("invalid replica JSON object")
			}
		case '[':
			for d.More() {
				if err := replicaRuntimeJSONValue(d, depth+1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("invalid replica JSON array")
			}
		default:
			return fmt.Errorf("invalid replica JSON delimiter")
		}
	}
	return nil
}
func replicaRuntimeExactFields(v any, t reflect.Type) error {
	if v == nil {
		return fmt.Errorf("null replica JSON field")
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("replica JSON object required")
	}
	fields := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			fields[name] = f.Type
		}
	}
	for name, value := range obj {
		ft, ok := fields[name]
		if !ok {
			return fmt.Errorf("unknown replica JSON field")
		}
		if err := replicaRuntimeExactFields(value, ft); err != nil {
			return err
		}
	}
	return nil
}
