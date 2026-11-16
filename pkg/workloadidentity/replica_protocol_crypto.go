package workloadidentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

func replicaProtocolMarshalSigned(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > MaxReplicaProtocolBytes {
		return nil, fmt.Errorf("bounded replica signed message required")
	}
	return raw, nil
}

func replicaProtocolPayload(purpose ReplicaPurpose, payload any, signer string) ([]byte, error) {
	version := 2
	if purpose == ReplicaPurposeLease {
		version = 3
	}
	raw, err := json.Marshal(struct {
		Payload   any    `json:"payload"`
		Signer    string `json:"signer"`
		Signature string `json:"signature"`
	}{payload, signer, ""})
	if err != nil || len(raw) > MaxReplicaProtocolBytes {
		return nil, fmt.Errorf("replica protocol payload exceeds bounds")
	}
	return append([]byte(fmt.Sprintf("xhelix.workload.%s.v%d\x00", purpose, version)), raw...), nil
}
func replicaProtocolHash(purpose ReplicaPurpose, payload any, signer string) string {
	raw, err := replicaProtocolPayload(purpose, payload, signer)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func replicaProtocolInitialTime(payload any) time.Time {
	switch p := payload.(type) {
	case RoleStateV2:
		return p.IssuedAt
	case GenerationApprovalV2:
		return p.IssuedAt
	case LifetimeBindingV2:
		return p.IssuedAt
	case ReplicaModeTransitionV2:
		return p.IssuedAt
	case ReplicaAuthorizationLeaseV3:
		return p.NotBefore
	case RoleAuthorizationLeaseV2:
		return p.NotBefore
	}
	return time.Time{}
}
func replicaProtocolSign(purpose ReplicaPurpose, payload any, signer string, key ed25519.PrivateKey) (string, error) {
	if !replicaProtocolText(signer, 128) || len(key) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("explicit replica signer required")
	}
	if _, err := replicaProtocolValidate(payload, replicaProtocolInitialTime(payload)); err != nil {
		return "", err
	}
	raw, err := replicaProtocolPayload(purpose, payload, signer)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)), nil
}
func replicaProtocolSignature(signature string) ([]byte, error) {
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != signature {
		return nil, fmt.Errorf("invalid canonical replica signature")
	}
	return sig, nil
}
func replicaProtocolVerify(purpose ReplicaPurpose, payload any, signer, signature string, p ReplicaTrustPolicy, at time.Time) error {
	if err := ValidateReplicaTrustPolicy(p); err != nil {
		return err
	}
	m, err := replicaProtocolValidate(payload, at)
	if err != nil {
		return err
	}
	g, ok := p.Keys[signer]
	if !ok || !replicaProtocolText(signer, 128) {
		return fmt.Errorf("unknown replica signer")
	}
	allowed := false
	for _, v := range g.Purposes {
		if v == purpose {
			allowed = true
		}
	}
	if !allowed || m.expires.Sub(m.issued) > g.MaxValidity || !replicaProtocolKeyActive(g, at) || m.issued.Before(g.NotBefore) {
		return fmt.Errorf("replica signer purpose or lifetime denied")
	}
	sig, err := replicaProtocolSignature(signature)
	if err != nil {
		return err
	}
	raw, err := replicaProtocolPayload(purpose, payload, signer)
	if err != nil {
		return err
	}
	if !ed25519.Verify(g.PublicKey, raw, sig) {
		return fmt.Errorf("invalid replica signature")
	}
	digest := replicaProtocolHash(purpose, payload, signer)
	for _, f := range g.Floors {
		if replicaProtocolFloorAllows(f, m, digest) {
			return nil
		}
	}
	return fmt.Errorf("replica message exceeds exact local delegation")
}

// Reject duplicate keys before typed decoding. encoding/json alone accepts
// them with last-value-wins behavior; signatures cannot make that safe across
// readers. This also bounds nesting and rejects trailing values.
func replicaProtocolJSONValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("replica JSON nesting exceeds limit")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := k.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate or invalid replica JSON key")
				}
				seen[name] = true
				if err := replicaProtocolJSONValue(d, depth+1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("invalid replica JSON object")
			}
		case '[':
			for d.More() {
				if err := replicaProtocolJSONValue(d, depth+1); err != nil {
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
func replicaProtocolDecode(raw []byte, out any) error {
	return replicaProtocolDecodeLimit(raw, out, MaxReplicaProtocolBytes)
}
func replicaProtocolDecodeLimit(raw []byte, out any, limit int) error {
	if len(raw) == 0 || len(raw) > limit {
		return fmt.Errorf("bounded replica JSON required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := replicaProtocolJSONValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing replica JSON")
	}
	var tree any
	d = json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&tree); err != nil {
		return err
	}
	if err := replicaProtocolExactFields(tree, reflect.TypeOf(out).Elem()); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

// encoding/json also accepts case-insensitive field aliases. Require the exact
// published spelling and reject nulls to avoid different readers resolving the
// same signed intent differently.
func replicaProtocolExactFields(v any, typ reflect.Type) error {
	if v == nil {
		return fmt.Errorf("null replica protocol field")
	}
	if typ == reflect.TypeOf(time.Time{}) {
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("replica JSON object required")
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				fields[name] = f.Type
			}
		}
		for name, value := range obj {
			ft, ok := fields[name]
			if !ok {
				return fmt.Errorf("unknown replica protocol field")
			}
			if err := replicaProtocolExactFields(value, ft); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("canonical base64 key required")
			}
			return nil
		}
		items, ok := v.([]any)
		if !ok {
			return fmt.Errorf("replica JSON array required")
		}
		for _, item := range items {
			if err := replicaProtocolExactFields(item, typ.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("replica JSON map required")
		}
		for _, value := range obj {
			if err := replicaProtocolExactFields(value, typ.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeReplicaTrustPolicy parses protected policy syntax; callers must still
// obtain these bytes from an independently authorized protected source.
func DecodeReplicaTrustPolicy(raw []byte) (ReplicaTrustPolicy, error) {
	var p ReplicaTrustPolicy
	if err := replicaProtocolDecodeLimit(raw, &p, MaxReplicaTrustPolicyBytes); err != nil {
		return p, err
	}
	return p, ValidateReplicaTrustPolicy(p)
}
func replicaProtocolDecoded(payload any, signer, signature string) error {
	if !replicaProtocolText(signer, 128) {
		return fmt.Errorf("replica signer required")
	}
	if _, err := replicaProtocolSignature(signature); err != nil {
		return err
	}
	_, err := replicaProtocolValidate(payload, replicaProtocolInitialTime(payload))
	return err
}
