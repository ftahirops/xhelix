package secretrelease

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type ReplicaResourceFloor struct {
	Target                   workloadidentity.ReplicaTarget `json:"target"`
	RoleEpoch                uint64                         `json:"role_epoch"`
	Generation               uint64                         `json:"generation"`
	GenerationApprovalDigest string                         `json:"generation_approval_digest"`
	DeploymentDigest         string                         `json:"deployment_digest"`
	ConfinementFloorDigest   string                         `json:"confinement_floor_digest"`
	SecretID                 string                         `json:"secret_id"`
	Purpose                  string                         `json:"purpose"`
	ObjectHash               string                         `json:"object_hash"`
}
type ReplicaResourceAuthority struct {
	PublicKey ed25519.PublicKey      `json:"public_key"`
	Floors    []ReplicaResourceFloor `json:"floors"`
}
type ReplicaResourcePolicy struct {
	Version     int                                 `json:"version"`
	Authorities map[string]ReplicaResourceAuthority `json:"authorities"`
}

func cloneReplicaResourcePolicy(p ReplicaResourcePolicy, node, boot string) (ReplicaResourcePolicy, error) {
	if p.Version != 3 || len(p.Authorities) == 0 || len(p.Authorities) > 64 {
		return p, fmt.Errorf("explicit V3 resource authority required")
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 4<<20 {
		return p, fmt.Errorf("bounded V3 resource policy required")
	}
	var out ReplicaResourcePolicy
	if e = json.Unmarshal(raw, &out); e != nil {
		return p, e
	}
	n := 0
	for name, a := range out.Authorities {
		if !bounded(name, 128) || len(a.PublicKey) != ed25519.PublicKeySize || len(a.Floors) == 0 || len(a.Floors) > 512 {
			return p, fmt.Errorf("invalid V3 resource signer")
		}
		n += len(a.Floors)
		for _, f := range a.Floors {
			if f.Target.NodeID != node || f.Target.BootID != boot || !validBoot(f.Target.BootID) || !bounded(f.Target.Scope.Organization, 256) || !bounded(f.Target.Scope.Tenant, 256) || !bounded(f.Target.Scope.Application, 256) || !bounded(f.Target.Scope.Role, 128) || f.RoleEpoch == 0 || f.Generation == 0 || !hexValue(f.GenerationApprovalDigest, 64) || !strings.HasPrefix(f.DeploymentDigest, "sha256:") || !hexValue(strings.TrimPrefix(f.DeploymentDigest, "sha256:"), 64) || !hexValue(f.ConfinementFloorDigest, 64) || !bounded(f.SecretID, 256) || !bounded(f.Purpose, 256) || !hexValue(f.ObjectHash, 64) {
				return p, fmt.Errorf("invalid exact V3 resource floor")
			}
		}
	}
	if n > 2048 {
		return p, fmt.Errorf("V3 resource floor capacity exceeded")
	}
	return out, nil
}
func NewWithReplicaPolicy(cfg Config, broker *credbroker.Broker, journal *alert.DurableJournal, gate Gate, workloads *workloadidentity.Registry, policy ReplicaResourcePolicy) (*Engine, error) {
	if !bounded(cfg.NodeID, 128) || !validBoot(cfg.BootID) || broker == nil || journal == nil || workloads == nil || !gateAvailable(gate) {
		return nil, fmt.Errorf("explicit V3 engine dependencies required")
	}
	native, ok := gate.(*NativeGate)
	if !ok || native.cfg.ReplicaProvider == nil {
		return nil, fmt.Errorf("actual V3 NativeGate required")
	}
	copied, err := cloneReplicaResourcePolicy(policy, cfg.NodeID, cfg.BootID)
	if err != nil {
		return nil, err
	}
	e := &Engine{workloads: workloads, cfg: Config{NodeID: cfg.NodeID, BootID: cfg.BootID, Policy: Policy{}}, broker: broker, journal: journal, gate: gate, now: time.Now, bootNow: runtimecontext.BootNS, replicaPolicy: &copied}
	return e, nil
}
func (e *Engine) validateReplicaGrant(s SignedNativeGrantV3, at time.Time) error {
	if e == nil || e.replicaPolicy == nil {
		return fmt.Errorf("V3 resource policy was not explicitly configured")
	}
	a, ok := e.replicaPolicy.Authorities[s.Signer]
	if !ok {
		return fmt.Errorf("untrusted V3 resource signer")
	}
	if err := VerifyNativeGrantV3(s, a.PublicKey, at); err != nil {
		return err
	}
	g := s.Grant
	for _, f := range a.Floors {
		if f.Target == g.Target && f.RoleEpoch == g.RoleEpoch && f.Generation == g.Generation && f.GenerationApprovalDigest == g.GenerationApprovalDigest && f.ConfinementFloorDigest == g.ConfinementFloorDigest && f.DeploymentDigest == g.DeploymentDigest && f.SecretID == g.SecretID && f.Purpose == g.Purpose && f.ObjectHash == g.ObjectHash {
			return nil
		}
	}
	return fmt.Errorf("V3 capability exceeds exact locally approved resource floor")
}

// ReleaseReplica owns the V3 nonce and plaintext boundary. NativeGate/provider
// derives the identity from the actual registry and retains the original socket
// pin; no V1/V2 identity or Grant conversion occurs.
func (e *Engine) ReleaseReplica(ctx context.Context, pin *PinnedPeer, signed SignedNativeGrantV3, object *credbroker.SealedFile, deliver func(context.Context, []byte, workloadidentity.ObservedReplicaProcess) error) error {
	if e == nil || ctx == nil || pin == nil || object == nil || deliver == nil {
		return fmt.Errorf("complete V3 release dependencies required")
	}
	now := e.now().UTC()
	if err := e.validateReplicaGrant(signed, now); err != nil {
		setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
		return err
	}
	g := signed.Grant
	if len(object.Ciphertext) > MaxPlaintext+28 {
		return fmt.Errorf("native V3 object oversized")
	}
	sf := *object
	sf.Ciphertext = append([]byte(nil), object.Ciphertext...)
	hash, err := ObjectHash(&sf)
	if err != nil || hash != g.ObjectHash || sf.Meta.Purpose != g.Purpose {
		return fmt.Errorf("V3 sealed object differs from signed resource floor")
	}
	gate, ok := e.gate.(*NativeGate)
	if !ok || gate.cfg.ReplicaProvider == nil {
		return fmt.Errorf("actual V3 native gate required")
	}
	var callbackUsed, callbackClosed bool
	var callbackErr error
	action := func(admitted context.Context, id workloadidentity.ObservedReplicaProcess) error {
		if callbackClosed || callbackUsed {
			return fmt.Errorf("V3 release callback escaped or reused")
		}
		callbackUsed = true
		if admitted == nil {
			return fmt.Errorf("V3 admission context required")
		}
		delivery, cancel := intersectAdmission(ctx, admitted)
		defer cancel()
		if err := delivery.Err(); err != nil {
			return err
		}
		if err := e.validateReplicaGrant(signed, e.now().UTC()); err != nil {
			return err
		}
		idValue := NativeGrantV3ID(signed)
		receipt := replicaAuthorizationReceipt(idValue, id, signed)
		inserted, err := e.journal.AcceptFirst(delivery, idValue, receipt)
		if err != nil {
			return fmt.Errorf("V3 nonce evidence unavailable: %w", err)
		}
		if !inserted {
			return fmt.Errorf("V3 capability already consumed")
		}
		markNativeAuditAuthorizationV3(ctx, idValue)
		if err := delivery.Err(); err != nil {
			return err
		}
		if err := e.validateReplicaGrant(signed, e.now().UTC()); err != nil {
			return err
		}
		plaintext, err := e.broker.Unseal(&sf)
		if err != nil {
			return fmt.Errorf("V3 secret object authentication failed")
		}
		defer clear(plaintext)
		if len(plaintext) > MaxPlaintext {
			return fmt.Errorf("V3 plaintext exceeds bound")
		}
		if err := delivery.Err(); err != nil {
			return err
		}
		if err := e.validateReplicaGrant(signed, e.now().UTC()); err != nil {
			return err
		}
		if err := deliver(delivery, plaintext, id); err != nil {
			return err
		}
		return delivery.Err()
	}
	err = gate.WithAllowedReplicaRelease(ctx, pin, g, func(admitted context.Context, id workloadidentity.ObservedReplicaProcess) error {
		callbackErr = action(admitted, id)
		return callbackErr
	})
	callbackClosed = true
	if err != nil {
		return err
	}
	if !callbackUsed {
		return fmt.Errorf("V3 native gate did not invoke release")
	}
	return callbackErr
}
func replicaAuthorizationReceipt(id string, actual workloadidentity.ObservedReplicaProcess, s SignedNativeGrantV3) model.Alert {
	e := model.NewEvent("secret.release.replica.v3", model.SeverityNotice)
	raw, _ := hex.DecodeString(id)
	copy(e.ID[:], raw[:16])
	e.PID = actual.Observation.PID
	e.UID = actual.Observation.UID
	e.CGroupID = actual.Observation.CgroupID
	e.Tags = map[string]string{"durable_alert_id": id, "evidence_stage": "v3_authorization_accepted_before_release", "delivery": "unproven", "learnable": "false", "learning_exclusion": "native replica release"}
	b := actual.Binding.Payload
	e.Raw = struct {
		Target                       workloadidentity.ReplicaTarget `json:"target"`
		Process                      workloadidentity.ProcessRef    `json:"process"`
		BindingID                    string                         `json:"binding_id"`
		RoleEpoch, Generation        uint64
		ApprovalDigest, OriginDigest string
	}{b.Target, b.Process, b.BindingID, b.RoleEpoch, b.Generation, b.GenerationDigest, s.Grant.VerifiedOriginDigest}
	return model.Alert{Event: e, RuleID: "secret.release.replica.v3", Reason: "single-use V3 authorization accepted before release; delivery and application receipt unproven", Mode: model.ModeDetect, Action: "log", Class: 1}
}
func markNativeAuditAuthorizationV3(ctx context.Context, id string) {
	if a := nativeAuditFrom(ctx); a != nil {
		a.mu.Lock()
		a.record.AuthorizationAccepted = true
		a.record.AuthorizationID = id
		a.record.RequestReference = "accepted_replica_v3_authority"
		a.mu.Unlock()
	}
}
