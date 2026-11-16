package secretrelease

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const MaxPlaintext = 64 << 10

// Gate must hold incident, health, confinement/membership and single-owner
// restrictions stable around action, invoking it synchronously at most once.
// Engine owns live-peer readback and holds pin, observer and registry locks;
// callbacks must not re-enter or close those objects. A nil gate denies
// construction; no permissive production gate is provided. The callback requires
// an admission context canceled on authority withdrawal, with a deadline no later
// than the authority lease. Cancellation cannot recall already delivered bytes.
type Gate interface {
	WithAllowedRelease(context.Context, workloadidentity.ObservedProcess, Grant, func(context.Context) error) error
}
type Config struct {
	NodeID, BootID string
	Policy         Policy
}

// Peer is supplied by the native transport from per-message credentials and a
// verified live process pin. Application request fields must never populate it.
type Peer struct {
	PID, UID       uint32
	PinnedAtBootNS uint64
}

type Engine struct {
	workloads     *workloadidentity.Registry
	cfg           Config
	broker        *credbroker.Broker
	journal       *alert.DurableJournal
	gate          Gate
	now           func() time.Time
	bootNow       func() (uint64, error)
	replicaPolicy *ReplicaResourcePolicy
}

func New(cfg Config, broker *credbroker.Broker, journal *alert.DurableJournal, gate Gate, workloads *workloadidentity.Registry) (*Engine, error) {
	if !bounded(cfg.NodeID, 128) || !validBoot(cfg.BootID) || cfg.Policy.Version != 1 && cfg.Policy.Version != 2 || len(cfg.Policy.Authorities) == 0 || len(cfg.Policy.Authorities) > 64 || broker == nil || journal == nil || gate == nil || workloads == nil {
		return nil, fmt.Errorf("explicit native release dependencies and authority required")
	}
	if !gateAvailable(gate) {
		return nil, fmt.Errorf("native release gate unavailable")
	}
	if native, ok := gate.(*NativeGate); ok && (native.cfg.NodeID != cfg.NodeID || native.cfg.BootID != cfg.BootID || native.workloads != workloads) {
		return nil, fmt.Errorf("native gate identity registry differs from release engine")
	}
	policy := Policy{Version: cfg.Policy.Version, Authorities: map[string]Authority{}}
	floors := 0
	for name, a := range cfg.Policy.Authorities {
		if !bounded(name, 128) || len(a.PublicKey) != ed25519.PublicKeySize || len(a.Floors)+len(a.RoleFloors) == 0 || len(a.Floors)+len(a.RoleFloors) > 512 || cfg.Policy.Version == 1 && len(a.RoleFloors) != 0 {
			return nil, fmt.Errorf("invalid secret authority")
		}
		floors += len(a.Floors) + len(a.RoleFloors)
		if floors > 512 {
			return nil, fmt.Errorf("secret authority capacity exceeded")
		}
		copied := Authority{PublicKey: append(ed25519.PublicKey(nil), a.PublicKey...), Floors: append([]Binding(nil), a.Floors...), RoleFloors: append([]RoleBindingFloor(nil), a.RoleFloors...)}
		for _, f := range copied.Floors {
			if f.validate() != nil || f.NodeID != cfg.NodeID || f.BootID != cfg.BootID {
				return nil, fmt.Errorf("secret authority floor invalid or targets another node/boot")
			}
		}
		for _, floor := range copied.RoleFloors {
			if err := validateMeasuredResourceFloor(floor, cfg.NodeID, cfg.BootID, gate); err != nil {
				return nil, err
			}
		}
		policy.Authorities[name] = copied
	}
	cfg.Policy = policy
	return &Engine{workloads: workloads, cfg: cfg, broker: broker, journal: journal, gate: gate, now: time.Now, bootNow: runtimecontext.BootNS}, nil
}
func (e *Engine) validateIdentity(id workloadidentity.ObservedProcess, g Grant) error {
	w, o, b := id.Workload, id.Observation, g.Binding
	at := e.now().UTC()
	boot, err := e.bootNow()
	if err != nil || !w.Authenticated || id.NodeID != e.cfg.NodeID || id.BootID != e.cfg.BootID || b.NodeID != id.NodeID || b.BootID != id.BootID || id.RegistryRevision == 0 || id.BindingExpiresAt.IsZero() || !at.Before(id.BindingExpiresAt) || o.BootID != id.BootID || o.Ambiguous || o.ProcessRef != g.Process || o.UID != b.UID || o.EventBootNS == 0 || boot < o.EventBootNS || boot-o.EventBootNS > uint64(30*time.Second) || w.Organization != b.Scope.Organization || w.Tenant != b.Scope.Tenant || w.Application != b.Scope.Application || w.BindingRole != b.Scope.Role || w.Role != b.Scope.Role || w.Generation != b.Generation || w.DeploymentDigest != b.DeploymentDigest || w.ManifestHash != b.ManifestHash {
		return fmt.Errorf("secret grant does not match fresh observed role identity")
	}
	return g.validate(at)
}

// Release joins peer identity under the registry read lock and holds it through
// gate admission, durable acceptance and synchronous delivery. Cached identities
// cannot bypass binding revocation. It remains internal to a trusted native
// transport: the live pin must originate from kernel per-message credentials.
// Delivery borrows a byte slice until callback return; it must not retain it.
// Delivery must honor the supplied context through its final IO operation.
// Durable acceptance consumes the grant even if decrypt/delivery later fails.
func (e *Engine) Release(ctx context.Context, pin *PinnedPeer, signed SignedGrant, object *credbroker.SealedFile, deliver func(context.Context, []byte) error) error {
	if pin == nil {
		return fmt.Errorf("live peer pin required")
	}
	if native, ok := e.gate.(*NativeGate); ok && !pin.ownedBy(native.observer) {
		return fmt.Errorf("native gate and live pin observers differ")
	}
	return pin.withBoundary(func(peer Peer, check func(workloadidentity.ObservedProcess) error) error {
		return e.releasePeer(ctx, peer, signed, object, deliver, check)
	})
}

func (e *Engine) releasePeer(ctx context.Context, peer Peer, signed SignedGrant, object *credbroker.SealedFile, deliver func(context.Context, []byte) error, check func(workloadidentity.ObservedProcess) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deliver == nil || check == nil {
		return fmt.Errorf("live peer verification and delivery required")
	}
	joined := false
	err := e.workloads.WithObservedProcess(e.cfg.BootID, peer.PID, peer.UID, peer.PinnedAtBootNS, func(id workloadidentity.ObservedProcess) error {
		if err := check(id); err != nil {
			setNativeAuditDecision(ctx, NativeAuditIdentityDenied)
			return err
		}
		joined = true
		captureNativeAuditActor(ctx, id)
		return e.releaseObserved(ctx, id, signed, object, func(deliveryCtx context.Context, pt []byte) error {
			if err := check(id); err != nil {
				return err
			}
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			return deliver(deliveryCtx, pt)
		})
	})
	if err != nil && !joined {
		setNativeAuditDecision(ctx, NativeAuditIdentityDenied)
	}
	return err
}

func (e *Engine) releaseObserved(ctx context.Context, id workloadidentity.ObservedProcess, signed SignedGrant, object *credbroker.SealedFile, deliver func(context.Context, []byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !bounded(signed.Signer, 128) || len(signed.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		setNativeAuditDecision(ctx, NativeAuditSignatureDenied)
		return fmt.Errorf("bounded signed secret capability required")
	}
	if deliver == nil {
		return fmt.Errorf("explicit secret delivery required")
	}
	g := signed.Grant
	if err := e.validateIdentity(id, g); err != nil {
		setNativeAuditDecision(ctx, NativeAuditIdentityDenied)
		return err
	}
	a, ok := e.cfg.Policy.Authorities[signed.Signer]
	if !ok {
		setNativeAuditDecision(ctx, NativeAuditSignatureDenied)
		return fmt.Errorf("untrusted secret approval signer")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(a.PublicKey, payload(signed), sig) {
		setNativeAuditDecision(ctx, NativeAuditSignatureDenied)
		return fmt.Errorf("invalid secret approval signature")
	}
	allowed := false
	for _, f := range a.Floors {
		if g.Version == 1 && f == g.Binding {
			allowed = true
			break
		}
	}
	if g.Version == 2 {
		if err := e.measuredGrantAllowed(ctx, id, g, a); err != nil {
			return err
		}
		allowed = true
	}
	if !allowed {
		setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
		return fmt.Errorf("secret approval exceeds local authority floor")
	}
	if object == nil || len(object.Ciphertext) > MaxPlaintext+28 {
		setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
		return fmt.Errorf("native secret object unavailable or oversized")
	}
	sf := *object
	sf.Ciphertext = append([]byte(nil), object.Ciphertext...)
	objectHash, err := ObjectHash(&sf)
	if err != nil || objectHash != g.Binding.ObjectHash || sf.Meta.Purpose != g.Binding.Purpose {
		setNativeAuditDecision(ctx, NativeAuditPolicyDenied)
		return fmt.Errorf("secret object/purpose does not match approved capability")
	}
	var mu sync.Mutex
	closed, used := false, false
	var actionErr error
	action := func(policyCtx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if closed || used {
			actionErr = fmt.Errorf("secret gate callback reused or escaped")
			return actionErr
		}
		used = true
		actionErr = func() error {
			if policyCtx == nil {
				return fmt.Errorf("secret gate admission context required")
			}
			deliveryCtx, cancel := intersectAdmission(ctx, policyCtx)
			defer cancel()
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			if err := e.validateIdentity(id, g); err != nil {
				return err
			}
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			receiptID := ID(signed)
			if audit := nativeAuditFrom(ctx); audit != nil {
				audit.stage("authorization_journal")
			}
			receipt := authorizationReceipt(receiptID, id, signed)
			// The nonce identity is stable across fresh observations, while the
			// original authorization receipt deliberately retains its actual
			// observation. Preserve that first receipt and reject every later
			// use, including a validly signed changed body with the same nonce.
			inserted, err := e.journal.AcceptFirst(deliveryCtx, receiptID, receipt)
			if err != nil {
				return fmt.Errorf("secret authorization evidence unavailable: %w", err)
			}
			if !inserted {
				setNativeAuditDecision(ctx, NativeAuditReplayDenied)
				return fmt.Errorf("secret capability already consumed")
			}
			markNativeAuditAuthorization(ctx)
			// Expiry/cancellation may have changed during durable IO. Never release on
			// a stale admission, even though its capability is now safely consumed.
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			if err := e.validateIdentity(id, g); err != nil {
				return err
			}
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			pt, err := e.broker.Unseal(&sf)
			if err != nil {
				return fmt.Errorf("secret object authentication failed")
			}
			defer clear(pt)
			if len(pt) > MaxPlaintext {
				return fmt.Errorf("native secret plaintext too large")
			}
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			if err := e.validateIdentity(id, g); err != nil {
				return err
			}
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			return deliver(deliveryCtx, pt)
		}()
		return actionErr
	}
	if audit := nativeAuditFrom(ctx); audit != nil {
		audit.stage("native_gate")
	}
	gateErr := e.gate.WithAllowedRelease(ctx, id, g, action)
	mu.Lock()
	closed = true
	invoked, innerErr := used, actionErr
	mu.Unlock()
	if gateErr != nil {
		return gateErr
	}
	if !invoked {
		return fmt.Errorf("secret gate did not admit delivery")
	}
	return innerErr
}
func authorizationReceipt(receiptID string, id workloadidentity.ObservedProcess, signed SignedGrant) model.Alert {
	// The receipt preserves the first actual observed identity. Its capability
	// ID remains stable across later fresh observations; AcceptFirst retains this
	// original body and rejects later consumption. Journal AcceptedAt is actual
	// authorization time; Event.Time is grant issuance.
	e := model.NewEvent("secret.release", model.SeverityNotice)
	rawID, _ := hex.DecodeString(receiptID)
	copy(e.ID[:], rawID[:16])
	if e.ID == (ulid.ULID{}) {
		e.ID[15] = 1
	}
	e.Time = signed.Grant.IssuedAt
	e.PID = id.Observation.PID
	e.UID = id.Observation.UID
	e.CGroupID = id.Observation.CgroupID
	e.Tags = map[string]string{"durable_alert_id": receiptID, "evidence_stage": "authorization_accepted_before_release", "delivery": "unproven"}
	e.Raw = struct {
		Grant    SignedGrant                      `json:"grant"`
		Identity workloadidentity.ObservedProcess `json:"identity"`
	}{signed, id}
	return model.Alert{Event: e, RuleID: "secret.release_authorized", Reason: "single-use secret authorization accepted before delivery; delivery and external credential revocation unproven", Mode: model.ModeDetect, Action: "log", Class: 1}
}
