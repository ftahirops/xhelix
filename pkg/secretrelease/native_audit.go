package secretrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// NativeAuditCode is a bounded classification, never a serialized provider error.
// Unknown gate faults are operational failures, not invented attack verdicts.
type NativeAuditCode string

const (
	NativeAuditPeerDenied          NativeAuditCode = "peer_denied"
	NativeAuditProtocolDenied      NativeAuditCode = "protocol_denied"
	NativeAuditIdentityDenied      NativeAuditCode = "identity_denied"
	NativeAuditSignatureDenied     NativeAuditCode = "signature_denied"
	NativeAuditPolicyDenied        NativeAuditCode = "policy_denied"
	NativeAuditReplayDenied        NativeAuditCode = "capability_replay_denied"
	NativeAuditEvidenceUnavailable NativeAuditCode = "terminal_evidence_unavailable"
	NativeAuditOperationalFailure  NativeAuditCode = "unclassified_operational_failure"
	NativeAuditPanic               NativeAuditCode = "handler_panic"
)

type NativeAuditActor struct {
	PID                      uint32                       `json:"pid"`
	UID                      uint32                       `json:"uid"`
	Source                   string                       `json:"source"`
	Process                  *workloadidentity.ProcessRef `json:"process,omitempty"`
	KernelEventBootNS        uint64                       `json:"kernel_event_boot_ns,omitempty"`
	RegistryRevision         uint64                       `json:"registry_revision,omitempty"`
	Scope                    *workloadidentity.Scope      `json:"scope,omitempty"`
	Generation               uint64                       `json:"generation,omitempty"`
	DeploymentDigest         string                       `json:"deployment_digest,omitempty"`
	ManifestHash             string                       `json:"manifest_hash,omitempty"`
	BindingID                string                       `json:"binding_id,omitempty"`
	RoleEpoch                uint64                       `json:"role_epoch,omitempty"`
	GenerationApprovalDigest string                       `json:"generation_approval_digest,omitempty"`
	LifetimeAdmissionDigest  string                       `json:"lifetime_admission_digest,omitempty"`
	OriginReference          string                       `json:"origin_reference,omitempty"`
	LedgerInstance           string                       `json:"ledger_instance,omitempty"`
	LedgerRevision           uint64                       `json:"ledger_revision,omitempty"`
	MigrationDigest          string                       `json:"migration_digest,omitempty"`
}

// NativeAuditRecord contains no grant/ciphertext/plaintext/key/packet body.
// Requested hashes remain assertions until durable authorization acceptance.
// Packet written means kernel transport completion, never application receipt.
type NativeAuditRecord struct {
	Version               int              `json:"version"`
	NodeID                string           `json:"node_id"`
	BootID                string           `json:"boot_id"`
	AttemptID             string           `json:"attempt_id"`
	StartedAt             time.Time        `json:"started_at"`
	CompletedAt           time.Time        `json:"completed_at"`
	Actor                 NativeAuditActor `json:"actor"`
	RequestedSecretHash   string           `json:"requested_secret_hash,omitempty"`
	RequestedPurposeHash  string           `json:"requested_purpose_hash,omitempty"`
	RequestReference      string           `json:"request_reference"`
	Stage                 string           `json:"stage"`
	Code                  NativeAuditCode  `json:"code,omitempty"`
	Outcome               string           `json:"outcome"`
	AuthorizationID       string           `json:"authorization_id,omitempty"`
	AuthorizationAccepted bool             `json:"authorization_accepted"`
	Effect                string           `json:"effect"`
	ApplicationReceipt    string           `json:"application_receipt"`
}
type nativeAuditCollector struct {
	mu                                                    sync.Mutex
	event                                                 model.Event
	record                                                NativeAuditRecord
	writeAttempted, packetWritten, writeUncertain, failed bool
	candidateAuthorizationID                              string
}
type nativeAuditContextKey struct{}
type nativeAuditFault struct{ code string }

func nativeAuditFrom(ctx context.Context) *nativeAuditCollector {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(nativeAuditContextKey{}).(*nativeAuditCollector)
	return a
}
func newNativeAudit(connection runtimecontext.Credentials, boot string) *nativeAuditCollector {
	event := model.NewEvent("native.secret.audit", model.SeverityNotice)
	h := sha256.Sum256(append([]byte("xhelix.native.terminal-audit.v1\x00"+boot+"\x00"), event.ID[:]...))
	id := hex.EncodeToString(h[:])
	return &nativeAuditCollector{event: event, record: NativeAuditRecord{Version: 1, AttemptID: id, StartedAt: event.Time, Actor: NativeAuditActor{PID: connection.PID, UID: connection.UID, Source: "kernel_connection_credentials"}, RequestReference: "unavailable", Stage: "connection", Effect: "not_attempted", ApplicationReceipt: "unknown"}}
}
func (a *nativeAuditCollector) stage(stage string) {
	a.mu.Lock()
	a.record.Stage = stage
	a.mu.Unlock()
}
func (a *nativeAuditCollector) requested(signed SignedGrant) {
	g := signed.Grant
	a.mu.Lock()
	defer a.mu.Unlock()
	secret := sha256.Sum256([]byte("xhelix.native.requested-secret.v1\x00" + g.Binding.SecretID))
	purpose := sha256.Sum256([]byte("xhelix.native.requested-purpose.v1\x00" + g.Binding.Purpose))
	a.record.RequestedSecretHash = hex.EncodeToString(secret[:])
	a.record.RequestedPurposeHash = hex.EncodeToString(purpose[:])
	a.record.RequestReference = "untrusted_request_assertion"
	a.candidateAuthorizationID = ID(signed)
}
func (a *nativeAuditCollector) messagePeer(c runtimecontext.Credentials) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.Actor = NativeAuditActor{PID: c.PID, UID: c.UID, Source: "kernel_message_credentials"}
}
func (a *nativeAuditCollector) failure(code NativeAuditCode) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failed = true
	if a.record.Code == "" || code == NativeAuditPanic {
		a.record.Code = code
	}
}

// Engine hooks only copy bounded independently joined facts while locks are
// held. They never perform persistence, emit callbacks or consult the scorer.
func captureNativeAuditActor(ctx context.Context, id workloadidentity.ObservedProcess) {
	a := nativeAuditFrom(ctx)
	if a == nil || !id.Workload.Authenticated || id.Observation.Ambiguous || id.Observation.UID == 0 || id.Observation.StartBootNS == 0 || id.Observation.EventBootNS == 0 || id.RegistryRevision == 0 {
		return
	}
	w := id.Workload
	scope := workloadidentity.Scope{Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Role: w.BindingRole}
	ref := id.Observation.ProcessRef
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.Actor = NativeAuditActor{PID: ref.PID, UID: id.Observation.UID, Source: "kernel_identity_and_signed_intent_at_request", Process: &ref, KernelEventBootNS: id.Observation.EventBootNS, RegistryRevision: id.RegistryRevision, Scope: &scope, Generation: w.Generation, DeploymentDigest: w.DeploymentDigest, ManifestHash: w.ManifestHash}
	a.event.PID, a.event.UID, a.event.CGroupID = ref.PID, id.Observation.UID, ref.CgroupID
	a.event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: id.BootID, StartBootNS: ref.StartBootNS, EventBootNS: id.Observation.EventBootNS}
	copied := w
	copied.Role = w.BindingRole
	a.event.Workload = &copied
}
func setNativeAuditDecision(ctx context.Context, code NativeAuditCode) {
	if a := nativeAuditFrom(ctx); a != nil {
		a.failure(code)
	}
}
func markNativeAuditAuthorization(ctx context.Context) {
	if a := nativeAuditFrom(ctx); a != nil {
		a.mu.Lock()
		a.record.AuthorizationAccepted = true
		a.record.AuthorizationID = a.candidateAuthorizationID
		a.record.RequestReference = "accepted_authority_binding"
		a.mu.Unlock()
	}
}
func markNativeAuditWriteAttempt(ctx context.Context) {
	if a := nativeAuditFrom(ctx); a != nil {
		a.mu.Lock()
		a.writeAttempted = true
		a.record.Stage = "native_packet_write"
		a.mu.Unlock()
	}
}
func (a *nativeAuditCollector) writeResult(written, uncertain bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.packetWritten = a.packetWritten || written
	a.writeUncertain = a.writeUncertain || uncertain
}
func (a *nativeAuditCollector) mayHaveWritten() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.writeAttempted || a.packetWritten || a.writeUncertain
}
func (a *nativeAuditCollector) alert() model.Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.record
	r.CompletedAt = time.Now().UTC()
	rule := "native.secret.failed"
	severity := model.SeverityWarn
	switch {
	case a.packetWritten:
		r.Effect = "packet_written"
		r.Outcome = "packet_written"
		rule = "native.secret.packet_written"
		severity = model.SeverityNotice
		if a.failed {
			r.Outcome = "post_write_failure"
			rule = "native.secret.write_uncertain"
			severity = model.SeverityWarn
		}
	case a.writeAttempted || a.writeUncertain:
		r.Effect = "write_unconfirmed"
		r.Outcome = "write_uncertain"
		rule = "native.secret.write_uncertain"
	default:
		r.Effect = "not_attempted"
		r.Outcome = "operational_failure"
		switch r.Code {
		case NativeAuditPeerDenied, NativeAuditProtocolDenied, NativeAuditIdentityDenied, NativeAuditSignatureDenied, NativeAuditPolicyDenied, NativeAuditReplayDenied:
			r.Outcome = "denied"
			rule = "native.secret.denied"
		}
	}
	if r.Code == "" && a.failed {
		r.Code = NativeAuditOperationalFailure
	}
	e := a.event
	e.Severity = severity
	e.PID, e.UID = r.Actor.PID, r.Actor.UID
	e.Tags = map[string]string{"durable_alert_id": r.AttemptID, "evidence_stage": "native_terminal_outcome", "learning_exclusion": "native authorization audit is not baseline learning evidence", "learnable": "false", "effect": r.Effect, "application_receipt": "unknown", "decision_code": string(r.Code)}
	e.Raw = r
	class := 2
	if r.Outcome == "denied" && r.Code != NativeAuditProtocolDenied {
		class = 1
	}
	return model.Alert{Event: e, RuleID: rule, Reason: "Native secret-gate terminal evidence; requested reference trust and transport effect are recorded separately; application receipt unknown", Mode: model.ModeDetect, Action: "log", Class: class}
}
func (s *SocketServer) failAudit(code string) {
	s.auditFailures.Add(1)
	if s.auditFault.CompareAndSwap(nil, &nativeAuditFault{code: code}) && s.cancel != nil {
		// Withdraw this listener and all request contexts immediately, rather
		// than waiting for the periodic native health source to see the fault.
		// Terminal writes retain their separately owned draining lifecycle.
		s.cancel()
	}
}

// CheckAudit is a lock-free sticky evidence-health projection. Normal socket
// shutdown itself is not a new fault; handlers own/join bounded terminal writes.
func (s *SocketServer) CheckAudit(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("audit health context required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.auditFault.Load() != nil {
		return fmt.Errorf("native terminal evidence unavailable")
	}
	return nil
}
func (s *SocketServer) finishNativeAudit(a *nativeAuditCollector) {
	defer func() {
		if recover() != nil {
			s.failAudit("audit_panic")
		}
	}()
	if s.auditCtx == nil || s.engine == nil || s.engine.journal == nil {
		s.failAudit("audit_owner_unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(s.auditCtx, 500*time.Millisecond)
	defer cancel()
	a.mu.Lock()
	a.record.NodeID, a.record.BootID = s.engine.cfg.NodeID, s.engine.cfg.BootID
	a.mu.Unlock()
	record := a.alert()
	id := record.Event.Tags["durable_alert_id"]
	inserted, err := s.engine.journal.Accept(ctx, id, record)
	if err != nil {
		s.failAudit("audit_persistence_failed")
		return
	}
	if inserted && s.cfg.Emit != nil {
		func() {
			defer func() {
				if recover() != nil {
					s.failAudit("audit_emit_panic")
				}
			}()
			s.cfg.Emit(record)
		}()
	}
}
