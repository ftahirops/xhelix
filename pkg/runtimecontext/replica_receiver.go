package runtimecontext

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// isReplicaRuntimeFrameV2 only dispatches. DecodeReplicaFrameV2 performs the
// authoritative strict parse and rejects ambiguous/unknown fields.
func isReplicaRuntimeFrameV2(raw []byte) bool {
	var envelope struct {
		Frame json.RawMessage `json:"frame"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Frame) == 0 {
		return false
	}
	var frame struct {
		Version int             `json:"version"`
		Replica json.RawMessage `json:"replica"`
	}
	if json.Unmarshal(envelope.Frame, &frame) != nil {
		return false
	}
	return frame.Version == ReplicaRuntimeVersion || len(frame.Replica) != 0
}

func (s *Session) acceptReplicaFrameV2(raw []byte, cred Credentials) (*model.Event, Ack, error) {
	ack := Ack{}
	signed, err := DecodeReplicaFrameV2(raw)
	if err != nil {
		return nil, ack, err
	}
	f := signed.Frame
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || f.Session != s.epoch || f.Sequence != s.sequence+1 {
		return nil, ack, fmt.Errorf("runtime V2 replay/session/sequence mismatch")
	}
	g, ok := s.receiver.policy.Signers[signed.Signer]
	if !ok || VerifyReplicaFrameV2(signed, g.PublicKey) != nil {
		return nil, ack, fmt.Errorf("untrusted or invalid replica runtime V2 signer")
	}
	uidOK := false
	for _, uid := range g.UIDs {
		uidOK = uidOK || uid == cred.UID
	}
	if !uidOK || cred.PID != f.Process.PID {
		return nil, ack, fmt.Errorf("replica runtime V2 peer process/uid mismatch")
	}
	lookup, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var event *model.Event
	var acceptedAck Ack
	err = s.receiver.workloads.WithObservedReplicaRuntimeReport(lookup, f.BootID, cred.PID, cred.UID, f.Process, f.EventBootNS, func(callbackCtx context.Context, observed workloadidentity.ObservedReplicaProcess) error {
		if err := callbackCtx.Err(); err != nil {
			return err
		}
		binding := observed.Binding.Payload
		actualScope := binding.Target.Scope
		claims := f.Replica
		if observed.NodeID != f.NodeID || observed.BootID != f.BootID || actualScope != g.Scope || claims.BindingID != binding.BindingID || claims.RoleEpoch != binding.RoleEpoch || claims.Generation != binding.Generation || claims.GenerationApprovalDigest != workloadidentity.HashGenerationApprovalV2(observed.Generation) || claims.LifetimeAdmissionDigest != workloadidentity.HashLifetimeBindingV2(observed.Binding) {
			return fmt.Errorf("replica runtime V2 claims differ from current observed binding or source grant")
		}
		workload := replicaWorkloadFromObserved(observed)
		bindingRaw, err := json.Marshal(struct {
			Signer          string
			Node, Boot      string
			Scope           workloadidentity.Scope
			Process         workloadidentity.ProcessRef
			Claims          ReplicaBindingClaimsV2
			LedgerInstance  string
			MigrationDigest string
			RoleLeaseDigest string
		}{signed.Signer, observed.NodeID, observed.BootID, actualScope, f.Process, claims, observed.LedgerInstance, observed.MigrationDigest, observed.RoleLeaseDigest})
		if err != nil {
			return err
		}
		internal := Frame{
			Version: 1, NodeID: observed.NodeID, BootID: observed.BootID, Scope: actualScope,
			Generation: binding.Generation, Process: f.Process, Session: f.Session,
			Sequence: f.Sequence, EventBootNS: f.EventBootNS, HTTP: f.HTTP,
			EndOutcome: f.EndOutcome, Stage: f.Stage, Context: f.Context, Operation: f.Operation,
			HandoffTarget: f.HandoffTarget, HandoffToken: f.HandoffToken,
		}
		reportHash := HashReplicaFrameV2(signed)
		var runtimeProof *model.ReplicaRuntimeReportIdentity
		if f.Stage != "ping" {
			runtimeProof = &model.ReplicaRuntimeReportIdentity{Version: 2, BindingID: claims.BindingID, RoleEpoch: claims.RoleEpoch, Generation: claims.Generation, GenerationApprovalDigest: claims.GenerationApprovalDigest, LifetimeAdmissionDigest: claims.LifetimeAdmissionDigest, Session: f.Session, ExecutionID: f.Context.ID, BeginSequence: f.Context.BeginSequence, Sequence: f.Sequence, ReportEventBootNS: f.EventBootNS, ReportHash: reportHash}
		}
		eventOut, response, err := s.acceptVerifiedFrame(internal, signed.Signer, g, workload, cred, reportHash, bindingRaw, signed, runtimeProof, ReplicaRuntimeVersion)
		if err != nil {
			return err
		}
		event, acceptedAck = eventOut, response
		return callbackCtx.Err()
	})
	if err != nil {
		return nil, ack, err
	}
	return event, acceptedAck, nil
}

func replicaWorkloadFromObserved(observed workloadidentity.ObservedReplicaProcess) *model.WorkloadContext {
	b := observed.Binding.Payload
	scope := b.Target.Scope
	identity := &model.NativeReplicaIdentity{
		Version: 2, NodeID: observed.NodeID, BootID: observed.BootID,
		Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application,
		Role: scope.Role, DeploymentDigest: b.DeploymentDigest, Generation: b.Generation,
		RoleEpoch: b.RoleEpoch, BindingID: b.BindingID,
		GenerationApprovalDigest: workloadidentity.HashGenerationApprovalV2(observed.Generation),
		LifetimeAdmissionDigest:  workloadidentity.HashLifetimeBindingV2(observed.Binding),
		LeaseDigest:              workloadidentity.HashReplicaAuthorizationLeaseV3(observed.Lease),
		MigrationDigest:          observed.MigrationDigest, RoleLeaseDigest: observed.RoleLeaseDigest,
		LedgerInstance: observed.LedgerInstance, LedgerRevision: observed.LedgerRevision,
		RegistryRevision: observed.RegistryRevision, PID: observed.Observation.PID,
		UID: observed.Observation.UID, CGroupID: observed.Observation.CgroupID,
		ProcessStartBootNS: observed.Observation.StartBootNS, EventBootNS: observed.Observation.EventBootNS,
		ValidatedAtBootNS: observed.ValidatedAtBootNS,
	}
	return &model.WorkloadContext{Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, DeploymentDigest: b.DeploymentDigest, Generation: b.Generation, Role: scope.Role, BindingRole: scope.Role, Signer: observed.Binding.Signer, NativeReplica: identity}
}
