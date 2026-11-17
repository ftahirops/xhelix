//go:build linux

package runtimecontext

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeReplicaHandoffFixture(t *testing.T) (*workloadidentity.Registry, *workloadidentity.ReplicaStore, workloadidentity.Scope, []workloadidentity.ProcessRef, ed25519.PrivateKey) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected replica registry fixture requires root; no host changes")
	}
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	_, policyKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, bindingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, runtimeKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic process identities keep the fixture independent of the test runner's UID.
	uid, gid := uint32(10001), uint32(10001)
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}
	target := workloadidentity.ReplicaTarget{NodeID: "node", BootID: testBoot, Scope: scope}
	now := time.Now().UTC().Truncate(time.Millisecond)
	processes := []workloadidentity.ProcessRef{{PID: 4201, StartBootNS: 10, CgroupID: 99}, {PID: 4202, StartBootNS: 11, CgroupID: 100}}
	cgroupIDs := []uint64{99, 100}
	generationPayload := workloadidentity.GenerationApprovalV2{Version: 2, Target: target, RoleEpoch: 1, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), UID: uid, GID: gid, ConfinementFloorDigest: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), AppSHA256: strings.Repeat("d", 64), CgroupIDs: cgroupIDs, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(50 * time.Minute)}
	generation, err := workloadidentity.SignGenerationApprovalV2(generationPayload, "policy", policyKey)
	if err != nil {
		t.Fatalf("sign generation: %v", err)
	}
	generationFloor := workloadidentity.ReplicaGenerationFloor{Generation: 1, GenerationDigest: workloadidentity.HashGenerationApprovalV2(generation), DeploymentDigest: generationPayload.DeploymentDigest, UID: uid, GID: gid, ConfinementFloorDigest: generationPayload.ConfinementFloorDigest, HelperSHA256: generationPayload.HelperSHA256, AppSHA256: generationPayload.AppSHA256, CgroupIDs: cgroupIDs}
	floor := workloadidentity.ReplicaTrustFloor{Target: target, RoleEpoch: 1, Generations: []workloadidentity.ReplicaGenerationFloor{generationFloor}}
	trust := workloadidentity.ReplicaTrustPolicy{Version: 2, Keys: map[string]workloadidentity.ReplicaTrustGrant{
		"policy":  {PublicKey: policyKey.Public().(ed25519.PublicKey), Purposes: []workloadidentity.ReplicaPurpose{workloadidentity.ReplicaPurposeGeneration, workloadidentity.ReplicaPurposeRole, workloadidentity.ReplicaPurposeRoleLease, workloadidentity.ReplicaPurposeMode}, Floors: []workloadidentity.ReplicaTrustFloor{floor}, MaxValidity: time.Hour, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour)},
		"binding": {PublicKey: bindingKey.Public().(ed25519.PublicKey), Purposes: []workloadidentity.ReplicaPurpose{workloadidentity.ReplicaPurposeBinding, workloadidentity.ReplicaPurposeLease}, Floors: []workloadidentity.ReplicaTrustFloor{floor}, MaxValidity: time.Hour, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour)},
	}}
	ledgerDir := filepath.Join(state, "ledger")
	if err := os.Mkdir(ledgerDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := workloadidentity.OpenReplicaStore(workloadidentity.ReplicaStoreConfig{Directory: ledgerDir, NodeID: target.NodeID, BootID: target.BootID, Policy: trust})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(context.Background()) })
	if _, err := store.ApplyGeneration(context.Background(), generation); err != nil {
		t.Fatalf("apply generation: %v", err)
	}
	fence := func() workloadidentity.ReplicaFence {
		t.Helper()
		snapshot, err := store.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return workloadidentity.ReplicaFence{StoreInstance: snapshot.Instance, ExpectedRevision: snapshot.Revision, ExpectedHash: snapshot.Hash}
	}
	allowed := []workloadidentity.ReplicaGenerationRef{{Generation: 1, Digest: workloadidentity.HashGenerationApprovalV2(generation)}}
	role, err := workloadidentity.SignRoleStateV2(workloadidentity.RoleStateV2{Version: 2, Target: target, RoleEpoch: 1, Sequence: 1, Action: "allow", GenerationHighWater: 1, AllowedGenerations: allowed, Fence: fence(), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(50 * time.Minute)}, "policy", policyKey)
	if err != nil {
		t.Fatalf("sign role: %v", err)
	}
	if _, err := store.ApplyRole(context.Background(), role); err != nil {
		t.Fatalf("apply role: %v", err)
	}
	roleLease, err := workloadidentity.SignRoleAuthorizationLeaseV2(workloadidentity.RoleAuthorizationLeaseV2{Version: 2, Target: target, RoleEpoch: 1, RoleStateHash: workloadidentity.HashRoleStateV2(role), RoleStateSequence: 1, GenerationHighWater: 1, AllowedGenerations: allowed, LeaseSequence: 1, Fence: fence(), IssuedAt: now.Add(-time.Second), NotBefore: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Minute)}, "policy", policyKey)
	if err != nil {
		t.Fatalf("sign role lease: %v", err)
	}
	if _, err := store.ApplyRoleLease(context.Background(), roleLease); err != nil {
		t.Fatalf("apply role lease: %v", err)
	}
	legacyDir := filepath.Join(state, "legacy")
	if err := os.Mkdir(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPolicy := workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"legacy": {PublicKey: policyKey.Public().(ed25519.PublicKey), Floors: []workloadidentity.Floor{{Scope: scope, BootID: testBoot, CgroupIDs: cgroupIDs}}}}}
	registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(legacyDir, "identity.json"), NodeID: target.NodeID, BootID: target.BootID, Policy: legacyPolicy, ReplicaTrust: &trust})
	if err != nil {
		t.Fatalf("open legacy identity registry: %v", err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	legacySnapshot, err := registry.LegacyRoleSnapshot(context.Background(), scope)
	if err != nil {
		t.Fatalf("legacy role snapshot: %v", err)
	}
	storeSnapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("sign replica mode: %v", err)
	}
	mode, err := workloadidentity.SignReplicaModeTransitionV2(workloadidentity.ReplicaModeTransitionV2{Version: 2, Target: target, RoleEpoch: 1, From: "legacy_v1", To: "replica_v2", LegacyHash: legacySnapshot.Hash, Fence: workloadidentity.ReplicaFence{StoreInstance: storeSnapshot.Instance, ExpectedRevision: storeSnapshot.Revision, ExpectedHash: storeSnapshot.Hash}, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(10 * time.Minute)}, "policy", policyKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.StageReplicaMigration(context.Background(), mode, store); err != nil {
		t.Fatalf("stage replica migration: %v", err)
	}
	if _, err := registry.CommitReplicaMigration(context.Background(), mode, store); err != nil {
		t.Fatalf("commit replica migration: %v", err)
	}
	if err := registry.AttachReplicaLedger(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	for i, process := range processes {
		id := string(rune('a' + i))
		binding, err := workloadidentity.SignLifetimeBindingV2(workloadidentity.LifetimeBindingV2{Version: 2, Target: target, RoleEpoch: 1, BindingID: strings.Repeat(id, 64), Generation: 1, GenerationDigest: workloadidentity.HashGenerationApprovalV2(generation), DeploymentDigest: generationPayload.DeploymentDigest, Process: process, StartTicks: uint64(20 + i), UID: uid, GID: gid, SessionNonce: strings.Repeat(string(rune('1'+i)), 64), Sequence: 1, Action: "bind", Fence: fence(), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Minute)}, "binding", bindingKey)
		if err != nil {
			t.Fatalf("sign process %d lifetime binding: %v", i, err)
		}
		if _, err := store.ApplyBinding(context.Background(), binding); err != nil {
			t.Fatalf("apply process %d lifetime binding: %v", i, err)
		}
		lease, err := workloadidentity.SignReplicaAuthorizationLeaseV3(workloadidentity.ReplicaAuthorizationLeaseV3{Version: 3, Target: target, RoleEpoch: 1, BindingID: binding.Payload.BindingID, Generation: 1, GenerationDigest: binding.Payload.GenerationDigest, LifetimeDigest: workloadidentity.HashLifetimeBindingV2(binding), OriginDigest: strings.Repeat("e", 64), Process: process, SessionNonce: binding.Payload.SessionNonce, LeaseSequence: 1, Fence: fence(), IssuedAt: now.Add(-time.Second), NotBefore: now.Add(-time.Second), ExpiresAt: now.Add(20 * time.Minute)}, "binding", bindingKey)
		if err != nil {
			t.Fatalf("sign process %d authorization lease: %v", i, err)
		}
		if _, err := store.ApplyReplicaLease(context.Background(), lease); err != nil {
			t.Fatalf("apply process %d authorization lease: %v", i, err)
		}
	}
	return registry, store, scope, processes, runtimeKey
}

func observeNativeReplicaForRuntime(t *testing.T, registry *workloadidentity.Registry, process workloadidentity.ProcessRef, uid uint32) uint64 {
	t.Helper()
	at, err := BootNS()
	if err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("ebpf.proc", model.SeverityInfo)
	e.PID, e.UID, e.CGroupID = process.PID, uid, process.CgroupID
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: testBoot, StartBootNS: process.StartBootNS, EventBootNS: at}
	registry.ObserveAndEnrich(&e)
	return at
}

func replicaClaimsForTest(t *testing.T, registry *workloadidentity.Registry, process workloadidentity.ProcessRef, uid uint32, at uint64) ReplicaBindingClaimsV2 {
	t.Helper()
	var observed workloadidentity.ObservedReplicaProcess
	err := registry.WithObservedReplicaRuntimeReport(context.Background(), testBoot, process.PID, uid, process, at, func(ctx context.Context, identity workloadidentity.ObservedReplicaProcess) error {
		observed = identity
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return ReplicaBindingClaimsV2{
		BindingID: observed.Binding.Payload.BindingID, RoleEpoch: observed.Binding.Payload.RoleEpoch,
		Generation:               observed.Binding.Payload.Generation,
		GenerationApprovalDigest: workloadidentity.HashGenerationApprovalV2(observed.Generation),
		LifetimeAdmissionDigest:  workloadidentity.HashLifetimeBindingV2(observed.Binding),
	}
}

func TestReplicaRuntimeV2CrossProcessHandoffUsesNativeRegistryAndOneUseToken(t *testing.T) {
	registry, _, scope, processes, runtimeKey := nativeReplicaHandoffFixture(t)
	uid := uint32(10001)
	for _, process := range processes {
		observeNativeReplicaForRuntime(t, registry, process, uid)
	}
	policy := Policy{Version: 1, Signers: map[string]Grant{"adapter": {PublicKey: runtimeKey.Public().(ed25519.PublicKey), UIDs: []uint32{uid}, Scope: scope, HandoffTargets: []workloadidentity.Scope{scope}, AllowLearning: true, Modules: []ModuleRule{{Module: "worker", Workflows: []string{"job"}}}}}}
	receiver, err := NewReceiver(policy, registry)
	if err != nil {
		t.Fatal(err)
	}
	credentials := func(process workloadidentity.ProcessRef) Credentials { return Credentials{PID: process.PID, UID: uid} }
	sourceSession, sourceHello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sourceSession.Close()
	targetSession, targetHello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer targetSession.Close()
	contextAt := func(id string, seq uint64) Context {
		return Context{ID: strings.Repeat(id, 32), BeginSequence: seq, Kind: "job", Workflow: "job", Module: "worker"}
	}
	encode := func(process workloadidentity.ProcessRef, session string, sequence uint64, stage string, c Context, target *workloadidentity.Scope, token string) []byte {
		t.Helper()
		at, err := BootNS()
		if err != nil {
			t.Fatal(err)
		}
		frame := ReplicaFrameV2{Version: ReplicaRuntimeVersion, NodeID: "node", BootID: testBoot, Replica: replicaClaimsForTest(t, registry, process, uid, at), Process: process, Session: session, Sequence: sequence, EventBootNS: at, Stage: stage, Context: c, HandoffTarget: target, HandoffToken: token}
		signed, err := SignReplicaFrameV2(frame, "adapter", runtimeKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sourceContext := contextAt("a", 1)
	sourceBegin, ack, err := sourceSession.AcceptWithAck(encode(processes[0], sourceHello.Session, 1, "begin", sourceContext, nil, ""), credentials(processes[0]))
	if err != nil || !ack.Accepted {
		t.Fatalf("native V2 source begin rejected: ack=%+v err=%v", ack, err)
	}
	target := scope
	_, ack, err = sourceSession.AcceptWithAck(encode(processes[0], sourceHello.Session, 2, "handoff", sourceContext, &target, ""), credentials(processes[0]))
	if err != nil || !ack.Accepted || !validID(ack.HandoffToken) {
		t.Fatalf("native V2 handoff was not issued: ack=%+v err=%v", ack, err)
	}
	handoffToken := ack.HandoffToken
	targetContext := contextAt("b", 1)
	targetEvent, ack, err := targetSession.AcceptWithAck(encode(processes[1], targetHello.Session, 1, "begin", targetContext, nil, handoffToken), credentials(processes[1]))
	if err != nil || !ack.Accepted {
		t.Fatalf("native V2 target begin rejected: ack=%+v err=%v", ack, err)
	}
	if targetEvent.Workload == nil || targetEvent.Workload.NativeReplica == nil || targetEvent.Workload.NativeReplica.PID != processes[1].PID {
		t.Fatalf("target event lost current native workload identity: %+v", targetEvent.Workload)
	}
	if targetEvent.Execution == nil || targetEvent.Execution.CausalContextState != "inherited" || targetEvent.Execution.CausalChainID == "" {
		t.Fatalf("V2 target did not inherit the authenticated source chain: source=%+v target=%+v", sourceBegin.Execution, targetEvent.Execution)
	}
	replayContext := contextAt("c", 2)
	_, replayAck, replayErr := targetSession.AcceptWithAck(encode(processes[1], targetHello.Session, 2, "begin", replayContext, nil, handoffToken), credentials(processes[1]))
	if replayErr == nil || replayAck.Accepted {
		t.Fatalf("V2 one-use handoff token replay accepted: ack=%+v err=%v", replayAck, replayErr)
	}
}
