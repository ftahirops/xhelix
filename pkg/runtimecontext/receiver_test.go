//go:build linux

package runtimecontext

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const testBoot = "01234567-89ab-cdef-0123-456789abcdef"

func runtimeFixture(t *testing.T) (*Receiver, ed25519.PrivateKey, workloadidentity.ProcessRef, workloadidentity.Scope) {
	t.Helper()
	wp, wk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ap, ak, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app"}
	ref := workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}
	r, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: testBoot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: wp, Floors: []workloadidentity.Floor{{Scope: scope, BootID: testBoot, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	at, err := BootNS()
	if err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = ref.PID
	e.CGroupID = ref.CgroupID
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: testBoot, StartBootNS: ref.StartBootNS, EventBootNS: at}
	r.ObserveAndEnrich(&e)
	now := time.Now().UTC()
	intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: testBoot, Scope: scope, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{ref}}, "deployer", wk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(intent); err != nil {
		t.Fatal(err)
	}
	policy := Policy{Version: 1, Signers: map[string]Grant{"adapter": {PublicKey: ap, UIDs: []uint32{uint32(os.Geteuid())}, Scope: scope, AllowLearning: true, Modules: []ModuleRule{{Module: "orders", Workflows: []string{"GET /orders"}, Databases: []Database{{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT"}}}, {Module: "cache", Workflows: []string{"GET /cache"}}}}}}
	receiver, err := NewReceiver(policy, r)
	if err != nil {
		t.Fatal(err)
	}
	return receiver, ak, ref, scope
}
func frameFor(t *testing.T, key ed25519.PrivateKey, ref workloadidentity.ProcessRef, scope workloadidentity.Scope, epoch string, seq uint64, stage string, c Context, op *Operation) []byte {
	t.Helper()
	at, err := BootNS()
	if err != nil {
		t.Fatal(err)
	}
	outcome := ""
	if stage == "end" {
		outcome = "success"
	}
	s, err := Sign(Frame{EndOutcome: outcome, NodeID: "node", BootID: testBoot, Scope: scope, Generation: 1, Process: ref, Session: epoch, Sequence: seq, EventBootNS: at, Stage: stage, Context: c, Operation: op}, "adapter", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReplicaRuntimeV2DispatchRequiresNativeRegistryJoinAndNeverFallsBack(t *testing.T) {
	r, key, ref, _ := runtimeFixture(t)
	session, hello, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	f := ReplicaFrameV2{Version: ReplicaRuntimeVersion, NodeID: "node", BootID: testBoot, Replica: ReplicaBindingClaimsV2{BindingID: strings.Repeat("a", 64), RoleEpoch: 1, Generation: 1, GenerationApprovalDigest: strings.Repeat("b", 64), LifetimeAdmissionDigest: strings.Repeat("c", 64)}, Process: ref, Session: hello.Session, Sequence: 1, EventBootNS: ref.StartBootNS + 1, Stage: "ping"}
	signed, err := SignReplicaFrameV2(f, "adapter", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	if _, ack, err := session.AcceptWithAck(raw, cred); err == nil || ack.Accepted {
		t.Fatal("legacy-only process accepted as native replica V2", ack, err)
	} else if strings.Contains(err.Error(), "runtime signature invalid") {
		t.Fatalf("V2 frame fell through to V1 signature path: %v", err)
	}
	// A V2-shaped payload with a downgraded version remains V2-routed because
	// its replica claim envelope is present; strict V2 decoding rejects it.
	downgraded := strings.Replace(string(raw), `"version":2`, `"version":1`, 1)
	if _, _, err := session.AcceptWithAck([]byte(downgraded), cred); err == nil {
		t.Fatal("downgraded V2 report was accepted")
	}
}

func TestConcurrentContextsStaySeparateAndUnexpectedSecretIsDetected(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	s, h, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	a := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	b := Context{ID: strings.Repeat("b", 32), BeginSequence: 2, Kind: "request", Workflow: "GET /cache", Module: "cache"}
	first, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 1, "begin", a, nil), cred)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 2, "begin", b, nil), cred)
	if err != nil {
		t.Fatal(err)
	}
	if first.Execution.Key == second.Execution.Key {
		t.Fatal("concurrent requests were joined by PID")
	}
	db := Operation{Kind: "database", Outcome: "success", Database: &Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT", Rows: 25, RowsKnown: true, RowsKind: "consumed", ResultState: "complete"}}
	read, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 3, "operation", a, &db), cred)
	if err != nil {
		t.Fatal(err)
	}
	if read.Execution.Key != first.Execution.Key || read.Tags["runtime_contract_violation"] != "" {
		t.Fatal("valid query attached to wrong execution or violated contract")
	}
	secret := Operation{Kind: "secret", Outcome: "success", Secret: &Secret{ID: "db/admin", Purpose: "dump", Provider: "broker"}}
	violation, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 4, "operation", b, &secret), cred)
	if err != nil {
		t.Fatal(err)
	}
	if violation.Execution.Key != second.Execution.Key || violation.Tags["runtime_contract_violation"] != "true" || violation.Tags["learning_exclusion"] == "" {
		t.Fatal("unexpected module secret access not surfaced/excluded")
	}
	if violation.KernelIdentity != nil || violation.Tags["fidelity"] != "adapter_reported" {
		t.Fatal("adapter assertion presented as kernel observation")
	}
}

func TestRuntimeDatabaseContractCanPinExactStatementShape(t *testing.T) {
	base, key, ref, scope := runtimeFixture(t)
	allowedShape := strings.Repeat("a", 64)
	policy := base.policy
	grant := policy.Signers["adapter"]
	grant.Modules = []ModuleRule{{
		Module: "orders", Workflows: []string{"GET /orders"},
		Databases: []Database{{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT", StatementShape: allowedShape}},
	}}
	policy.Signers["adapter"] = grant
	receiver, err := NewReceiver(policy, base.workloads)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		shape string
		bad   bool
	}{{"exact", allowedShape, false}, {"different", strings.Repeat("b", 64), true}, {"missing", "", true}} {
		t.Run(tc.name, func(t *testing.T) {
			session, hello, err := receiver.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
			ctx := Context{ID: strings.Repeat("c", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
			if _, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 1, "begin", ctx, nil), cred); err != nil {
				t.Fatal(err)
			}
			op := Operation{Kind: "database", Outcome: "attempt", Database: &Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT", StatementShape: tc.shape}}
			event, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 2, "operation", ctx, &op), cred)
			if err != nil {
				t.Fatal(err)
			}
			if (event.Tags["runtime_contract_violation"] == "true") != tc.bad {
				t.Fatalf("shape %q contract violation=%q, want bad=%v", tc.shape, event.Tags["runtime_contract_violation"], tc.bad)
			}
		})
	}
	grant.Modules[0].Databases[0].StatementShape = strings.Repeat("A", 64)
	policy.Signers["adapter"] = grant
	if _, err := NewReceiver(policy, base.workloads); err == nil {
		t.Fatal("noncanonical uppercase database statement hash accepted")
	}
}

func TestRuntimeReceiverStateUsesSharedInventoryAndReleasesOnEndAndClose(t *testing.T) {
	base, key, ref, scope := runtimeFixture(t)
	inventory := budget.NewInventory(4)
	receiver, err := NewReceiverWithInventory(base.policy, base.workloads, inventory)
	if err != nil {
		t.Fatal(err)
	}
	session, hello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	ctx := Context{ID: strings.Repeat("c", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	if _, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 1, "begin", ctx, nil), cred); err != nil {
		t.Fatal(err)
	}
	operation := Operation{ID: strings.Repeat("d", 32), Kind: "database", Outcome: "attempt", Database: &Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT"}}
	if _, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 2, "operation", ctx, &operation), cred); err != nil {
		t.Fatal(err)
	}
	used := func() (uint64, uint64) {
		t.Helper()
		var bytes, entries uint64
		for _, resource := range inventory.Snapshot() {
			switch resource.Name {
			case budget.EngineEstimatedBytesResource:
				bytes = resource.Used
			case runtimeEntriesResource:
				entries = resource.Used
			}
		}
		return bytes, entries
	}
	bytes, entries := used()
	if bytes <= runtimeSessionBytes || entries != 3 {
		t.Fatalf("session/context/operation state not accounted: bytes=%d entries=%d", bytes, entries)
	}
	if _, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 3, "end", ctx, nil), cred); err != nil {
		t.Fatal(err)
	}
	bytes, entries = used()
	if bytes != runtimeSessionBytes || entries != 1 {
		t.Fatalf("execution end did not release context and operation state: bytes=%d entries=%d", bytes, entries)
	}
	session.Close()
	bytes, entries = used()
	if bytes != 0 || entries != 0 {
		t.Fatalf("session close leaked shared budget: bytes=%d entries=%d", bytes, entries)
	}
}

func TestRuntimeReceiverBudgetFailureRejectsBeginWithoutLeakingReservation(t *testing.T) {
	base, key, ref, scope := runtimeFixture(t)
	inventory := budget.NewInventory(4)
	if err := inventory.Register(budget.EngineEstimatedBytesResource, "bytes", 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := inventory.Register(runtimeEntriesResource, "entries", 1); err != nil {
		t.Fatal(err)
	}
	receiver, err := NewReceiverWithInventory(base.policy, base.workloads, inventory)
	if err != nil {
		t.Fatal(err)
	}
	session, hello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	ctx := Context{ID: strings.Repeat("e", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	raw := frameFor(t, key, ref, scope, hello.Session, 1, "begin", ctx, nil)
	if _, err := session.Accept(raw, Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}); err == nil {
		t.Fatal("active context exceeded the shared entry budget")
	}
	if session.sequence != 0 || len(session.active) != 0 {
		t.Fatal("failed active-context admission mutated session state")
	}
	session.Close()
	for _, resource := range inventory.Snapshot() {
		if resource.Used != 0 {
			t.Fatalf("budget leak after rejected begin/close: %+v", resource)
		}
	}
}

func TestRuntimeHandoffReservationReleasedWhenTokenIsConsumed(t *testing.T) {
	base, _, _, _ := runtimeFixture(t)
	inventory := budget.NewInventory(4)
	receiver, err := NewReceiverWithInventory(base.policy, base.workloads, inventory)
	if err != nil {
		t.Fatal(err)
	}
	scope := base.policy.Signers["adapter"].Scope
	frame := Frame{Scope: scope, HandoffTarget: &scope}
	activeContext := active{context: Context{ID: strings.Repeat("f", 32), Kind: "job", Workflow: "orders", Module: "queue"}}
	token, err := receiver.issueHandoff(frame, activeContext, "adapter", "session")
	if err != nil {
		t.Fatal(err)
	}
	entriesUsed := func() uint64 {
		t.Helper()
		for _, resource := range inventory.Snapshot() {
			if resource.Name == runtimeEntriesResource {
				return resource.Used
			}
		}
		return 0
	}
	if entriesUsed() != 1 {
		t.Fatalf("handoff token was not budgeted: entries=%d", entriesUsed())
	}
	now, err := BootNS()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.consumeHandoff(token, scope, now); err != nil {
		t.Fatal(err)
	}
	if entriesUsed() != 0 || len(receiver.handoffs) != 0 {
		t.Fatalf("consumed handoff reservation leaked: entries=%d handoffs=%d", entriesUsed(), len(receiver.handoffs))
	}
}

func TestReplayChangedModuleCredentialsAndUnknownContextAreRejected(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	s, h, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	c := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	raw := frameFor(t, key, ref, scope, h.Session, 1, "begin", c, nil)
	if _, err := s.Accept(raw, Credentials{PID: ref.PID + 1, UID: cred.UID}); err == nil {
		t.Fatal("inherited socket credentials impersonated parent PID")
	}
	if _, err := s.Accept(raw, cred); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(raw, cred); err == nil {
		t.Fatal("frame replay accepted")
	}
	other, _, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Accept(raw, cred); err == nil {
		t.Fatal("old frame replayed across connection challenge")
	}
	changed := c
	changed.Module = "cache"
	changed.Workflow = "GET /cache"
	if _, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 2, "end", changed, nil), cred); err == nil {
		t.Fatal("module borrowed another execution")
	}
	unknown := c
	unknown.ID = strings.Repeat("c", 32)
	if _, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 2, "end", unknown, nil), cred); err == nil {
		t.Fatal("unknown execution implicitly joined by PID")
	}
	if _, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 3, "end", c, nil), cred); err == nil {
		t.Fatal("sequence gap silently admitted")
	}
}
func TestRuntimeSchemaNeverAcceptsSQLOrSecretValueFields(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	s, h, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw := frameFor(t, key, ref, scope, h.Session, 1, "ping", Context{}, nil)
	raw = append(raw[:len(raw)-1], []byte(`,"secret_value":"do-not-record"}`)...)
	if _, err := s.Accept(raw, Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}); err == nil {
		t.Fatal("undeclared sensitive payload accepted")
	}
}

func TestCausalHandoffScopeExpiryReplayAndMissingContext(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	s, hello, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	ctx := Context{ID: strings.Repeat("d", 32), Kind: "request", Workflow: "GET /orders", Module: "orders"}
	ctx.BeginSequence = 1
	makeFrame := func(session string, seq uint64, stage string, c Context, target *workloadidentity.Scope, token string) []byte {
		t.Helper()
		at, e := BootNS()
		if e != nil {
			t.Fatal(e)
		}
		if stage == "begin" {
			c.BeginSequence = seq
		}
		signed, e := Sign(Frame{NodeID: "node", BootID: testBoot, Scope: scope, Generation: 1, Process: ref, Session: session, Sequence: seq, EventBootNS: at, Stage: stage, Context: c, HandoffTarget: target, HandoffToken: token}, "adapter", key)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(signed)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	begin, err := s.Accept(makeFrame(hello.Session, 1, "begin", ctx, nil, ""), cred)
	if err != nil || begin.Execution.CausalContextState != "missing" || begin.Execution.CausalChainID != "" {
		t.Fatalf("missing context was not explicit: event=%+v err=%v", begin, err)
	}
	if _, _, err := s.AcceptWithAck(makeFrame(hello.Session, 2, "handoff", ctx, &scope, ""), cred); err == nil {
		t.Fatal("handoff without an explicit signer target grant was accepted")
	}
	grant := r.policy.Signers["adapter"]
	grant.HandoffTargets = []workloadidentity.Scope{scope}
	r.policy.Signers["adapter"] = grant
	_, ack, err := s.AcceptWithAck(makeFrame(hello.Session, 2, "handoff", ctx, &scope, ""), cred)
	if err != nil || !ack.Accepted || !validID(ack.HandoffToken) {
		t.Fatalf("authorized handoff failed: ack=%+v err=%v", ack, err)
	}
	childSession, childHello, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer childSession.Close()
	target := Context{ID: strings.Repeat("e", 32), Kind: "request", Workflow: "GET /orders", Module: "orders"}
	child, err := childSession.Accept(makeFrame(childHello.Session, 1, "begin", target, nil, ack.HandoffToken), cred)
	if err != nil || child == nil || child.Execution.CausalContextState != "inherited" || child.Execution.CausalChainID == "" {
		t.Fatalf("target did not inherit authenticated context: event=%+v err=%v", child, err)
	}
	// Consumed tokens cannot be replayed, and scope mismatches fail closed.
	if _, err := childSession.Accept(makeFrame(childHello.Session, 2, "begin", Context{ID: strings.Repeat("f", 32), Kind: "request", Workflow: "GET /orders", Module: "orders"}, nil, ack.HandoffToken), cred); err == nil {
		t.Fatal("replayed handoff token accepted")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	expired := hex.EncodeToString(raw[:])
	r.handoffMu.Lock()
	r.handoffs[expired] = handoff{chain: "chain", target: scope, expires: 1}
	r.handoffMu.Unlock()
	if _, err := r.consumeHandoff(expired, scope, 2); err == nil {
		t.Fatal("expired handoff accepted")
	}
	var raw2 [16]byte
	if _, err := rand.Read(raw2[:]); err != nil {
		t.Fatal(err)
	}
	wrong := hex.EncodeToString(raw2[:])
	r.handoffMu.Lock()
	r.handoffs[wrong] = handoff{chain: "chain", target: scope, expires: ^uint64(0)}
	r.handoffMu.Unlock()
	other := scope
	other.Role = "worker"
	if _, err := r.consumeHandoff(wrong, other, 2); err == nil {
		t.Fatal("wrong-scope handoff accepted")
	}
}

func TestCausalHandoffCrossesAuthenticatedWorkloadRole(t *testing.T) {
	deployerPub, deployerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sourcePub, sourceKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	workerPub, workerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sourceScope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "shop", Role: "web"}
	workerScope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "shop", Role: "worker"}
	sourceRef := workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}
	workerRef := workloadidentity.ProcessRef{PID: uint32(os.Getpid()) + 1, StartBootNS: 11, CgroupID: 100}
	identities, err := workloadidentity.Open(workloadidentity.Config{
		Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: testBoot,
		Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {
			PublicKey: deployerPub,
			Floors:    []workloadidentity.Floor{{Scope: sourceScope, BootID: testBoot, CgroupIDs: []uint64{99}}, {Scope: workerScope, BootID: testBoot, CgroupIDs: []uint64{100}}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	observe := func(ref workloadidentity.ProcessRef) {
		at, e := BootNS()
		if e != nil {
			t.Fatal(e)
		}
		ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
		ev.PID, ev.CGroupID = ref.PID, ref.CgroupID
		ev.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: testBoot, StartBootNS: ref.StartBootNS, EventBootNS: at}
		identities.ObserveAndEnrich(&ev)
	}
	observe(sourceRef)
	observe(workerRef)
	now := time.Now().UTC()
	for _, pair := range []struct {
		scope workloadidentity.Scope
		ref   workloadidentity.ProcessRef
		role  string
	}{{sourceScope, sourceRef, "web"}, {workerScope, workerRef, "worker"}} {
		manifest, e := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: testBoot, Scope: pair.scope, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: pair.role, Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{pair.ref}}, "deployer", deployerKey)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = identities.Apply(manifest); e != nil {
			t.Fatal(e)
		}
	}
	policy := Policy{Version: 1, Signers: map[string]Grant{
		"web-adapter":    {PublicKey: sourcePub, UIDs: []uint32{uint32(os.Geteuid())}, Scope: sourceScope, HandoffTargets: []workloadidentity.Scope{workerScope}, Modules: []ModuleRule{{Module: "http", Workflows: []string{"GET /orders"}}}},
		"worker-adapter": {PublicKey: workerPub, UIDs: []uint32{uint32(os.Geteuid())}, Scope: workerScope, Modules: []ModuleRule{{Module: "queue", Workflows: []string{"orders"}}}},
	}}
	receiver, err := NewReceiver(policy, identities)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(key ed25519.PrivateKey, signer string, scope workloadidentity.Scope, ref workloadidentity.ProcessRef, session string, seq uint64, stage string, c Context, target *workloadidentity.Scope, token string) []byte {
		t.Helper()
		at, e := BootNS()
		if e != nil {
			t.Fatal(e)
		}
		if stage == "begin" {
			c.BeginSequence = seq
		}
		frame, e := Sign(Frame{NodeID: "node", BootID: testBoot, Scope: scope, Generation: 1, Process: ref, Session: session, Sequence: seq, EventBootNS: at, Stage: stage, Context: c, HandoffTarget: target, HandoffToken: token}, signer, key)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(frame)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	source, sourceHello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	cred := Credentials{PID: sourceRef.PID, UID: uint32(os.Geteuid())}
	request := Context{ID: strings.Repeat("1", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "http"}
	begin, err := source.Accept(encode(sourceKey, "web-adapter", sourceScope, sourceRef, sourceHello.Session, 1, "begin", request, nil, ""), cred)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, err := source.AcceptWithAck(encode(sourceKey, "web-adapter", sourceScope, sourceRef, sourceHello.Session, 2, "handoff", request, &workerScope, ""), cred)
	if err != nil || !ack.Accepted || !validID(ack.HandoffToken) {
		t.Fatalf("source handoff failed: ack=%+v err=%v", ack, err)
	}
	worker, workerHello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	job := Context{ID: strings.Repeat("2", 32), Kind: "job", Workflow: "orders", Module: "queue"}
	workerCred := Credentials{PID: workerRef.PID, UID: uint32(os.Geteuid())}
	child, err := worker.Accept(encode(workerKey, "worker-adapter", workerScope, workerRef, workerHello.Session, 1, "begin", job, nil, ack.HandoffToken), workerCred)
	if err != nil {
		t.Fatal(err)
	}
	if child.Workload == nil || child.Workload.Role != "worker" || child.Workload.BindingRole != "worker" {
		t.Fatalf("destination role identity missing: %+v", child.Workload)
	}
	if child.Execution.CausalContextState != "inherited" || child.Execution.CausalChainID != begin.Execution.Key {
		t.Fatalf("cross-role causal link was not inherited exactly: source=%+v destination=%+v", begin.Execution, child.Execution)
	}
}

func TestOperationPairingAndIncompleteEndGateLearning(t *testing.T) {
	for _, mode := range []string{"clean", "missing-result", "unpaired", "changed-resource", "changed-shape", "duplicate-result", "reused-attempt"} {
		t.Run(mode, func(t *testing.T) {
			r, key, ref, scope := runtimeFixture(t)
			s, h, err := r.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			c := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
			cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
			seq := uint64(0)
			send := func(stage string, op *Operation) *model.Event {
				t.Helper()
				seq++
				e, err := s.Accept(frameFor(t, key, ref, scope, h.Session, seq, stage, c, op), cred)
				if err != nil {
					t.Fatal(err)
				}
				return e
			}
			send("begin", nil)
			op := Operation{ID: strings.Repeat("c", 32), Kind: "database", Outcome: "attempt", Database: &Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT", StatementShape: strings.Repeat("a", 64), RowsKind: "consumed"}}
			if mode != "unpaired" {
				send("operation", &op)
			}
			if mode != "missing-result" {
				op.Outcome = "success"
				op.Database.RowsKnown = true
				op.Database.RowsKind = "consumed"
				op.Database.ResultState = "complete"
				if mode == "changed-resource" {
					op.Database.Principal = "admin"
				}
				if mode == "changed-shape" {
					op.Database.StatementShape = strings.Repeat("b", 64)
				}
				send("operation", &op)
			}
			if mode == "duplicate-result" {
				send("operation", &op)
			}
			if mode == "reused-attempt" {
				op.Outcome = "attempt"
				op.Database.RowsKnown = false
				op.Database.ResultState = ""
				send("operation", &op)
				op.Outcome = "success"
				op.Database.RowsKnown = true
				op.Database.RowsKind = "consumed"
				op.Database.ResultState = "complete"
				send("operation", &op)
			}
			end := send("end", nil)
			if (end.Tags["learning_exclusion"] == "") != (mode == "clean") {
				t.Fatalf("mode %s incorrectly admitted/excluded: %v", mode, end.Tags)
			}
			if s.tracked != 0 {
				t.Fatal("end leaked operation tracking", s.tracked)
			}
		})
	}
}

func TestAuthenticatedDatabaseShapeReachesStatisticsButNotPermissionKey(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	session, hello, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	ctx := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	if _, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 1, "begin", ctx, nil), cred); err != nil {
		t.Fatal(err)
	}
	shape := strings.Repeat("a", 64)
	op := Operation{ID: strings.Repeat("d", 32), Kind: "database", Outcome: "success", Database: &Database{
		System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT",
		StatementShape: shape, RowsKnown: true, RowsKind: "consumed", ResultState: "complete",
	}}
	event, err := session.Accept(frameFor(t, key, ref, scope, hello.Session, 2, "operation", ctx, &op), cred)
	if err != nil {
		t.Fatal(err)
	}
	if event.Tags["db_statement_shape"] != shape || event.Tags["db_query_fingerprint"] != "sql1:"+shape {
		t.Fatalf("authenticated shape did not reach the event: %#v", event.Tags)
	}
	_, permissionKey, ok := model.RuntimeFeature(*event)
	measurement, statisticalKey, measured := model.RuntimeDatabaseMeasurement(*event)
	if !ok || !measured || measurement.StatementShape != shape {
		t.Fatalf("authenticated database measurement missing: %+v", measurement)
	}
	changedEvent := *event
	changedEvent.Tags = make(map[string]string, len(event.Tags))
	for k, v := range event.Tags {
		changedEvent.Tags[k] = v
	}
	changedEvent.Tags["db_statement_shape"] = strings.Repeat("b", 64)
	_, changedPermissionKey, changedOK := model.RuntimeFeature(changedEvent)
	_, changedStatisticalKey, changedMeasured := model.RuntimeDatabaseMeasurement(changedEvent)
	if !changedOK || !changedMeasured || changedPermissionKey != permissionKey || changedStatisticalKey == statisticalKey {
		t.Fatal("query shape must refine statistical identity without expanding permission identity")
	}
}

func TestOperationTrackingCapacityExcludesRatherThanDropsDetection(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	s, h, err := r.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
	if _, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 1, "begin", c, nil), cred); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 129; i++ {
		op := Operation{ID: fmt.Sprintf("%032x", i), Kind: "database", Outcome: "attempt", Database: &Database{System: "postgres", Database: "app", Principal: "reader", Object: "orders", Verb: "SELECT"}}
		e, err := s.Accept(frameFor(t, key, ref, scope, h.Session, uint64(i+2), "operation", c, &op), cred)
		if err != nil {
			t.Fatal(err)
		}
		if i == 128 && e.Tags["learning_exclusion"] == "" {
			t.Fatal("capacity overflow admitted")
		}
	}
	if s.tracked != 128 {
		t.Fatal("operation tracker exceeded bound", s.tracked)
	}
}

func TestReceiverBoundsConcurrentSessionsAndReleasesSlotExactlyOnce(t *testing.T) {
	r, _, _, _ := runtimeFixture(t)
	sessions := make([]*Session, 0, MaxSessions)
	t.Cleanup(func() {
		for _, session := range sessions {
			session.Close()
		}
	})
	for i := 0; i < MaxSessions; i++ {
		session, _, err := r.NewSession()
		if err != nil {
			t.Fatalf("open session %d: %v", i, err)
		}
		sessions = append(sessions, session)
	}
	if session, _, err := r.NewSession(); err == nil || session != nil {
		t.Fatal("receiver accepted session above aggregate capacity")
	}
	if sessions[0].Close() != 0 {
		t.Fatal("empty session reported active context loss")
	}
	replacement, _, err := r.NewSession()
	if err != nil {
		t.Fatalf("released slot was not reusable: %v", err)
	}
	sessions = append(sessions, replacement)
	// A repeated close must not release another session's slot.
	if n := sessions[0].Close(); n != 0 {
		t.Fatalf("repeated close returned unexpected loss count %d", n)
	}
	if session, _, err := r.NewSession(); err == nil || session != nil {
		t.Fatal("repeated close incorrectly released another session's slot")
	}
}

func TestHTTPRequiredModuleCannotClaimGenericOrContradictoryCompletion(t *testing.T) {
	r, key, ref, scope := runtimeFixture(t)
	policy := r.policy
	grant := policy.Signers["adapter"]
	grant.Modules[0].RequireHTTPCompletion = true
	policy.Signers["adapter"] = grant
	strict, err := NewReceiver(policy, r.workloads)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"generic", "valid", "failed", "job"} {
		t.Run(mode, func(t *testing.T) {
			s, h, err := strict.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			kind := "request"
			if mode == "job" {
				kind = "job"
			}
			c := Context{ID: strings.Repeat("a", 32), BeginSequence: 1, Kind: kind, Workflow: "GET /orders", Module: "orders"}
			cred := Credentials{PID: ref.PID, UID: uint32(os.Geteuid())}
			if _, err := s.Accept(frameFor(t, key, ref, scope, h.Session, 1, "begin", c, nil), cred); err != nil {
				t.Fatal(err)
			}
			raw := frameFor(t, key, ref, scope, h.Session, 2, "end", c, nil)
			if mode == "valid" || mode == "failed" {
				var signed SignedFrame
				if err := json.Unmarshal(raw, &signed); err != nil {
					t.Fatal(err)
				}
				status := 200
				if mode == "failed" {
					status = 503
				}
				metadata := &HTTPResponse{Status: status, StatusSource: "explicit", HandlerReturned: true, BytesKnown: true}
				signed.Frame.HTTP = metadata
				signed.Frame.EndOutcome = metadata.Outcome()
				signed, err = Sign(signed.Frame, "adapter", key)
				if err != nil {
					t.Fatal(err)
				}
				metadata.Status = 201 // signed frame owns the detached completion snapshot
				raw, _ = json.Marshal(signed)
			}
			end, err := s.Accept(raw, cred)
			if err != nil {
				t.Fatal(err)
			}
			if (end.Tags["learning_exclusion"] == "") != (mode == "valid") {
				t.Fatal("HTTP-required module admitted missing/failed evidence", mode, end.Tags)
			}
		})
	}
}
