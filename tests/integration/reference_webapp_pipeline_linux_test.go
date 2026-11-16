//go:build linux

package integration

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

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// This deterministic trace joins authenticated PHP-runtime reports and a
// kernel-shaped network event through the production runtime receiver,
// workload registry, pipeline, scoped egress policy and alert path. Process
// identity and network observations are synthetic; the test does not run
// nginx, PHP-FPM, a database, a secret broker, eBPF or a packet drop backend.
// It is component integration evidence, not K06 complete-stack qualification.
func TestAuthenticatedPHPWorkloadSecretAndEgressReferenceTrace(t *testing.T) {
	const (
		bootID = "01234567-89ab-cdef-0123-456789abcdef"
		nodeID = "reference-node"
		pid    = uint32(4242)
		uid    = uint32(1000)
		cgid   = uint64(9911)
		digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		shared = "198.51.100.77"
	)
	scope := workloadidentity.Scope{Organization: "example", Tenant: "tenant-a", Application: "shop", Role: "php-fpm"}
	binary := filepath.Join(t.TempDir(), "php-fpm")
	if err := os.WriteFile(binary, []byte("fixture php-fpm identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	processStart := currentBootNS(t) - uint64(2*time.Second)
	workloadPub, workloadKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workloads, err := workloadidentity.Open(workloadidentity.Config{
		Path: filepath.Join(t.TempDir(), "workloads.json"), NodeID: nodeID, BootID: bootID,
		Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{
			"deployment": {PublicKey: workloadPub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: bootID, CgroupIDs: []uint64{cgid}}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer workloads.Close()
	observe := model.NewEvent("ebpf.proc", model.SeverityInfo)
	observe.Time = time.Now().UTC()
	observe.PID, observe.UID, observe.CGroupID = pid, uid, cgid
	observe.Image, observe.Comm = binary, "php-fpm"
	observe.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: bootID, StartBootNS: processStart, EventBootNS: currentBootNS(t)}
	workloads.ObserveAndEnrich(&observe)
	issued := time.Now().UTC().Truncate(time.Second)
	manifest, err := workloadidentity.Sign(workloadidentity.Manifest{
		NodeID: nodeID, BootID: bootID, Scope: scope, Generation: 1, DeploymentDigest: digest,
		Role: scope.Role, Action: "bind", Sequence: 1, IssuedAt: issued, ExpiresAt: issued.Add(time.Hour),
		Processes: []workloadidentity.ProcessRef{{PID: pid, StartBootNS: processStart, CgroupID: cgid}},
	}, "deployment", workloadKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workloads.Apply(manifest); err != nil {
		t.Fatal(err)
	}

	// The PHP adapter authenticates a module report against this exact process
	// generation. It may report the approved reader secret, but not an admin
	// dump credential.
	runtimePub, runtimeKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := runtimecontext.NewReceiver(runtimecontext.Policy{Version: 1, Signers: map[string]runtimecontext.Grant{
		"shop-php": {
			PublicKey: runtimePub, UIDs: []uint32{uid}, Scope: scope, AllowLearning: true,
			Modules: []runtimecontext.ModuleRule{{Module: "orders", Workflows: []string{"GET /orders"},
				Secrets:   []runtimecontext.Secret{{ID: "shop/db-reader", Purpose: "query", Provider: "broker"}},
				Databases: []runtimecontext.Database{{System: "postgres", Database: "shop", Principal: "orders_reader", Object: "orders", Verb: "SELECT"}},
			}},
		},
	}}, workloads)
	if err != nil {
		t.Fatal(err)
	}
	session, hello, err := receiver.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	ctx := runtimecontext.Context{ID: strings.Repeat("b", 32), BeginSequence: 1, Kind: "request", Workflow: "GET /orders", Module: "orders"}
	secret := runtimecontext.Secret{ID: "shop/admin", Purpose: "dump", Provider: "broker"}
	operationID := strings.Repeat("c", 32)
	frames := []runtimecontext.Frame{
		{Stage: "begin", Context: ctx},
		{Stage: "operation", Context: ctx, Operation: &runtimecontext.Operation{ID: operationID, Kind: "secret", Outcome: "attempt", Secret: &secret}},
		{Stage: "operation", Context: ctx, Operation: &runtimecontext.Operation{ID: operationID, Kind: "secret", Outcome: "success", Secret: &secret}},
		{Stage: "end", Context: ctx, EndOutcome: "success"},
	}
	var reports []model.Event
	for i := range frames {
		f := &frames[i]
		f.NodeID, f.BootID, f.Scope, f.Generation = nodeID, bootID, scope, 1
		f.Process = workloadidentity.ProcessRef{PID: pid, StartBootNS: processStart, CgroupID: cgid}
		f.Session, f.Sequence, f.EventBootNS = hello.Session, uint64(i+1), currentBootNS(t)
		signed, err := runtimecontext.Sign(*f, "shop-php", runtimeKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		event, ack, err := session.AcceptWithAck(raw, runtimecontext.Credentials{PID: pid, UID: uid})
		if err != nil || !ack.Accepted {
			t.Fatalf("accept signed PHP report %d: ack=%+v err=%v", i, ack, err)
		}
		reports = append(reports, *event)
	}

	policyPub, policyKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyStore, err := egresspolicy.NewStore(t.TempDir(), policyPub)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := egresspolicy.Sign(egresspolicy.Policy{
		SchemaVersion: egresspolicy.SchemaVersion, Binary: binary, Mode: egresspolicy.ModeDenyDefault,
		WorkloadScope: &egresspolicy.WorkloadScope{Organization: scope.Organization, Tenant: scope.Tenant,
			Application: scope.Application, DeploymentDigest: digest, Generation: 1, Role: scope.Role},
		Allow: []egresspolicy.Rule{{DestCIDR: shared + "/32", Ports: []uint16{443}, Protocols: []string{"tcp"}, SNI: "database.example.test"}},
	}, "operator-test", policyKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := policyStore.VerifyAndSave(policy); err != nil {
		t.Fatal(err)
	}
	policyEngine := egresspolicy.New(policyStore, egresspolicy.ModeObserve)
	var alerts []model.Alert
	ruleEngine, err := rules.NewEngine(func(a model.Alert) { alerts = append(alerts, a) })
	if err != nil {
		t.Fatal(err)
	}
	rule := model.Rule{ID: "reference.unauthorized_php_egress", Desc: "PHP-FPM reached an unapproved virtual host", Match: `event.sensor == "ebpf.net" && event.tags["egress_policy_action"] == "deny"`, SeverityRaw: "high", ModeRaw: "detect"}
	if err := rule.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := ruleEngine.Load([]model.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), RequireAuthenticatedIdentity: true, WarmupHours: 1, HysteresisN: 1})
	window := recordwindow.New(filepath.Join(t.TempDir(), "window"))
	if err := window.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	p := pipeline.Pipeline{RequireAuthenticatedAttribution: true, Workloads: workloads, EgressPolicy: policyEngine,
		Rules: ruleEngine, BaselineAgg: baseline.NewAggregator(baseline.Config{RequireAuthenticatedAttribution: true, LearningGate: scorer.EventLearningAllowed}),
		LearningGate: scorer.EventLearningAllowed, FreezeLearning: scorer.RestrictRuntimeViolation, RecordWindow: window,
		Emit: func(a model.Alert) { alerts = append(alerts, a) }}
	for _, event := range reports {
		p.Handle(context.Background(), event)
	}

	// Same workload identity, same IP/port, but an unapproved SNI. This event
	// is intentionally a synthetic kernel-shaped observation; it verifies
	// policy/rule and identity joins, not pre-effect packet prevention.
	deviation := networkEvent(t, bootID, pid, cgid, processStart, binary, shared, "operator-control.example.test")
	deviation.Comm = "php-fpm"
	p.Handle(context.Background(), deviation)
	if deviation.Tags["workload_identity_verified"] != "true" || deviation.Tags["service_role"] != scope.Role {
		t.Fatalf("network event lost workload identity: tags=%v kernel=%+v", deviation.Tags, deviation.KernelIdentity)
	}
	if deviation.Tags["egress_policy_action"] != "deny" {
		t.Fatalf("unexpected SNI was not denied by scoped policy: %+v", deviation.Tags)
	}
	runtimeAlerts, egressAlerts := 0, 0
	for _, alert := range alerts {
		switch alert.RuleID {
		case "runtime.module_sensitive_access":
			runtimeAlerts++
		case rule.ID:
			egressAlerts++
			if alert.Event.Workload == nil || !alert.Event.Workload.Authenticated || alert.Event.Workload.Role != scope.Role {
				t.Fatalf("egress alert lost authenticated role: %+v", alert.Event.Workload)
			}
		}
	}
	if runtimeAlerts != 2 || egressAlerts != 1 {
		t.Fatalf("expected two secret-operation alerts plus one egress alert; got runtime=%d egress=%d all=%+v", runtimeAlerts, egressAlerts, alerts)
	}
}
