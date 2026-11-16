//go:build linux

package runtimeadapter

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/recorder"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	_ "modernc.org/sqlite"
)

func transportFixture(t *testing.T) (*Sensor, *runtimecontext.Reporter, chan model.Event, *workloadidentity.Registry) {
	t.Helper()
	return transportFixtureWithRoleAndInventory(t, "", nil)
}

func transportFixtureWithRole(t *testing.T, bindingRole string) (*Sensor, *runtimecontext.Reporter, chan model.Event, *workloadidentity.Registry) {
	t.Helper()
	return transportFixtureWithRoleAndInventory(t, bindingRole, nil)
}

func transportFixtureWithInventory(t *testing.T, inventory *budget.Inventory) (*Sensor, *runtimecontext.Reporter, chan model.Event, *workloadidentity.Registry) {
	t.Helper()
	return transportFixtureWithRoleAndInventory(t, "", inventory)
}

func transportFixtureWithRoleAndInventory(t *testing.T, bindingRole string, inventory *budget.Inventory) (*Sensor, *runtimecontext.Reporter, chan model.Event, *workloadidentity.Registry) {
	t.Helper()
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	wp, wk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ap, ak, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: bindingRole}
	ref := workloadidentity.ProcessRef{PID: uint32(os.Getpid()), StartBootNS: 10, CgroupID: 99}
	registry, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: boot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: wp, Floors: []workloadidentity.Floor{{Scope: scope, BootID: boot, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { registry.Close() })
	at, err := runtimecontext.BootNS()
	if err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = ref.PID
	e.CGroupID = ref.CgroupID
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: ref.StartBootNS, EventBootNS: at}
	registry.ObserveAndEnrich(&e)
	now := time.Now().UTC()
	intent, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: boot, Scope: scope, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{ref}}, "deployer", wk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Apply(intent); err != nil {
		t.Fatal(err)
	}
	policy := runtimecontext.Policy{Version: 1, Signers: map[string]runtimecontext.Grant{"adapter": {PublicKey: ap, UIDs: []uint32{uint32(os.Geteuid())}, Scope: scope, AllowLearning: true, Modules: []runtimecontext.ModuleRule{{Module: "orders", Workflows: []string{"GET /orders"}, Databases: []runtimecontext.Database{{System: "sqlite", Database: "app", Principal: "reader", Object: "items", Verb: "SELECT"}}, Secrets: []runtimecontext.Secret{{ID: "db/reader", Purpose: "query", Provider: "broker"}}}, {Module: "cache", Workflows: []string{"GET /cache"}}}}}}
	path := filepath.Join(t.TempDir(), "runtime.sock")
	sensor, err := New(Config{Path: path, Policy: policy, Inventory: inventory}, registry)
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan model.Event, 256)
	if err := sensor.Start(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sensor.Stop(context.Background()) })
	reporter, err := runtimecontext.NewReporter(runtimecontext.ClientConfig{Socket: path, NodeID: "node", BootID: boot, Signer: "adapter", Scope: scope, Generation: 1, Process: ref, Key: ak, ExpectedDaemonUID: uint32(os.Geteuid()), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reporter.Close() })
	return sensor, reporter, out, registry
}

func TestRuntimeAdapterSensorMapsShareBudgetAndReleaseAtStop(t *testing.T) {
	inventory := budget.NewInventory(8)
	sensor, reporter, _, _ := transportFixtureWithInventory(t, inventory)
	if err := reporter.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	used := func() uint64 {
		t.Helper()
		for _, resource := range inventory.Snapshot() {
			if resource.Name == adapterEntriesResource {
				return resource.Used
			}
		}
		return 0
	}
	if got := used(); got != 3 {
		t.Fatalf("connection, authenticated peer, and signer state not accounted: entries=%d", got)
	}
	if err := reporter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sensor.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, resource := range inventory.Snapshot() {
		if resource.Used != 0 {
			t.Fatalf("runtime adapter Stop leaked shared budget: %+v", resource)
		}
	}
}

func TestRuntimeAdapterBudgetFailureClosesPeerAndReleasesConnection(t *testing.T) {
	inventory := budget.NewInventory(8)
	if err := inventory.Register(budget.EngineEstimatedBytesResource, "bytes", 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := inventory.Register(adapterEntriesResource, "entries", 1); err != nil {
		t.Fatal(err)
	}
	sensor, reporter, _, _ := transportFixtureWithInventory(t, inventory)
	if err := reporter.Ping(context.Background()); err == nil {
		t.Fatal("peer survived failed authenticated-signer state admission")
	}
	if err := sensor.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, resource := range inventory.Snapshot() {
		if resource.Used != 0 {
			t.Fatalf("failed runtime adapter admission leaked budget: %+v", resource)
		}
	}
	if inventory.Healthy() {
		t.Fatal("resource-budget rejection did not degrade shared health")
	}
}

func TestCredentialCheckedTransportKeepsConcurrentWorkSeparate(t *testing.T) {
	sensor, reporter, out, _ := transportFixture(t)
	if err := reporter.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !sensor.Health().Healthy {
		t.Fatal("authenticated source not healthy")
	}
	var wg sync.WaitGroup
	for _, m := range []struct{ module, workflow string }{{"orders", "GET /orders"}, {"cache", "GET /cache"}} {
		wg.Add(1)
		go func(module, workflow string) {
			defer wg.Done()
			ctx, err := reporter.Begin(context.Background(), "request", workflow, module)
			if err != nil {
				t.Error(err)
				return
			}
			defer reporter.End(ctx)
			_, err = reporter.ObserveSecret(ctx, runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}, func(context.Context) ([]byte, error) { return []byte("private-credential-value"), nil })
			if err != nil {
				t.Error(err)
			}
		}(m.module, m.workflow)
	}
	wg.Wait()
	if sensor.Stats().Delivered != 8 {
		t.Fatalf("expected begin/attempt/success/end for two requests, stats=%+v", sensor.Stats())
	}
	closeSeen := map[string]int{}
	violations := 0
	for i := 0; i < 8; i++ {
		select {
		case e := <-out:
			if e.Execution == nil || !e.Execution.Authenticated || e.KernelIdentity != nil {
				t.Fatal("runtime report missing source/context boundary")
			}
			closeSeen[e.Execution.Key]++
			if e.Tags["runtime_contract_violation"] == "true" {
				violations++
			}
			if raw, _ := jsonBytes(e.Raw); strings.Contains(string(raw), "private-credential-value") {
				t.Fatal("secret value leaked into telemetry")
			}
		case <-time.After(time.Second):
			t.Fatal("missing accepted runtime event")
		}
	}
	if len(closeSeen) != 2 || violations != 2 {
		t.Fatalf("request mixing or missed cache-module violation: contexts=%v violations=%d", closeSeen, violations)
	}
	if err := reporter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sensor.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sensor.Health().Healthy {
		t.Fatal("stopped sensor remains healthy")
	}
}

func jsonBytes(v any) ([]byte, error) { return json.Marshal(v) }

func TestHTTPMiddlewareIgnoresSpoofedHeadersAndPreparedStatementsUseCurrentContext(t *testing.T) {
	_, reporter, out, _ := transportFixture(t)
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE items(id INTEGER PRIMARY KEY,value TEXT)"); err != nil {
		t.Fatal(err)
	}
	for id, value := range []string{"private-row-a", "private-row-b"} {
		if _, err := db.Exec("INSERT INTO items(id,value) VALUES(?,?)", id+1, value); err != nil {
			t.Fatal(err)
		}
	}
	stmt, err := reporter.Prepare(context.Background(), db, runtimecontext.Database{System: "sqlite", Database: "app", Principal: "reader", Object: "items", Verb: "SELECT"}, "SELECT value FROM items WHERE id=?")
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	handler := reporter.HTTP("GET /orders", "orders", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rows, err := stmt.Query(req.Context(), 1)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				t.Error(err)
			}
		}
		if rows.NextResultSet() {
			t.Error("unexpected extra result set")
		}
		if err := rows.Err(); err != nil {
			t.Error(err)
		}
		w.WriteHeader(204)
	}))
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://example.invalid/ignored-sensitive-url", nil)
			req.Header.Set("X-Request-ID", "attacker-chosen-identical-id")
			req.Header.Set("X-Module-ID", "cache")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != 204 {
				t.Errorf("application result changed: %d", response.Code)
			}
		}()
	}
	wg.Wait()
	keys := map[string]int{}
	success := 0
	for i := 0; i < 8; i++ {
		select {
		case e := <-out:
			keys[e.Execution.Key]++
			if e.Execution.Module != "orders" || e.Execution.Workflow != "GET /orders" {
				t.Fatal("header supplied module/workflow identity")
			}
			if e.Tags["runtime_outcome"] == "success" {
				success++
				if e.Tags["db_rows"] != "1" || e.Tags["db_rows_known"] != "true" || e.Tags["db_bytes_known"] != "false" || e.Tags["db_result_state"] != "complete" || e.Tags["learning_exclusion"] != "" {
					t.Fatalf("observed row count wrong: %v", e.Tags)
				}
			}
			raw, _ := jsonBytes(e.Raw)
			for _, forbidden := range []string{"private-row-a", "private-row-b", "SELECT value FROM", "attacker-chosen-identical-id", "ignored-sensitive-url"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("request/SQL/value leaked: %s", forbidden)
				}
			}
		case <-time.After(time.Second):
			t.Fatal("missing instrumented operation")
		}
	}
	if len(keys) != 2 || success != 2 {
		t.Fatalf("prepared statement borrowed request identity: keys=%v results=%d", keys, success)
	}
}

func TestPipelineAlertsAndRetractsEarlierWorkflowEdgesAfterUnexpectedAccess(t *testing.T) {
	_, reporter, out, registry := transportFixture(t)
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	allowed := runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}
	operationID := strings.Repeat("a", 32)
	if err := reporter.Operation(ctx, runtimecontext.Operation{ID: operationID, Kind: "secret", Outcome: "attempt", Secret: &allowed}); err != nil {
		t.Fatal(err)
	}
	if err := reporter.Operation(ctx, runtimecontext.Operation{ID: operationID, Kind: "secret", Outcome: "success", Secret: &allowed}); err != nil {
		t.Fatal(err)
	}
	unexpected := runtimecontext.Secret{ID: "db/admin", Purpose: "dump", Provider: "broker"}
	if err := reporter.Operation(ctx, runtimecontext.Operation{Kind: "secret", Outcome: "success", Secret: &unexpected}); err != nil {
		t.Fatal(err)
	}
	if err := reporter.Operation(ctx, runtimecontext.Operation{Kind: "secret", Outcome: "success", Secret: &allowed}); err != nil {
		t.Fatal(err)
	}
	if err := reporter.End(ctx); err != nil {
		t.Fatal(err)
	}
	flag := recordwindow.New(filepath.Join(t.TempDir(), "record"))
	if err := flag.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	store, err := recorder.NewStore(recorder.Options{Path: filepath.Join(t.TempDir(), "record.db")})
	if err != nil {
		t.Fatal(err)
	}
	acc := recorder.NewAccumulator(time.Minute)
	rec := recorder.New(acc, store)
	defer rec.Close()
	agg := baseline.NewAggregator(baseline.Config{})
	alerts := []model.Alert{}
	p := &pipeline.Pipeline{Workloads: registry, Recorder: rec, RecordWindow: flag, BaselineAgg: agg, Emit: func(a model.Alert) { alerts = append(alerts, a) }}
	for i := 0; i < 6; i++ {
		select {
		case e := <-out:
			p.Handle(context.Background(), e)
			if i == 2 {
				if err := rec.Tick(time.Now().Add(2 * time.Minute)); err != nil {
					t.Fatal(err)
				}
				rows, err := store.Shapes("app")
				if err != nil || len(rows) != 0 {
					t.Fatal("idle flush persisted unfinished request", err)
				}
			}
		case <-time.After(time.Second):
			t.Fatal("missing runtime event")
		}
	}
	if len(alerts) != 1 || alerts[0].RuleID != "runtime.module_sensitive_access" {
		t.Fatalf("module access violation not alerted: %+v", alerts)
	}
	if chains := acc.FlushAll(); len(chains) != 0 {
		t.Fatal("earlier or later edges survived workflow exclusion")
	}
	windows := agg.FlushAll()
	if len(windows) != 1 || !windows[0].LearningExcluded || windows[0].RuntimeCoverage == nil || !windows[0].RuntimeCoverage.Rejected || windows[0].Subject.Module != "orders" || windows[0].Subject.Fidelity != "adapter_reported" {
		t.Fatalf("scoped/excluded evidence missing: %+v", windows)
	}
	features := 0
	for key := range windows[0].Syscalls {
		if strings.HasPrefix(key, "runtime-secret-v1:") {
			features++
		}
	}
	if features != 2 {
		t.Fatal("normal and unexpected secret identities were not preserved for analysis")
	}
}

func TestFailedJobAndPanickingHTTPDoNotClaimCleanCompletion(t *testing.T) {
	_, reporter, out, _ := transportFixture(t)
	jobErr := fmt.Errorf("job failed")
	if err := reporter.RunJob(context.Background(), "GET /orders", "orders", func(context.Context) error { return jobErr }); err != jobErr {
		t.Fatal("instrumentation changed job result", err)
	}
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		handler := reporter.HTTP("GET /orders", "orders", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("application failed") }))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example/orders", nil))
	}()
	if !panicked {
		t.Fatal("instrumentation swallowed application panic")
	}
	ends := 0
	for i := 0; i < 4; i++ {
		select {
		case e := <-out:
			if e.Tags["kind"] == "runtime_end" {
				ends++
				if e.Tags["runtime_end_outcome"] != "error" || e.Tags["learning_exclusion"] == "" {
					t.Fatal("failed application completed cleanly", e.Tags)
				}
			}
		case <-time.After(time.Second):
			t.Fatal("missing completion report")
		}
	}
	if ends != 2 {
		t.Fatal("missing failure outcomes", ends)
	}
}

func TestCleanTransportExecutionQualifiesHourlyLearningOnlyAfterEnd(t *testing.T) {
	_, reporter, out, registry := transportFixture(t)
	flag := recordwindow.New(filepath.Join(t.TempDir(), "record"))
	if err := flag.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	agg := baseline.NewAggregator(baseline.Config{})
	p := &pipeline.Pipeline{Workloads: registry, RecordWindow: flag, BaselineAgg: agg}
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	_, err = reporter.ObserveSecret(ctx, runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}, func(context.Context) ([]byte, error) { return []byte("actual-value-stays-local"), nil })
	if err != nil {
		t.Fatal(err)
	}
	receive := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			select {
			case e := <-out:
				p.Handle(context.Background(), e)
			case <-time.After(time.Second):
				t.Fatal("missing report")
			}
		}
	}
	receive(3)
	if stats := agg.Stats(); stats.RuntimeActive != 1 || stats.RuntimeCompleted != 0 {
		t.Fatal("partial execution falsely completed", stats)
	}
	if err := reporter.End(ctx); err != nil {
		t.Fatal(err)
	}
	receive(1)
	windows := agg.FlushAll()
	if len(windows) != 1 {
		t.Fatal("missing hourly evidence", windows)
	}
	w := windows[0]
	if w.RuntimeCoverage == nil || w.RuntimeCoverage.Pending != 0 || w.RuntimeCoverage.Completed != 1 || w.RuntimeCoverage.Rejected || w.LearningExcluded {
		t.Fatalf("clean execution failed lifecycle qualification: %+v", w)
	}
	scorer := baseline.NewScorer(baseline.ScorerConfig{})
	if err := scorer.WindowLearningAllowed(w); err != nil {
		t.Fatal("clean completed window ineligible", err)
	}
	if stats := agg.Stats(); stats.MemoryBytes != 0 || stats.RuntimeActive != 0 || stats.RuntimeCompleted != 1 {
		t.Fatal("completed runtime retention leaked", stats)
	}
}

func TestIncidentBetweenReportsBlocksRecorderAfterSignedReleaseWithoutHourlyAggregator(t *testing.T) {
	_, reporter, out, registry := transportFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	control := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "node", ApprovalKeys: map[string]ed25519.PublicKey{"reviewer": pub}})
	flag := recordwindow.New(filepath.Join(t.TempDir(), "record"))
	if err := flag.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	store, err := recorder.NewStore(recorder.Options{Path: filepath.Join(t.TempDir(), "rec.db")})
	if err != nil {
		t.Fatal(err)
	}
	acc := recorder.NewAccumulator(time.Minute)
	rec := recorder.New(acc, store)
	defer rec.Close()
	// No hourly aggregator: persistent admission must still reach the recorder.
	p := &pipeline.Pipeline{Workloads: registry, RecordWindow: flag, Recorder: rec, LearningGate: control.EventLearningAllowed}
	receive := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			select {
			case e := <-out:
				p.Handle(context.Background(), e)
			case <-time.After(time.Second):
				t.Fatal("missing runtime event")
			}
		}
	}
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	_, err = reporter.ObserveSecret(ctx, runtimecontext.Secret{ID: "db/reader", Purpose: "query", Provider: "broker"}, func(context.Context) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	receive(3)
	if acc.Stats().Active != 1 {
		t.Fatal("clean begin was not admitted before restriction")
	}
	incident, err := control.OpenLearningIncident(baseline.IncidentScope{Kind: "application", Application: "app", Tenant: "tenant"}, "detector:test", "confirmed abuse", "alert:test")
	if err != nil {
		t.Fatal(err)
	}
	state, err := control.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	grant, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: "node", IncidentID: incident.ID, Revision: state.Revision, Signer: "reviewer", Reason: "reviewed recovery", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.ReleaseLearningIncident(grant); err != nil {
		t.Fatal(err)
	}
	if err := control.LearningAllowed(&baseline.Subject{Application: "app", Tenant: "tenant"}, time.Now()); err != nil {
		t.Fatal("point admission should be released", err)
	}
	if err := reporter.End(ctx); err != nil {
		t.Fatal(err)
	}
	receive(1)
	if got := acc.FlushAll(); len(got) != 0 {
		t.Fatal("signed release re-admitted workflow spanning the incident", got)
	}
}
