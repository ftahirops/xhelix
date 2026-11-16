package recorder

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func nativeScopeEvent(tenant, version, role, chain string) model.Event {
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = 42
	e.CGroupID = 99
	e.Image = "/usr/bin/worker"
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 10, EventBootNS: 20}
	e.Workload = &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: tenant, Application: "app", DeploymentDigest: version, Generation: 1, Role: role, BindingRole: role, Signer: "operator", ManifestHash: strings.Repeat("a", 64)}
	e.Tags = map[string]string{"app_id": "forged-app", "chain_id": chain, "root_type": "runtime_request", "phase": "maintenance", "learnable": "true", "dst_ip": "203.0.113.7", "dst_port": "443"}
	return e
}

func TestConcurrentNativeScopesRetainSeparateChainsAndDurableShapes(t *testing.T) {
	a := NewAccumulator(time.Second)
	events := []model.Event{nativeScopeEvent("a", "v1", "web", "same"), nativeScopeEvent("b", "v1", "web", "same"), nativeScopeEvent("a", "v2", "web", "same"), nativeScopeEvent("a", "v1", "jobs", "same")}
	var wg sync.WaitGroup
	for _, e := range events {
		wg.Add(1)
		go func(e model.Event) { defer wg.Done(); a.Observe(e) }(e)
	}
	wg.Wait()
	if st := a.Stats(); st.Active != len(events) || st.Bytes <= 0 {
		t.Fatal("scope key merged concurrent contexts", st)
	}
	chains := a.FlushAll()
	if len(chains) != len(events) {
		t.Fatal("scoped chains merged", len(chains))
	}
	if st := a.Stats(); st.Active != 0 || st.Bytes != 0 {
		t.Fatal("scope retention leaked", st)
	}
	store, err := NewStore(Options{Path: filepath.Join(t.TempDir(), "recorder.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seen := map[string]bool{}
	for _, c := range chains {
		if c.AppID != "app" || c.RootType != "process" || c.Phase != "" || c.ScopeJSON == "" {
			t.Fatalf("native scope was relabeled as request/maintenance: %+v", c)
		}
		var scope struct {
			Tenant, DeploymentDigest, Role, Fidelity string
			Version                                  int
		}
		if err := json.Unmarshal([]byte(c.ScopeJSON), &scope); err != nil {
			t.Fatal(err)
		}
		if scope.Version != 2 || scope.Fidelity != "process_observed" {
			t.Fatal("wrong native fidelity", scope)
		}
		seen[scope.Tenant+"/"+scope.DeploymentDigest+"/"+scope.Role] = true
		if err := store.RecordChain(c); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != len(events) {
		t.Fatal("durable scope lost dimensions", seen)
	}
	rows, err := store.Shapes("app")
	if err != nil || len(rows) != len(events) {
		t.Fatal("scoped persistence merged shapes", len(rows), err)
	}
	for _, row := range rows {
		if row.ScopeJSON == "" || row.RootType != "process" || row.Count != 1 {
			t.Fatal("persistent scope/fidelity lost", row)
		}
	}
	wrong, err := store.Shapes("forged-app")
	if err != nil || len(wrong) != 0 {
		t.Fatal("raw app label controlled storage", err)
	}
}

func TestNativeAndLegacyScopesDoNotMergeAndDiscardRetractsMatchingScopes(t *testing.T) {
	a := NewAccumulator(time.Second)
	one := nativeScopeEvent("a", "v1", "web", "same")
	two := nativeScopeEvent("b", "v1", "web", "same")
	otherChain := nativeScopeEvent("a", "v1", "web", "other")
	otherApp := nativeScopeEvent("a", "v1", "web", "same")
	otherApp.Workload.Application = "other-app"
	legacy := one
	legacy.Workload = nil
	legacy.KernelIdentity = nil
	legacy.Tags = map[string]string{"app_id": "app", "chain_id": "same", "dst_ip": "203.0.113.7", "dst_port": "443"}
	for _, e := range []model.Event{one, two, otherChain, otherApp, legacy} {
		a.Observe(e)
	}
	if a.Stats().Active != 5 {
		t.Fatal("legacy/scoped or tenant chains merged")
	}
	a.Discard("app", "same")
	if a.Stats().Active != 2 {
		t.Fatal("discard missed scoped records or erased unrelated chains", a.Stats())
	}
	for _, c := range a.FlushAll() {
		if c.AppID == "app" && c.ChainID == "same" {
			t.Fatal("discarded scope remained learnable")
		}
	}
	if a.Stats().Bytes != 0 {
		t.Fatal("discard leaked scope byte budget")
	}
}

func TestExcludedNativeEventDiscardsAuthoritativeAppDespiteForgedLabel(t *testing.T) {
	a := NewAccumulator(time.Second)
	r := New(a, nil)
	e := nativeScopeEvent("a", "v1", "web", "same")
	r.Observe(e)
	if a.Stats().Active != 1 {
		t.Fatal("fixture was not admitted")
	}
	e.Tags["learnable"] = "false"
	e.Tags["learning_exclusion"] = "uncertain"
	r.Observe(e)
	if a.Stats().Active != 0 || len(a.FlushAll()) != 0 {
		t.Fatal("raw label prevented scoped exclusion")
	}
}

func TestNativeScopeCardinalityRemainsBounded(t *testing.T) {
	a := NewAccumulator(time.Second)
	for i := 0; i < 4200; i++ {
		e := nativeScopeEvent("a", string(rune(i+1)), "web", "same")
		a.Observe(e)
	}
	st := a.Stats()
	if st.Active > 4096 || st.Bytes > 16<<20 || st.Dropped == 0 {
		t.Fatal("scoped keys bypassed bounded retention", st)
	}
	a.FlushAll()
	if a.Stats().Bytes != 0 {
		t.Fatal("bounded scoped flush leaked accounting")
	}
}
