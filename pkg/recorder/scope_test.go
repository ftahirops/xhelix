package recorder

import (
	"database/sql"
	"github.com/xhelix/xhelix/pkg/model"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOldRecorderSchemaMigratesWithoutChangingLegacyShapes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(recorderSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO shapes(app_id,shape_hash,root_type,phase,count,first_seen,last_seen) VALUES('app','legacy','web','request',3,1,2)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := NewStore(Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.Shapes("app")
	if err != nil || len(rows) != 1 || rows[0].ShapeHash != "legacy" || rows[0].ScopeJSON != "" || rows[0].Count != 3 {
		t.Fatal("legacy recorder rows changed during migration", err)
	}
}

func TestScopedShapesStaySeparateAndExemplarsCommitAtomically(t *testing.T) {
	s, err := NewStore(Options{Path: filepath.Join(t.TempDir(), "record.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, scope := range []string{`{"module":"orders","tenant":"a"}`, `{"module":"cache","tenant":"a"}`, `{"module":"orders","tenant":"b"}`} {
		if err := s.RecordChain(Chain{AppID: "app", ScopeJSON: scope, RootType: "runtime_request", Phase: "request", Edges: []Edge{{Kind: EdgeSecret, Key: "secret", Raw: "secret"}}, FirstSeen: time.Now(), LastSeen: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.Shapes("app")
	if err != nil || len(rows) != 3 {
		t.Fatal("scoped runtime shapes flattened", err)
	}
	for _, r := range rows {
		if r.ScopeJSON == "" {
			t.Fatal("recorded scope provenance lost")
		}
	}
	if _, err := s.db.Exec("CREATE TRIGGER fail_exemplar BEFORE INSERT ON exemplars BEGIN SELECT RAISE(ABORT,'disk failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordChain(Chain{AppID: "other", Edges: []Edge{{Kind: EdgeExec, Key: "x", Raw: "x"}}, FirstSeen: time.Now(), LastSeen: time.Now()}); err == nil {
		t.Fatal("expected write fault")
	}
	failed, err := s.Shapes("other")
	if err != nil || len(failed) != 0 {
		t.Fatal("failed exemplar write inflated trusted shape count", err)
	}
}

func TestExplicitRolePartitionGetsDistinctShape(t *testing.T) {
	e := model.Event{Workload: &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "app", Role: "web", Generation: 1}, Execution: &model.ExecutionContext{Authenticated: true, Module: "orders", Workflow: "GET /orders", Kind: "request", Adapter: "sdk"}}
	legacy := scopeFromEvent(e)
	if strings.Contains(legacy, "BindingRole") {
		t.Fatal("legacy scope encoding changed")
	}
	e.Workload.BindingRole = "web"
	scoped := scopeFromEvent(e)
	if scoped == legacy {
		t.Fatal("binding role flattened in recorder")
	}
	edges := []Edge{{Kind: EdgeSecret, Key: "secret", Raw: "secret"}}
	if chainShapeHash(Chain{ScopeJSON: legacy, Edges: edges}) == chainShapeHash(Chain{ScopeJSON: scoped, Edges: edges}) {
		t.Fatal("explicit role inherited legacy shape")
	}
}
