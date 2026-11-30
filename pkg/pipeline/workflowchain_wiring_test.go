package pipeline

import (
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/recordwindow"
)

// openWindow returns a learning-window flag in the open state, backed by a
// throwaway control file so tests don't touch the real runtime path.
func openWindow(t *testing.T) *recordwindow.Flag {
	t.Helper()
	f := recordwindow.New(filepath.Join(t.TempDir(), "record_window"))
	if err := f.SetOpen(true); err != nil {
		t.Fatal(err)
	}
	return f
}

// Compile-time + zero-value guard: the Pipeline carries the workflowchain
// wiring fields and a zero Pipeline neither panics nor enables learning.
func TestPipeline_HasWorkflowChainFields(t *testing.T) {
	var p Pipeline
	if p.Origins != nil {
		t.Error("zero Pipeline.Origins must be nil")
	}
	if p.RecordWindow.Open() {
		t.Error("record window must default closed")
	}
}

func TestStampWorkflowChain_WebRoot_Learnable(t *testing.T) {
	pt := proctree.New(1000)
	pt.OnSpawn(proctree.Node{PID: 42, PrimarySource: lineage.LineageID(7)})

	origins := lineage.NewStore()
	origins.Put(lineage.Origin{ID: 7, Type: lineage.RootWeb})

	p := &Pipeline{ProcTree: pt, Origins: origins, RecordWindow: openWindow(t)}

	ev := &model.Event{
		PID:  42,
		Tags: map[string]string{"app_id": "shop:site-a.com"},
	}
	p.stampWorkflowChain(ev)

	if ev.Tags["root_type"] != "web" {
		t.Errorf("root_type = %q, want \"web\"", ev.Tags["root_type"])
	}
	if ev.Tags["chain_id"] == "" {
		t.Error("chain_id must be stamped")
	}
	if ev.Tags["learnable"] != "true" {
		t.Errorf("learnable = %q, want \"true\"", ev.Tags["learnable"])
	}
}

func TestStampWorkflowChain_RecordClosed_NotLearnable(t *testing.T) {
	pt := proctree.New(1000)
	pt.OnSpawn(proctree.Node{PID: 42, PrimarySource: lineage.LineageID(7)})
	origins := lineage.NewStore()
	origins.Put(lineage.Origin{ID: 7, Type: lineage.RootWeb})

	p := &Pipeline{ProcTree: pt, Origins: origins} // RecordWindow nil = closed
	ev := &model.Event{PID: 42, Tags: map[string]string{"app_id": "shop"}}
	p.stampWorkflowChain(ev)

	if ev.Tags["learnable"] != "false" {
		t.Errorf("learnable = %q, want \"false\" (record window closed)", ev.Tags["learnable"])
	}
}

func TestStampWorkflowChain_NilDeps_NoPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("stamp must be nil-safe: %v", r)
		}
	}()
	p := &Pipeline{} // no ProcTree, no Origins
	ev := &model.Event{PID: 1, Tags: map[string]string{}}
	p.stampWorkflowChain(ev)
	// Root 0 is unrooted: the stamp still runs (root_id/phase/learnable are
	// written) but NO chain_id, so unrooted events never share one chain.
	if _, ok := ev.Tags["chain_id"]; ok {
		t.Errorf("unrooted event must not get a chain_id, got %q", ev.Tags["chain_id"])
	}
	if ev.Tags["root_id"] != "0" || ev.Tags["learnable"] != "false" {
		t.Errorf("unrooted stamp incomplete: %v", ev.Tags)
	}
}

func TestStampWorkflowChain_AdminShell_NotLearnable(t *testing.T) {
	pt := proctree.New(1000)
	pt.OnSpawn(proctree.Node{PID: 9, PrimarySource: lineage.LineageID(3)})
	origins := lineage.NewStore()
	origins.Put(lineage.Origin{ID: 3, Type: lineage.RootSSH}) // interactive admin

	p := &Pipeline{ProcTree: pt, Origins: origins, RecordWindow: openWindow(t)}
	ev := &model.Event{PID: 9, Tags: map[string]string{"app_id": "shop"}}
	p.stampWorkflowChain(ev)

	if ev.Tags["learnable"] != "false" {
		t.Errorf("learnable = %q, want \"false\" (admin shell is noise)", ev.Tags["learnable"])
	}
	if ev.Tags["phase"] != "admin" {
		t.Errorf("phase = %q, want \"admin\"", ev.Tags["phase"])
	}
}

func TestStampWorkflowChain_UsesAuthenticatedCausalHandoff(t *testing.T) {
	p := &Pipeline{RecordWindow: openWindow(t)}
	ev := &model.Event{
		Tags:      map[string]string{"app_id": "shop"},
		Workload:  &model.WorkloadContext{Authenticated: true},
		Execution: &model.ExecutionContext{Authenticated: true, LearningAllowed: true, Key: "execution", Kind: "request", CausalChainID: "inherited-chain", CausalContextState: "inherited"},
	}
	p.stampWorkflowChain(ev)
	if ev.Tags["chain_id"] != "inherited-chain" || ev.Tags["causal_context_state"] != "inherited" {
		t.Fatalf("authenticated causal context was not carried: tags=%v", ev.Tags)
	}
	// Tags are not an authority source. An unauthenticated event cannot set
	// the inherited chain through the same execution fields.
	ev = &model.Event{Tags: map[string]string{"app_id": "shop", "causal_context_state": "forged"}, Execution: &model.ExecutionContext{CausalChainID: "forged-chain", CausalContextState: "inherited"}}
	p.stampWorkflowChain(ev)
	if ev.Tags["chain_id"] == "forged-chain" || ev.Tags["causal_context_state"] == "inherited" {
		t.Fatalf("unauthenticated causal context was trusted: tags=%v", ev.Tags)
	}
}

func TestPipeline_HasRecorderField(t *testing.T) {
	var p Pipeline
	if p.Recorder != nil {
		t.Error("zero Pipeline.Recorder must be nil (recording disabled by default)")
	}
}
