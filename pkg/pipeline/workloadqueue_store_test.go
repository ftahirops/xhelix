package pipeline

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/coldstore"
	"github.com/xhelix/xhelix/pkg/model"
)

type stubFilter struct {
	skip         bool
	marks, skips int
}

func (f *stubFilter) Mark() uint64 { f.marks++; return 7 }
func (f *stubFilter) Skip(_ model.Event, mark uint64) bool {
	f.skips++
	return f.skip && mark == 7
}

// The filter is consulted once per handled event and only gates persistence:
// the same event handled with skip=false is archived, with skip=true it is not.
func TestPipelineStoreFilterGatesPersistenceOnly(t *testing.T) {
	cs, err := coldstore.New(coldstore.Options{Path: filepath.Join(t.TempDir(), "cold.db"), MinFreeBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	f := &stubFilter{}
	p := &Pipeline{ColdStore: cs, StoreFilter: f}
	ev := model.Event{Sensor: "ebpf.proc", Comm: "x", Tags: map[string]string{"kind": "proc_spawn"}}

	p.Handle(context.Background(), ev)
	if got := cs.Stats().Submitted; got != 1 {
		t.Fatalf("filter off: submitted %d, want 1", got)
	}
	f.skip = true
	p.Handle(context.Background(), ev)
	if got := cs.Stats().Submitted; got != 1 {
		t.Fatalf("filter skip: submitted %d, want still 1", got)
	}
	if f.marks != 2 || f.skips != 2 {
		t.Fatalf("filter called marks=%d skips=%d, want 2/2", f.marks, f.skips)
	}
}
