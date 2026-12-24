package containerroot

import (
	"sync"
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
)

func TestTrackerCachePerContainer(t *testing.T) {
	tr := New()
	if _, ok := tr.Get("c1"); ok || tr.Len() != 0 {
		t.Fatal("new tracker not empty")
	}
	tr.Put("c1", lineage.LineageID(7))
	tr.Put("c2", lineage.LineageID(9))
	if id, ok := tr.Get("c1"); !ok || id != 7 {
		t.Errorf("c1 = %v %v", id, ok)
	}
	// re-minting overwrites, count unchanged
	tr.Put("c1", lineage.LineageID(8))
	if id, _ := tr.Get("c1"); id != 8 || tr.Len() != 2 {
		t.Errorf("overwrite: id=%v len=%d", id, tr.Len())
	}
	if _, ok := tr.Get("c3"); ok {
		t.Error("unknown container found")
	}
}

func TestTrackerConcurrent(t *testing.T) {
	tr := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				tr.Put(string(rune('a'+i)), lineage.LineageID(j))
				tr.Get("a")
				tr.Len()
			}
		}(i)
	}
	wg.Wait()
	if tr.Len() != 8 {
		t.Errorf("len=%d", tr.Len())
	}
}
