package cageworkload

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
)

// pkg/baseline keeps its own copy of the cage-root prefix and the workload
// key shape (it must not import this package's file handling). They must
// agree, or a registered workload would silently not be learned.
func TestLearningKeyAgreesWithBaseline(t *testing.T) {
	names := []string{"a", "project1", "node_2", strings.Repeat("a", 48), "0abc"}
	var list []Workload
	for _, n := range names {
		list = append(list, Workload{Name: n, Kind: KindLauncher, User: "app"})
	}
	reg, err := New(list)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(p string) (string, bool) {
		w, ok := reg.ResolveCgroup(p)
		return w.Name, ok
	}
	for _, w := range reg.All() {
		if !baseline.IsWorkloadKey(w.LearningKey()) || w.LearningKey() != baseline.WorkloadKey(w.Name) {
			t.Errorf("baseline rejects learning key %q", w.LearningKey())
		}
		got, skip := baseline.UnitFromCgroupWith(resolve, "system", w.SlicePath()+"/app.service")
		if got != w.LearningKey() || skip != "" {
			t.Errorf("baseline resolved %s to (%q,%q), want %q", w.SlicePath(), got, skip, w.LearningKey())
		}
	}
	// An unregistered slice under this package's root is skipped by baseline
	// with the cage-root reason (so the two root prefixes are the same).
	if got, skip := baseline.UnitFromCgroupWith(resolve, "system", RootSlicePath+"/xhelix-ghost.slice/a.service"); got != "" || skip != baseline.UnitSkipCageRootUnregistered {
		t.Errorf("root prefixes disagree: (%q,%q)", got, skip)
	}
}
