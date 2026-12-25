package cagearm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

func TestSliceOwnersMapsReceiptsToWorkloads(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, rec Record, mode os.FileMode) {
		raw, _ := json.Marshal(rec)
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, raw, mode); err != nil || os.Chmod(path, mode) != nil {
			t.Fatal(err)
		}
	}
	write("app1", Record{Version: 1, Workload: "app1", SliceID: 11, Receipt: egressguard.WorkloadPolicyReceipt{CGroupID: 11}}, 0o600)
	write("app2", Record{Version: 1, Workload: "app2", SliceID: 22}, 0o600) // slice id only
	write("loose", Record{Version: 1, Workload: "loose", SliceID: 33}, 0o666)
	write("noid", Record{Version: 1, Workload: "noid"}, 0o600)
	a := &Armer{Dir: dir}
	got := a.SliceOwners()
	if len(got) != 2 || got[11] != "app1" || got[22] != "app2" {
		t.Fatalf("owners: %v (a writable receipt or one without a cgroup id must not attribute)", got)
	}
}
