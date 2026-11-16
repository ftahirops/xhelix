package model

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSnapshotDetachesMutableEvidenceWithoutNumericLoss(t *testing.T) {
	raw := map[string]any{"large": uint64(18446744073709551615), "nested": map[string]string{"state": "before"}}
	e := NewEvent("sensor", SeverityInfo)
	e.Tags["app_id"] = "site-a"
	e.Raw = raw
	e.ProcTree = []ProcNode{{Argv: []string{"original"}}}
	before, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := e.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	e.Tags["app_id"] = "modified"
	raw["large"] = 0
	raw["nested"].(map[string]string)["state"] = "modified"
	e.ProcTree[0].Argv[0] = "modified"
	after, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("snapshot changed or rounded raw number\nbefore=%s\nafter=%s", before, after)
	}
}
