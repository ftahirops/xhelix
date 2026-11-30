package rules

import (
	"context"
	"sync"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The shipped P2b-G rules read the dropped_* tags the pipeline stamps. They must
// fire on a real dropped exec, stay silent for benign writers / descendants /
// events without the tags (the missing-key case), and carry the right category.
func TestShippedDroppedFileRules(t *testing.T) {
	var mu sync.Mutex
	fired := map[string]int{}
	eng, err := NewEngine(func(a model.Alert) { mu.Lock(); fired[a.RuleID]++; mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	rs, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	cat := map[string]string{}
	for _, r := range rs {
		cat[r.ID] = r.CategoryRaw
	}
	if cat["dropped_file_exec"] != "weak_signal" || cat["dropped_file_exec_web_request"] != "incident" {
		t.Fatalf("categories: %q %q", cat["dropped_file_exec"], cat["dropped_file_exec_web_request"])
	}
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	spawn := func(tags map[string]string) model.Event {
		ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
		ev.Tags["kind"] = "proc_spawn"
		for k, v := range tags {
			ev.Tags[k] = v
		}
		return ev
	}
	run := func(name string, ev model.Event, want ...string) {
		mu.Lock()
		fired = map[string]int{}
		mu.Unlock()
		eng.Eval(context.Background(), ev)
		mu.Lock()
		defer mu.Unlock()
		got := map[string]bool{}
		for _, id := range []string{"dropped_file_exec", "dropped_file_exec_web_request", "filechain_write_flood"} {
			if fired[id] > 0 {
				got[id] = true
			}
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s: %s did not fire (fired=%v)", name, w, fired)
			}
			delete(got, w)
		}
		for id := range got {
			t.Errorf("%s: %s fired unexpectedly", name, id)
		}
	}
	base := map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false"}
	run("plain dropped exec", spawn(base), "dropped_file_exec")
	run("no dropped tags at all (missing keys)", spawn(nil))
	run("benign writer", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false", "dropped_benign_writer": "true", "dropped_writer_net": "true", "dropped_by_request_id": "r"}))
	run("descendant of a dropped process", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "true"}))
	run("web request writer without network evidence", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false", "dropped_by_request_id": "r", "dropped_writer_net": "false"}), "dropped_file_exec")
	run("web request writer that was network active", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false", "dropped_by_request_id": "r", "dropped_writer_net": "true"}),
		"dropped_file_exec", "dropped_file_exec_web_request")
	// a 7-hop copy chain: the immediate writer is a copier with no request, the
	// ORIGIN (kept past the hop limit) was a network-active web request
	run("hop-capped copy chain from a web request", spawn(map[string]string{"dropped_by_pid": "306", "dropped_inherited": "false", "dropped_hop": "7", "dropped_hop_capped": "true",
		"dropped_writer_net": "false", "dropped_origin_request_id": "r", "dropped_origin_net": "true"}), "dropped_file_exec", "dropped_file_exec_web_request")
	run("copy chain whose origin is a VERIFIED benign writer", spawn(map[string]string{"dropped_by_pid": "306", "dropped_inherited": "false", "dropped_benign_writer": "true",
		"dropped_origin_request_id": "r", "dropped_origin_net": "true"}))
	run("a spoofed (claimed, unverified) benign writer still fires", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false", "dropped_benign_claimed_unverified": "true",
		"dropped_by_request_id": "r", "dropped_writer_net": "true"}), "dropped_file_exec", "dropped_file_exec_web_request")
	run("self exec", spawn(map[string]string{"dropped_by_pid": "10", "dropped_inherited": "false", "dropped_self_exec": "true"}), "dropped_file_exec")
	flood := model.NewEvent("ebpf.filechain", model.SeverityInfo)
	flood.Tags["kind"], flood.Tags["fc_op"], flood.Tags["filechain_write_flood"] = "file_write", "write_flood", "true"
	run("write flood", flood, "filechain_write_flood")
	floodOK := model.NewEvent("ebpf.filechain", model.SeverityInfo)
	floodOK.Tags["kind"], floodOK.Tags["filechain_write_flood"], floodOK.Tags["filechain_write_flood_benign_writer"] = "file_write", "true", "true"
	run("write flood by a verified installer", floodOK)
	// only the exec record triggers the rules, never the hit/net events that also carry the tags
	hit := model.NewEvent("ebpf.net", model.SeverityInfo)
	hit.Tags["kind"] = "net_connect"
	hit.Tags["dropped_by_pid"], hit.Tags["dropped_inherited"] = "10", "false"
	run("non-exec event with the tags", hit)
}
