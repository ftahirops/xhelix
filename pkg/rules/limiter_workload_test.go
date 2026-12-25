package rules

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func evWL(wl, remote, path string) model.Event {
	ev := model.NewEvent("cage.fdscan", model.SeverityWarn)
	ev.Tags["cage_workload"] = wl
	ev.Tags["fd_remote"] = remote
	ev.Tags["unix_path"] = path
	return ev
}

// One workload exhausting a rule's per-minute quota must not silence the same
// rule for another workload (a single global per-rule bucket let a noisy
// workload, or a decoy, hide a real finding elsewhere).
func TestLimiterPerWorkloadKeyIsolatesWorkloads(t *testing.T) {
	l := NewLimiter()
	defer l.Stop()
	r := &model.Rule{ID: "r", RateLimit: &model.RuleRateLimit{PerMinute: 2, PerKey: "workload"}}
	for i := 0; i < 2; i++ {
		if l.Drop(r, evWL("A", "1.1.1.1:1", "")) {
			t.Fatal("dropped inside the quota")
		}
	}
	if !l.Drop(r, evWL("A", "1.1.1.1:1", "")) {
		t.Fatal("workload A not limited past its quota")
	}
	if l.Drop(r, evWL("B", "1.1.1.1:1", "")) {
		t.Fatal("workload B silenced by workload A's flood")
	}
}

// workload_target: the same workload talking to a DIFFERENT remote / socket is
// not silenced by its own earlier noise either.
func TestLimiterWorkloadTargetKey(t *testing.T) {
	l := NewLimiter()
	defer l.Stop()
	r := &model.Rule{ID: "r", RateLimit: &model.RuleRateLimit{PerMinute: 1, PerKey: "workload_target"}}
	if l.Drop(r, evWL("A", "9.9.9.9:1", "")) {
		t.Fatal("first dropped")
	}
	if !l.Drop(r, evWL("A", "9.9.9.9:1", "")) {
		t.Fatal("same workload+remote not limited")
	}
	if l.Drop(r, evWL("A", "8.8.8.8:1", "")) {
		t.Fatal("a different remote of the same workload was silenced")
	}
	if l.Drop(r, evWL("A", "", "/run/x.sock")) {
		t.Fatal("a different unix socket was silenced")
	}
	if l.Drop(r, evWL("B", "9.9.9.9:1", "")) {
		t.Fatal("another workload with the same remote was silenced")
	}
}

// None of the cage rules may share one global bucket across workloads.
func TestCageRulesNeverUseAGlobalBucket(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range core {
		switch r.ID {
		case "workload_unix_connect_unlisted", "workload_socket_not_in_policy", "workload_socket_wildcard_port_match",
			"workload_fdscan_truncated", "workload_unix_connect_flood":
			if r.RateLimit == nil || (r.RateLimit.PerKey != "workload" && r.RateLimit.PerKey != "workload_target") {
				t.Errorf("%s rate limit key = %+v, want workload or workload_target", r.ID, r.RateLimit)
			}
		case "workload_left_cage_slice", "workload_unix_connect_high_risk", "workload_unix_highrisk_suppressed", "workload_cgroup_move_unverified":
			if r.RateLimit != nil {
				t.Errorf("%s must not be rate limited: %+v", r.ID, r.RateLimit)
			}
		}
	}
}
