package rules

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The cage rules added after the first tag-guard pass: each must fire when its
// tags are present and be a clean non-fire (no evaluation error) when they are not.
func TestCageRulesTagGuardFireAndAbsent(t *testing.T) {
	eng := loadShipped(t)
	type tc struct {
		rule, sensor string
		tags         map[string]string
		fire         bool
	}
	cases := []tc{
		{"workload_socket_not_in_policy", "cage.fdscan", map[string]string{"kind": "cage_fd_unallowed"}, true},
		{"workload_socket_not_in_policy", "cage.fdscan", map[string]string{"kind": "cage_fd_truncated"}, false},
		{"workload_socket_wildcard_port_match", "cage.fdscan", map[string]string{"kind": "cage_fd_unallowed_wildcard"}, true},
		{"workload_fdscan_truncated", "cage.fdscan", map[string]string{"kind": "cage_fd_truncated"}, true},
		{"workload_fdscan_truncated", "cage.fdscan", map[string]string{"kind": "cage_fd_unallowed"}, false},
		{"workload_unix_connect_flood", "ebpf.unix", map[string]string{"kind": "unix_over_budget", "cage_workload": "app1"}, true},
		{"workload_unix_connect_flood", "ebpf.unix", map[string]string{"kind": "unix_over_budget", "cage_workload": ""}, false},
		{"workload_unix_connect_flood", "ebpf.unix", map[string]string{"kind": "unix_over_budget"}, false},
		{"workload_unix_highrisk_suppressed", "ebpf.unix", map[string]string{"kind": "unix_hi_over_budget", "cage_workload": "app1"}, true},
		{"workload_unix_highrisk_suppressed", "ebpf.unix", map[string]string{"kind": "unix_hi_over_budget"}, false},
		{"workload_unix_connect_high_risk", "ebpf.unix", map[string]string{"unix_connect": "true", "unix_risk": "high"}, true},
		{"workload_unix_connect_unlisted", "ebpf.unix", map[string]string{"unix_connect": "true", "unix_risk": "unlisted"}, true},
		{"workload_unix_connect_unlisted", "ebpf.unix", map[string]string{"unix_connect": "true"}, false},
	}
	for _, c := range cases {
		ev := model.NewEvent(c.sensor, model.SeverityWarn)
		for k, v := range c.tags {
			ev.Tags[k] = v
		}
		got, err := evalRaw(t, eng, c.rule, ev)
		if err != nil {
			t.Errorf("%s tags=%v: evaluation error %v", c.rule, c.tags, err)
			continue
		}
		if got != c.fire {
			t.Errorf("%s tags=%v: fired=%v want %v", c.rule, c.tags, got, c.fire)
		}
	}
}
