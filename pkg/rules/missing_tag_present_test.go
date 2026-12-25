package rules

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// With the tag guards in place, a rule must (a) not error and not fire when the tag
// is absent, and (b) fire exactly as before when the tag is present.
func TestTagGuardedRulesFireWhenTagPresent(t *testing.T) {
	eng := loadShipped(t)
	type tc struct {
		rule   string
		sensor string
		comm   string
		tags   map[string]string
		fire   bool
	}
	cases := []tc{
		{"dlcf_canary_aws_key_referenced", "ebpf.proc", "", map[string]string{"argv": "curl AKIAABCDEFGHIJKLMNOPCANARY"}, true},
		{"dlcf_canary_aws_key_referenced", "ebpf.proc", "", map[string]string{"argv": "ls"}, false},
		{"dlcf_canary_aws_key_referenced", "ebpf.proc", "", map[string]string{"data_classes": "canary,pii"}, true},
		{"domain_reputation_strong", "ebpf.net", "", map[string]string{"domain_rep_strength": "strong"}, true},
		{"domain_reputation_strong", "ebpf.net", "", map[string]string{"domain_rep_strength": "moderate"}, false},
		{"domain_reputation_moderate", "ebpf.net", "", map[string]string{"domain_rep_strength": "moderate"}, true},
		{"tls_cert_known_bad", "ebpf.net", "", map[string]string{"tls_cert_bad": "true"}, true},
		{"tls_cert_known_bad", "ebpf.net", "", map[string]string{"tls_cert_bad": "false"}, false},
		{"tls_ja3_known_bad", "ebpf.net", "", map[string]string{"ja3_bad": "true"}, true},
		{"docker_socket_access", "ebpf.net", "evil", map[string]string{"unix_socket": "/var/run/docker.sock"}, true},
		{"docker_socket_access", "ebpf.net", "dockerd", map[string]string{"unix_socket": "/var/run/docker.sock"}, false},
		{"unexpected_listener", "ebpf.net", "", map[string]string{"listen": "true", "baseline_match": "false"}, true},
		{"unexpected_listener", "ebpf.net", "", map[string]string{"listen": "true", "baseline_match": "true"}, false},
		{"workload_connects_uncaged_local_listener", "ebpf.net", "", map[string]string{"pivot_listener": "uncaged"}, true},
		{"outbound_to_bad_asn", "ebpf.net", "", map[string]string{"outbound": "true", "asn_bad": "true"}, true},
		{"outbound_to_bad_asn", "ebpf.net", "", map[string]string{"outbound": "true", "asn_bad": "false"}, false},
		{"cdn_cloaking_bare_ip_tls", "ebpf.net", "", map[string]string{"kind": "net_connect", "cdn_cloaking_reason": "bare_ip_tls_to_cdn"}, true},
		{"cdn_cloaking_sni_dns_mismatch", "ebpf.net", "", map[string]string{"kind": "net_connect", "cdn_cloaking_reason": "sni_dns_mismatch"}, true},
		{"outbound_to_tor", "ebpf.net", "", map[string]string{"outbound": "true", "tor_node": "true"}, true},
		{"webshell_heuristic", "fim.scanner", "", map[string]string{"webshell_match": "true", "score": "9"}, true},
		{"webshell_heuristic", "fim.scanner", "", map[string]string{"webshell_match": "true", "score": "2"}, false},
		{"webshell_heuristic", "fim.scanner", "", map[string]string{"webshell_match": "true"}, false}, // score absent
	}
	for _, c := range cases {
		ev := model.NewEvent(c.sensor, model.SeverityWarn)
		ev.Comm = c.comm
		for k, v := range c.tags {
			ev.Tags[k] = v
		}
		got, err := evalRaw(t, eng, c.rule, ev)
		if err != nil {
			t.Errorf("%s tags=%v: evaluation error %v", c.rule, c.tags, err)
			continue
		}
		if got != c.fire {
			t.Errorf("%s tags=%v comm=%q: fired=%v want %v", c.rule, c.tags, c.comm, got, c.fire)
		}
	}
	// and with no tags at all every one of those rules is a clean non-fire
	for _, c := range cases {
		ev := model.NewEvent(c.sensor, model.SeverityWarn)
		got, err := evalRaw(t, eng, c.rule, ev)
		if err != nil || got {
			t.Errorf("%s with no tags: fired=%v err=%v, want clean false", c.rule, got, err)
		}
	}
}
