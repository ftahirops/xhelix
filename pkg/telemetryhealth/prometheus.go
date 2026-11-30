package telemetryhealth

import (
	"fmt"
	"io"
	"sort"
)

// WritePrometheus writes bounded-cardinality metrics. Source names are mapped to
// fixed labels so host paths, argv, tenant names, and arbitrary input never leak.
type Runtime struct {
	KernelProgramsLoaded   int
	KernelProgramsAttached int
	KernelProgramsSkipped  int
	BPFLSMExecAttached     bool
	BPFLSMSocketAttached   bool
	BPFLSMExecAllowed      uint64
	BPFLSMExecDenied       uint64
	BPFLSMSocketAllowed    uint64
	BPFLSMSocketDenied     uint64
	BPFLSMCountersKnown    bool
	VerifiedPolicies       int
	InvalidPolicies        int
	EnforcingPolicies      int
}

func WritePrometheus(w io.Writer, sources []Health) error {
	return WritePrometheusRuntime(w, sources, Runtime{})
}

// WritePrometheusRuntime adds bounded aggregate runtime state. It intentionally
// uses no policy names, hook symbols, paths, or other caller-controlled labels.
func WritePrometheusRuntime(w io.Writer, sources []Health, runtime Runtime) error {
	labels := map[string]string{
		"sensor:ebpf": "ebpf", "sensor:fim": "fim", "sensor:procmem": "procmem", "sensor:memdiff": "memdiff",
		"sensor:memory.dmesg": "memory_dmesg", "sensor:identity.sshd": "identity_sshd", "sensor:identity.pam": "identity_pam",
		"sensor:procscrape": "procscrape", "sensor:decoy.files": "decoy_files", "sensor:decoy.canary": "decoy_canary",
		"sensor:decoy.services": "decoy_services", "sensor:lsm.audit": "lsm_audit", "sensor:netids": "netids",
		"sensor:dpi": "dpi", "sensor:runtime.adapter": "runtime_adapter", "sensor:heartbeat": "heartbeat",
		"alert:ingress": "alert_ingress", "alert:sinks": "alert_sinks",
		"store:hot": "hot_store", "store:cold": "cold_store", "admission": "admission",
		"secret-taint:lineages": "secret_taint", "attribution:file-taint": "file_taint",
		"baseline:runtime-executions": "baseline_executions", "baseline:events": "baseline_events",
		"baseline:features": "baseline_features", "baseline:database-volume": "database_volume",
		"detector:egress-lineages": "egress_lineages", "detector:egress-destinations": "egress_destinations",
		"detector:egress-metadata": "egress_metadata", "detector:dns-exfil-domains": "dns_exfil_domains",
		"detector:dns-exfil-malformed": "dns_exfil_malformed", "detector:beacon-tracks": "beacon_tracks",
		"detector:beacon-destinations": "beacon_destinations", "alert-dedupe:clusters": "alert_dedupe",
		"baseline:rate-windows": "baseline_rate_windows",
	}
	byName := make(map[string]Health, len(sources))
	for _, source := range sources {
		if label, ok := labels[source.Name]; ok {
			byName[label] = source
		}
	}
	keys := make([]string, 0, len(byName))
	for key := range byName {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if _, err := io.WriteString(w, "# HELP xhelix_telemetry_source_events_total Cumulative telemetry events delivered.\n# TYPE xhelix_telemetry_source_events_total counter\n"); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := fmt.Fprintf(w, "xhelix_telemetry_source_events_total{source=%q} %d\n", key, byName[key].Total); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "# HELP xhelix_telemetry_source_lost_total Cumulative telemetry events lost.\n# TYPE xhelix_telemetry_source_lost_total counter\n"); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := fmt.Fprintf(w, "xhelix_telemetry_source_lost_total{source=%q} %d\n", key, byName[key].Lost); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "# HELP xhelix_telemetry_source_degraded Whether a telemetry source is degraded.\n# TYPE xhelix_telemetry_source_degraded gauge\n"); err != nil {
		return err
	}
	for _, key := range keys {
		value := 0
		if byName[key].Degraded {
			value = 1
		}
		if _, err := fmt.Fprintf(w, "xhelix_telemetry_source_degraded{source=%q} %d\n", key, value); err != nil {
			return err
		}
	}
	for _, metric := range []struct {
		name, help string
		value      func(Health) int
	}{
		{"xhelix_telemetry_queue_depth", "Current telemetry queue depth.", func(h Health) int { return h.QueueDepth }},
		{"xhelix_telemetry_queue_capacity", "Configured telemetry queue capacity.", func(h Health) int { return h.QueueCapacity }},
	} {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", metric.name, metric.help, metric.name); err != nil {
			return err
		}
		for _, key := range keys {
			if _, err := fmt.Fprintf(w, "%s{source=%q} %d\n", metric.name, key, metric.value(byName[key])); err != nil {
				return err
			}
		}
	}
	for _, metric := range []struct {
		name, help string
		value      int
	}{
		{"xhelix_kernel_programs_loaded", "Kernel programs successfully loaded.", runtime.KernelProgramsLoaded},
		{"xhelix_kernel_programs_attached", "Kernel programs successfully attached.", runtime.KernelProgramsAttached},
		{"xhelix_kernel_programs_skipped", "Kernel programs skipped or unavailable.", runtime.KernelProgramsSkipped},
		{"xhelix_policy_verified", "Verified runtime policies.", runtime.VerifiedPolicies},
		{"xhelix_policy_invalid", "Invalid runtime policy artifacts.", runtime.InvalidPolicies},
		{"xhelix_policy_enforcing", "Policies with an active enforcement backend.", runtime.EnforcingPolicies},
	} {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", metric.name, metric.help, metric.name, metric.name, metric.value); err != nil {
			return err
		}
	}
	for _, metric := range []struct {
		name, help string
		value      bool
	}{
		{"xhelix_bpflsm_exec_attached", "Whether the BPF-LSM exec hook is attached.", runtime.BPFLSMExecAttached},
		{"xhelix_bpflsm_socket_attached", "Whether the BPF-LSM socket hook is attached.", runtime.BPFLSMSocketAttached},
	} {
		value := 0
		if metric.value {
			value = 1
		}
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", metric.name, metric.help, metric.name, metric.name, value); err != nil {
			return err
		}
	}
	for _, metric := range []struct {
		name, help string
		value      uint64
	}{
		{"xhelix_bpflsm_exec_allowed_total", "Exec requests allowed by the xhelix BPF-LSM hook.", runtime.BPFLSMExecAllowed},
		{"xhelix_bpflsm_exec_denied_total", "Exec requests denied by the xhelix BPF-LSM hook.", runtime.BPFLSMExecDenied},
		{"xhelix_bpflsm_socket_allowed_total", "Socket connects allowed by the xhelix BPF-LSM hook.", runtime.BPFLSMSocketAllowed},
		{"xhelix_bpflsm_socket_denied_total", "Socket connects denied by the xhelix BPF-LSM hook.", runtime.BPFLSMSocketDenied},
	} {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", metric.name, metric.help, metric.name, metric.name, metric.value); err != nil {
			return err
		}
	}
	known := 0
	if runtime.BPFLSMCountersKnown {
		known = 1
	}
	if _, err := fmt.Fprintf(w, "# HELP xhelix_bpflsm_counters_known Whether kernel enforcement counters are readable.\n# TYPE xhelix_bpflsm_counters_known gauge\nxhelix_bpflsm_counters_known %d\n", known); err != nil {
		return err
	}
	return nil
}
