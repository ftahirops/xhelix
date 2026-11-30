package lineagescore

import (
	"net/netip"
	"sort"
)

// Per-chain combos (owner-approved "option B", docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md §8.16).
//
// ChainCombos recognises a SMALL, FIXED set of ordered multi-step patterns on
// the bounded (<= maxSteps) ordered narrative of ONE chain key. It is READ-ONLY
// EVIDENCE:
//
//   - it changes no score, weight, threshold, tier, alert or verdict;
//   - it lives only in memory (Narrative / `incident show` / Stats): lost on
//     restart, not persisted, not sent to the hub, not shared across hosts;
//   - it is NOT the L3 tier rubric's same-window combo (pkg/tier, evaluated per
//     (profile, hour) in pkg/baseline/unit_tier.go); that is unchanged;
//   - Confidence is "observed_order": it asserts that these steps were seen IN
//     THIS ORDER on one kernel-attributed chain key. It is NOT proof of
//     causation (the connect may be unrelated to the earlier read).
//
// Match inputs are ONLY: the rule id of a step, the event kind of a step
// (Kind, a pipeline-stamped label), the process generation, the chain key
// kind, and two pipeline-stamped booleans (Sensitive: asset_class/secret_taint;
// PublicDst: the connect destination is a public unicast address). No
// attacker-controlled string (route, host, XFF, comm, path) is ever matched.
//
// Only PRECISE chain kinds (request, job, session, dropped_chain,
// dropped_inherited) produce combos. Fallback (unrooted) keys and the
// unit-wide coarse roots mix unrelated activity, so they produce none.
//
// Combos:
//
//	chaincombo:secret_read_then_external_connect
//	    a sensitive-read step (a secret/credential-read rule id, or a file_open
//	    step stamped Sensitive) followed by a LATER net_connect step stamped
//	    PublicDst, any process generation.
//	chaincombo:dropped_file_exec_then_connect
//	    a dropped_file_exec[_web_request] step followed by a LATER net_connect
//	    step of the SAME process generation (the executor). Earlier file_write /
//	    download_then_run steps are attached as evidence when present.
//	chaincombo:web_shell_then_connect
//	    a web-request shell/webshell rule step followed by a LATER net_connect
//	    step (any generation).
//	chaincombo:persistence_after_chain
//	    a persistence-write rule step AFTER the last step of any of the three
//	    combos above.
//	chaincombo:beacon_then_messaging_egress
//	    a beacon-class rule step followed by a LATER messaging_platform_egress
//	    step.
const (
	ComboConfidenceObservedOrder = "observed_order"

	ComboSecretReadConnect = "chaincombo:secret_read_then_external_connect"
	ComboDroppedExecConn   = "chaincombo:dropped_file_exec_then_connect"
	ComboWebShellConnect   = "chaincombo:web_shell_then_connect"
	ComboPersistenceAfter  = "chaincombo:persistence_after_chain"
	ComboBeaconMessaging   = "chaincombo:beacon_then_messaging_egress"

	maxComboEvidence = 6
)

// ComboNames is the closed set of combo ids (stable order).
var ComboNames = []string{ComboSecretReadConnect, ComboDroppedExecConn, ComboWebShellConnect, ComboPersistenceAfter, ComboBeaconMessaging}

var (
	secretReadRules = setOf("redzone_read_shadow", "redzone_read_root_ssh_key", "redzone_read_cloud_credentials",
		"credbroker.plaintext_read", "credbroker.plaintext_read_from_webserver", "credbroker.plaintext_read_from_tmp",
		"cred_proc_scrape", "cred_proc_scrape_environ_burst", "env_secret_read_by_web")
	droppedExecRules = setOf("dropped_file_exec", "dropped_file_exec_web_request")
	webShellRules    = setOf("web_server_spawns_shell", "webshell.argv", "webdrop.php_drop")
	persistRules     = setOf("ssh_key_added_root", "ssh_key_added_user", "cron_new_unit", "at_job_new", "systemd_unit_new",
		"user_crontab_modified", "shell_rc_modified", "profile_d_dropped", "rc_local_modified", "xdg_autostart_dropped",
		"ld_so_preload_modified", "pam_module_drop", "ssh_login_hook_dropped", "cron_malware_shape", "cron_web_user_added",
		"webroot_mu_plugin_dropped", "modprobe_persistence", "npm_install_script_user_systemd_persistence", "user_systemd_suspicious_service")
	beaconRules    = setOf("beacon.detected", "beacon.periodic_callback")
	messagingRules = setOf("messaging_platform_egress")
	downloadRules  = setOf("download_then_run")
)

func setOf(s ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(s))
	for _, v := range s {
		m[v] = struct{}{}
	}
	return m
}

func in(m map[string]struct{}, k string) bool { _, ok := m[k]; return ok }

// ComboEvidence is one participating step of a combo.
type ComboEvidence struct {
	Index  int    `json:"index"` // 0-based index into the ordered step list (before any display limit)
	Role   string `json:"role"`
	RuleID string `json:"rule_id"`
	PIDGen string `json:"pid_gen,omitempty"`
}

// Combo is one recognised per-chain pattern (evidence only).
type Combo struct {
	ID         string          `json:"id"`
	Confidence string          `json:"confidence"` // always "observed_order"
	Evidence   []ComboEvidence `json:"evidence"`   // time-ordered, <= maxComboEvidence
	GapsMS     []int64         `json:"gaps_ms"`    // time delta between consecutive evidence steps
	PIDGens    []string        `json:"pid_gens"`   // distinct process generations involved
}

// ComboKeyKindOK reports whether a chain key kind may carry combos (precise
// chain kinds only; fallback and coarse-root keys never do).
func ComboKeyKindOK(keyKind string) bool {
	switch keyKind {
	case "request", "job", "session", "dropped_chain", "dropped_inherited":
		return true
	}
	return false
}

// PublicIP reports whether s parses as a public unicast address (not private,
// loopback, link-local, CGNAT, multicast or unspecified). Used to stamp
// Step.PublicDst from the pipeline's dst_ip tag.
func PublicIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1]&0xc0 == 64 { // 100.64.0.0/10 CGNAT
			return false
		}
	}
	return true
}

// TagsSensitive reports the pipeline's sensitivity stamp for an event: a
// sensitive asset_class, or a secret_taint that says a secret was touched.
func TagsSensitive(tags map[string]string) bool {
	if tags == nil {
		return false
	}
	if isSensitiveClass(tags["asset_class"]) {
		return true
	}
	switch tags["secret_taint"] {
	case "secret_touched", "outbound_restricted", "containment_required":
		return true
	}
	return false
}

func isConnect(s Step) bool { return s.Kind == "net_connect" }

func isSecretRead(s Step) bool {
	return in(secretReadRules, s.RuleID) || (s.Sensitive && s.Kind == "file_open")
}

func isWrite(s Step) bool { return s.Kind == "file_write" || s.Sensor == "ebpf.filechain" }

func combo(id string, steps []Step, ev []ComboEvidence) Combo {
	c := Combo{ID: id, Confidence: ComboConfidenceObservedOrder, Evidence: ev}
	seen := map[string]struct{}{}
	for i, e := range ev {
		if i > 0 {
			c.GapsMS = append(c.GapsMS, steps[e.Index].At.Sub(steps[ev[i-1].Index].At).Milliseconds())
		}
		if e.PIDGen != "" {
			if _, ok := seen[e.PIDGen]; !ok {
				seen[e.PIDGen] = struct{}{}
				c.PIDGens = append(c.PIDGens, e.PIDGen)
			}
		}
	}
	sort.Strings(c.PIDGens)
	return c
}

func evOf(steps []Step, i int, role string) ComboEvidence {
	return ComboEvidence{Index: i, Role: role, RuleID: steps[i].RuleID, PIDGen: steps[i].PIDGen}
}

// firstAfter returns the first index > from satisfying f, or -1.
func firstAfter(steps []Step, from int, f func(Step) bool) int {
	for j := from + 1; j < len(steps); j++ {
		if f(steps[j]) {
			return j
		}
	}
	return -1
}

// ChainCombos returns the combos recognised on the ordered steps of ONE chain
// key of the given key kind (see the package comment above). steps must be in
// time order and are not modified. At most one combo per id; evidence is
// bounded. Pure and deterministic.
func ChainCombos(keyKind string, steps []Step) []Combo {
	if !ComboKeyKindOK(keyKind) || len(steps) < 2 {
		return nil
	}
	if len(steps) > maxSteps {
		steps = steps[len(steps)-maxSteps:]
	}
	var out []Combo
	last := -1 // smallest "last evidence index" over the a/b/c combos

	note := func(c Combo) {
		out = append(out, c)
		if li := c.Evidence[len(c.Evidence)-1].Index; last < 0 || li < last {
			last = li
		}
	}

	// (a) sensitive read -> public connect
	for i := range steps {
		if !isSecretRead(steps[i]) {
			continue
		}
		if j := firstAfter(steps, i, func(s Step) bool { return isConnect(s) && s.PublicDst }); j >= 0 {
			note(combo(ComboSecretReadConnect, steps, []ComboEvidence{evOf(steps, i, "sensitive_read"), evOf(steps, j, "public_connect")}))
			break
		}
	}

	// (b) dropped_file_exec -> connect by the executor's generation
	for i := range steps {
		if !in(droppedExecRules, steps[i].RuleID) || steps[i].PIDGen == "" {
			continue
		}
		g := steps[i].PIDGen
		j := firstAfter(steps, i, func(s Step) bool { return isConnect(s) && s.PIDGen == g })
		if j < 0 {
			continue
		}
		var ev []ComboEvidence
		// optional earlier context: the nearest preceding write, and a
		// download step before that (or before the exec when no write step).
		w := -1
		for k := i - 1; k >= 0; k-- {
			if isWrite(steps[k]) {
				w = k
				break
			}
		}
		dEnd := i
		if w >= 0 {
			dEnd = w
		}
		d := -1
		for k := dEnd - 1; k >= 0; k-- {
			if in(downloadRules, steps[k].RuleID) {
				d = k
				break
			}
		}
		if d >= 0 {
			ev = append(ev, evOf(steps, d, "download"))
		}
		if w >= 0 {
			ev = append(ev, evOf(steps, w, "write"))
		}
		ev = append(ev, evOf(steps, i, "exec"), evOf(steps, j, "executor_connect"))
		note(combo(ComboDroppedExecConn, steps, ev))
		break
	}

	// (c) web shell spawn -> connect
	for i := range steps {
		if !in(webShellRules, steps[i].RuleID) {
			continue
		}
		if j := firstAfter(steps, i, isConnect); j >= 0 {
			note(combo(ComboWebShellConnect, steps, []ComboEvidence{evOf(steps, i, "web_shell_spawn"), evOf(steps, j, "connect")}))
			break
		}
	}

	// (d) persistence write after any of (a)-(c)
	if last >= 0 {
		if p := firstAfter(steps, last, func(s Step) bool { return in(persistRules, s.RuleID) }); p >= 0 {
			// anchor: the earliest-finishing a/b/c combo's last step
			ev := []ComboEvidence{evOf(steps, last, "chain_end"), evOf(steps, p, "persistence_write")}
			out = append(out, combo(ComboPersistenceAfter, steps, ev))
		}
	}

	// (e) beacon -> messaging-platform egress
	for i := range steps {
		if !in(beaconRules, steps[i].RuleID) {
			continue
		}
		if j := firstAfter(steps, i, func(s Step) bool { return in(messagingRules, s.RuleID) }); j >= 0 {
			out = append(out, combo(ComboBeaconMessaging, steps, []ComboEvidence{evOf(steps, i, "beacon"), evOf(steps, j, "messaging_egress")}))
			break
		}
	}
	for i := range out {
		if len(out[i].Evidence) > maxComboEvidence {
			out[i].Evidence = out[i].Evidence[:maxComboEvidence]
		}
	}
	return out
}

// comboRelevant is a cheap pre-filter: a new signal can only complete a combo
// if it is a connect or carries one of the combo rule ids.
func comboRelevant(rule, kind string) bool {
	return kind == "net_connect" || in(secretReadRules, rule) || in(persistRules, rule) || in(messagingRules, rule) ||
		in(droppedExecRules, rule) || in(webShellRules, rule) || in(beaconRules, rule) || kind == "file_open"
}
