package cagedeny

import (
	"strconv"

	"github.com/xhelix/xhelix/pkg/model"
)

// Sensor is the sensor name of ledger events (matched by
// ruleset/core/cage.yaml workload_cage_repeated_denials).
const Sensor = "cage.deny"

// A summary is "probing" when one interval holds this many refusals, or this
// many destinations refused for the first time. The CEL environment cannot
// compare numeric tags (int(string) has no runtime overload), so the rule
// matches the boolean tag and the thresholds live here.
const (
	ProbingDenied = 20
	ProbingNovel  = 3
)

// ToModel converts a ledger event to a pipeline event attributed to the
// workload (src_workload / cage_workload tags, Comm = workload so the
// per-key rate limit and the host baselines see one identity per workload).
// Destinations use denied_* tags, not dst_*: this record is not a flow and
// must never be mistaken for one by egress or learning consumers.
func ToModel(e Event, host string) model.Event {
	sev := model.SeverityInfo
	if e.Kind == "summary" || e.Kind == "twin_summary" {
		sev = model.SeverityWarn
	}
	ev := model.NewEvent(Sensor, sev)
	ev.Host, ev.Comm = host, e.Workload
	t := ev.Tags
	t["src_workload"], t["cage_workload"] = e.Workload, e.Workload
	switch e.Kind {
	case "tuple":
		t["kind"] = "cage_deny_tuple"
		t["denied_ip"] = e.Tuple.IP.String()
		if !e.Tuple.IP.IsValid() {
			t["denied_ip"] = ""
		}
		t["denied_port"] = strconv.Itoa(int(e.Tuple.Port))
		t["denied_proto"] = protoName(e.Tuple.Protocol)
		t["denied_op"] = "connect"
		if e.Tuple.Kind == 2 {
			t["denied_op"] = "bind"
		}
		if e.Tuple.Kind == 3 {
			t["denied_op"] = "inbound" // peer refused by the inbound peer rules
		}
		t["denied"] = strconv.FormatUint(e.Denied, 10)
	case "twin_summary":
		// UDP twin refusals over the configured threshold in the window. A
		// separate kind and a separate boolean tag: never "probing", never a
		// denied_* destination (not a flow, not learnable).
		t["kind"] = "cage_twin_refusals"
		t["twin_denied"] = strconv.FormatUint(e.Denied, 10)
		t["twin_tuples"] = strconv.Itoa(e.Tuples)
		t["twin_probing"] = "true"
	default:
		t["kind"] = "cage_deny_summary"
		t["denied"] = strconv.FormatUint(e.Denied, 10)
		t["tuples"] = strconv.Itoa(e.Tuples)
		t["novel"] = strconv.Itoa(e.Novel)
		t["suppressed"] = strconv.FormatUint(e.Suppressed, 10)
		t["evicted"] = strconv.FormatUint(e.Evicted, 10)
		t["denied_total"] = strconv.FormatUint(e.Total, 10)
		t["probing"] = strconv.FormatBool(e.Denied >= ProbingDenied || e.Novel >= ProbingNovel)
	}
	return ev
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.Itoa(int(p))
}
