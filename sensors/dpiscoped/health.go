package dpiscoped

import "fmt"

// The WARN rule for a workload: it has lost SNI evidence when
//
//	missing = Lost + RateLimited + ReadFail + GaveUp + PendingDropped
//
// (every ClientHello the kernel saw that did not end up on a connection row
// for a reason other than "not a parsable hello") reaches BOTH
//
//	WarnMinMissing absolute events, and
//	WarnPercent percent of the ClientHellos the workload sent (Seen).
//
// Why these numbers: a ClientHello with no row is normal at a very low rate
// (a process that connects and exits before its connect record is read, a
// connect record shed under load); the absolute floor keeps an idle workload
// with one such event from flagging, and 1 % is the point where a per-host
// "which server names did this workload talk to" view stops being
// representative. Ring loss, rate-limiting and gave-up are summed because the
// operator's question is the same for all of them: how many names are missing.
const (
	WarnMinMissing = 10
	WarnPercent    = 1
)

// WorkloadHealth is one workload's counters plus its verdict. JSON names are
// the telemetry.health wire format read by xhelixctl.
type WorkloadHealth struct {
	Name           string `json:"workload"`
	Seen           uint64 `json:"seen"`
	Emitted        uint64 `json:"emitted"`
	Lost           uint64 `json:"lost"`
	RateLimited    uint64 `json:"ratelimited"`
	ReadFail       uint64 `json:"readfail"`
	Read           uint64 `json:"read"`
	NoHello        uint64 `json:"nohello"`
	Attached       uint64 `json:"attached"`
	Late           uint64 `json:"late"`
	GaveUp         uint64 `json:"gaveup"`
	PendingDropped uint64 `json:"pend_dropped"`
	Pending        uint64 `json:"pending"`
	Missing        uint64 `json:"missing"`
	Warn           string `json:"warn,omitempty"`
}

// Health is the telemetry.health view of the scoped capture.
type Health struct {
	Running    bool             `json:"running"`
	Reason     string           `json:"reason,omitempty"` // why it is not running
	SendCalls  uint64           `json:"sends"`
	OutOfScope uint64           `json:"out_of_scope"`
	InScope    uint64           `json:"in_scope"`
	AcctFull   uint64           `json:"acct_full"`
	RingRead   uint64           `json:"ring_read"`
	BadRecords uint64           `json:"bad_records"`
	Workloads  []WorkloadHealth `json:"workloads"`
	Warn       string           `json:"warn,omitempty"` // non-empty when anything needs attention
}

// BuildHealth turns counters into the health view. run is the sensor's Health()
// error (nil = attached and reading).
func BuildHealth(s Stats, run error) Health {
	h := Health{Running: run == nil, SendCalls: s.SendCalls, OutOfScope: s.OutOfScope, InScope: s.InScope,
		AcctFull: s.AcctFull, RingRead: s.RingRead, BadRecords: s.BadRecords}
	if run != nil {
		h.Reason = run.Error()
		h.Warn = "scoped TLS capture is not running: " + run.Error()
	}
	for _, w := range s.Workloads {
		wh := WorkloadHealth{Name: w.Name, Seen: w.Seen, Emitted: w.Emitted, Lost: w.Lost, RateLimited: w.RateLimited,
			ReadFail: w.ReadFail, Read: w.User.Read, NoHello: w.User.NoHello, Attached: w.User.Attached, Late: w.User.Late,
			GaveUp: w.User.GaveUp, PendingDropped: w.User.PendingDropped, Pending: w.User.Pending}
		wh.Missing = w.Lost + w.RateLimited + w.ReadFail + w.User.GaveUp + w.User.PendingDropped
		if wh.Missing >= WarnMinMissing && wh.Missing*100 >= WarnPercent*w.Seen {
			wh.Warn = fmt.Sprintf("%d of %d ClientHellos have no server name (ring lost %d, rate-limited %d, unreadable %d, no connection row %d, retry queue full %d)",
				wh.Missing, w.Seen, w.Lost, w.RateLimited, w.ReadFail, w.User.GaveUp, w.User.PendingDropped)
			if h.Warn == "" {
				h.Warn = "workload " + w.Name + ": " + wh.Warn
			}
		}
		h.Workloads = append(h.Workloads, wh)
	}
	if h.AcctFull > 0 || h.BadRecords > 0 {
		if h.Warn == "" {
			h.Warn = fmt.Sprintf("accounting gap: acct_full=%d bad_records=%d (both must be 0)", h.AcctFull, h.BadRecords)
		}
	}
	return h
}

// HealthReport is the telemetry.health view of this sensor.
func (s *Sensor) HealthReport() Health { return BuildHealth(s.Stats(), s.Health()) }
