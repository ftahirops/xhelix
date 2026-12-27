package main

import (
	"fmt"
	"io"
)

// dpiScopedHealth mirrors sensors/dpiscoped.Health (the telemetry.health
// "dpi_scoped" field). Kept local so xhelixctl does not link the sensor.
type dpiScopedHealth struct {
	Running    bool   `json:"running"`
	Reason     string `json:"reason"`
	SendCalls  uint64 `json:"sends"`
	OutOfScope uint64 `json:"out_of_scope"`
	InScope    uint64 `json:"in_scope"`
	AcctFull   uint64 `json:"acct_full"`
	RingRead   uint64 `json:"ring_read"`
	BadRecords uint64 `json:"bad_records"`
	Workloads  []struct {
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
		Warn           string `json:"warn"`
	} `json:"workloads"`
	Warn string `json:"warn"`
}

// printDPIScoped renders the scoped TLS capture counters and any WARN. The
// daemon decides the verdict (sensors/dpiscoped.WarnMinMissing/WarnPercent).
func printDPIScoped(w io.Writer, h *dpiScopedHealth) {
	if h == nil {
		return
	}
	state := "running"
	if !h.Running {
		state = "NOT RUNNING: " + h.Reason
	}
	fmt.Fprintf(w, "\nDPI-SCOPED (TLS server names)\tSTATE\tSENDS\tIN SCOPE\tRING READ\tBAD RECORDS\n\t%s\t%d\t%d\t%d\t%d\n",
		state, h.SendCalls, h.InScope, h.RingRead, h.BadRecords)
	if len(h.Workloads) > 0 {
		fmt.Fprintf(w, "DPI WORKLOAD\tSENDS\tRING LOST\tRATE-LIMITED\tATTACHED\tLATE\tNO ROW (GAVE UP)\tRETRY FULL\tNO HELLO\tPENDING\n")
		for _, x := range h.Workloads {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", san(x.Name), x.Seen, x.Lost, x.RateLimited,
				x.Attached, x.Late, x.GaveUp, x.PendingDropped, x.NoHello, x.Pending)
		}
	}
	for _, x := range h.Workloads {
		if x.Warn != "" {
			fmt.Fprintf(w, "WARN: dpi-scoped workload %s: %s\n", san(x.Name), san(x.Warn))
		}
	}
	if h.Warn != "" && !h.Running {
		fmt.Fprintf(w, "WARN: dpi-scoped: %s\n", san(h.Warn))
	}
	if h.AcctFull > 0 || h.BadRecords > 0 {
		fmt.Fprintf(w, "WARN: dpi-scoped accounting gap: acct_full=%d bad_records=%d (both must be 0)\n", h.AcctFull, h.BadRecords)
	}
}
