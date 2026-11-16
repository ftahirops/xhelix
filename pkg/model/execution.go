package model

import "time"

// ExecutionContext is accepted only from an authenticated runtime adapter.
// Its source can assert instrumented causality; it cannot attach that claim
// to an unrelated kernel event merely because the PID matches.
type ExecutionContext struct {
	StartedAt          time.Time `json:"started_at"` // daemon acceptance time of authenticated begin
	Authenticated      bool      `json:"-"`
	LearningAllowed    bool      `json:"-"`
	EndOutcome         string    `json:"end_outcome,omitempty"`
	Stage              string    `json:"stage"`
	Key                string    `json:"key"`
	Kind               string    `json:"kind"`
	Workflow           string    `json:"workflow"`
	Module             string    `json:"module"`
	Adapter            string    `json:"adapter"`
	Session            string    `json:"session"`
	ExecutionID        string    `json:"execution_id"`
	BeginSequence      uint64    `json:"begin_sequence"`
	Sequence           uint64    `json:"sequence"`
	ProcessStartBootNS uint64    `json:"process_start_boot_ns"`
	BootID             string    `json:"boot_id"`
	EventBootNS        uint64    `json:"event_boot_ns"`
	ReportHash         string    `json:"report_hash"`
	CausalChainID      string    `json:"causal_chain_id,omitempty"`
	CausalContextState string    `json:"causal_context_state,omitempty"`
}
