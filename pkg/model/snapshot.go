package model

import "encoding/json"

// Snapshot detaches mutable event data for delayed signing and asynchronous
// consumers. Raw is preserved as JSON bytes to avoid rounding large integers
// through an interface{} decoding round trip.
func (e Event) Snapshot() (Event, error) {
	out := e
	if e.Execution != nil {
		c := *e.Execution
		out.Execution = &c
	}
	if e.KernelIdentity != nil {
		k := *e.KernelIdentity
		out.KernelIdentity = &k
	}
	if e.Workload != nil {
		out.Workload = CloneWorkloadContext(e.Workload)
	}
	if e.Tags != nil {
		out.Tags = make(map[string]string, len(e.Tags))
		for k, v := range e.Tags {
			out.Tags[k] = v
		}
	}
	if e.ProcTree != nil {
		out.ProcTree = append([]ProcNode(nil), e.ProcTree...)
		for i := range out.ProcTree {
			out.ProcTree[i].Argv = append([]string(nil), e.ProcTree[i].Argv...)
		}
	}
	if e.Raw != nil {
		raw, err := json.Marshal(e.Raw)
		if err != nil {
			return Event{}, err
		}
		out.Raw = json.RawMessage(raw)
	}
	return out, nil
}
