package shadowgate

import (
	"testing"
	"time"
)

func benchWindows(n int) (ReportInput, time.Time) {
	start := time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)
	p := testPolicy(start.Add(-time.Hour), nil)
	rec := Record{ID: "r", Unit: tUnit, SHA: tSHA, PolicyVersion: 1, PolicyHash: p.Hash, MachineID: tMachine, StartedAt: start}
	ws := make([]Window, 0, n)
	for h := 0; h < n; h++ {
		ws = append(ws, Window{Format: WindowFormat, Hour: start.Add(time.Duration(h) * time.Hour), State: StateComplete,
			Evaluated: map[string]uint64{"egress": 5, "listen": 100}, Allowed: 105})
	}
	now := start.Add(time.Duration(n) * time.Hour)
	return ReportInput{Unit: tUnit, SHA: tSHA, Policy: p, Record: rec, Windows: ws, Machine: tMachine, Now: now}, now
}

func benchReport(b *testing.B, hours int) {
	in, _ := benchWindows(hours)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ComputeReport(in)
	}
}

func BenchmarkComputeReport7Day(b *testing.B)  { benchReport(b, 7*24) }
func BenchmarkComputeReport30Day(b *testing.B) { benchReport(b, 30*24) }
