package snicheck

import (
	"net"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

// floodTable holds 4096 rows for one pid, like the table under a denied-connect flood.
func floodTable() *connstate.Table {
	tab := connstate.New(0)
	now := time.Now()
	for i := 0; i < 4096; i++ {
		tab.OnConnect(connstate.ConnectEvent{PID: 42, Tuple: connstateTuple(net.IPv4(10, 1, byte(i>>8), byte(i)).String(), 443), Time: now.Add(time.Duration(i))})
	}
	return tab
}

// BenchmarkEvaluateFlood is the current per-entry check.
func BenchmarkEvaluateFlood(b *testing.B) {
	tab := floodTable()
	d := New(tab, make(chan model.Event, 1), Config{Host: "h"})
	e := pendingEntry{at: time.Now(), pid: 42, comm: "x", dst: net.ParseIP("10.1.0.200"), port: 443}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.evaluate(e)
	}
}

// BenchmarkEvaluateFloodLegacy is the check as it was before: copy and sort
// every row of the pid per entry, format each address to compare.
func BenchmarkEvaluateFloodLegacy(b *testing.B) {
	tab := floodTable()
	dst := net.ParseIP("10.1.0.200")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conns := tab.SnapshotByPID(42)
		dstStr := dst.String()
		for j := range conns {
			if conns[j].Tuple.DstAddr.String() == dstStr && conns[j].Tuple.DstPort == 443 {
				break
			}
		}
	}
}
