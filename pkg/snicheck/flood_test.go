package snicheck

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
)

// evaluate runs once per noted connect. With a flood of denied connects from one
// process the table holds hundreds of rows for that pid and tens of thousands of
// connects are pending: copying and sorting the rows per entry made this the
// daemon's top CPU consumer (54% of 30 s of a 50 000-connect flood).
func TestEvaluateDoesNotCopyTheProcessRows(t *testing.T) {
	tab := connstate.New(0)
	now := time.Now()
	for i := 0; i < 256; i++ {
		tab.OnConnect(connstate.ConnectEvent{PID: 42, Tuple: connstateTuple(net.IPv4(10, 1, byte(i>>8), byte(i)).String(), 443), Time: now})
	}
	d := New(tab, make(chan model.Event, 1), Config{Host: "h"})
	e := pendingEntry{at: now, pid: 42, comm: "x", dst: net.ParseIP("10.1.0.200"), port: 443}
	if n := testing.AllocsPerRun(20, func() { d.evaluate(e) }); n > 3 {
		t.Fatalf("evaluate allocates %.0f times per entry over 256 rows; want a scan in place", n)
	}
}

// pending must be bounded: a connect flood while the ticker is behind may not
// grow it without limit, and one process may not take every slot.
func TestNotePendingIsBounded(t *testing.T) {
	d := New(connstate.New(0), make(chan model.Event, 1), Config{Host: "h", EvalDelay: time.Hour})
	d.Start(context.Background())
	t.Cleanup(d.Stop)
	for i := 0; i < maxPendingPerPID*3; i++ {
		d.Note(1, "flood", "/x", 0, net.IPv4(10, 2, byte(i>>8), byte(i)), 443)
	}
	d.Note(2, "benign", "/y", 0, net.ParseIP("1.2.3.4"), 443)
	s := d.Stats()
	if s.Pending != maxPendingPerPID+1 {
		t.Fatalf("pending=%d, want %d (one pid capped, the other pid unaffected)", s.Pending, maxPendingPerPID+1)
	}
	if s.Overflow != uint64(maxPendingPerPID*2) {
		t.Fatalf("overflow=%d, want %d (counted, not silent)", s.Overflow, maxPendingPerPID*2)
	}
}
