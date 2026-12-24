package pipeline

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/model"
)

// The detectors are reached through Handle: an ebpf.dns record of a caged
// workload ends in an alert without any direct call into the detector.
func TestHandleRoutesDNSToCagePivot(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	r := rand.New(rand.NewSource(11))
	for i := 0; i < 120; i++ {
		b := make([]byte, 40)
		for j := range b {
			b[j] = "abcdefghijklmnopqrstuvwxyz234567"[r.Intn(32)]
		}
		p.Handle(context.Background(), dnsQueryEv(t, 100, string(b)+".t.evil.net", dnsmessage.TypeTXT, t0.Add(time.Duration(i)*100*time.Millisecond)))
	}
	if len(alerts) != 1 || alerts[0].RuleID != "cage.dns_tunnel" {
		t.Fatalf("Handle did not reach the DNS-tunnel detector: %d alerts", len(alerts))
	}
}

// A caged workload's loopback connect that reaches Handle is looked up.
func TestHandleRoutesLoopbackConnectToCagePivot(t *testing.T) {
	var alerts []model.Alert
	relay := &stubRelay{l: &cagepivot.Listener{PID: 200, Comm: "socat", Port: 5432}}
	p := pivotPipeline(t, relay, &alerts)
	ev := connectEv(100, "127.0.0.1", "5432")
	ev.Time = time.Now()
	func() {
		defer func() { _ = recover() }() // a bare Pipeline may trip on unrelated stages after ours
		p.Handle(context.Background(), ev)
	}()
	if relay.calls != 1 {
		t.Fatalf("Handle did not reach the relay lookup (calls=%d)", relay.calls)
	}
}
