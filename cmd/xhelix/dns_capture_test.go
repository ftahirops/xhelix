package main

import (
	"context"
	"testing"
	"time"

	"net/netip"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

type fakeDNSSensor struct{ h sensors.Health }

func (f *fakeDNSSensor) Name() string                                    { return "ebpf" }
func (f *fakeDNSSensor) Start(context.Context, chan<- model.Event) error { return nil }
func (f *fakeDNSSensor) Stop(context.Context) error                      { return nil }
func (f *fakeDNSSensor) Health() sensors.Health                          { return f.h }

func TestDNSCaptureLossTotalAndHook(t *testing.T) {
	if dnsAttributionHook(nil) != nil {
		t.Fatal("hook must be nil when capture is off (bare IP never established)")
	}
	tr := dnscapture.New(dnscapture.Config{})
	hook := dnsAttributionHook(tr)
	if hook(model.Event{PID: 1, Time: time.Now()}) {
		t.Fatal("event without kernel identity attributed")
	}
	total, degraded := dnsCaptureLossTotal(sensors.Health{Healthy: true, DNSCapture: true, DropCount: 2, DropDNSRateLimited: 3, DropDNSAdmission: 4}, connstate.New(0), tr)
	if total != 9 || degraded {
		t.Fatalf("total=%d degraded=%v", total, degraded)
	}
	if _, degraded := dnsCaptureLossTotal(sensors.Health{Healthy: true}, nil, nil); !degraded {
		t.Fatal("capture not enabled in the kernel must be degraded")
	}
}

func TestDNSCaptureMonitorNotesLoss(t *testing.T) {
	tr := dnscapture.New(dnscapture.Config{})
	f := &fakeDNSSensor{h: sensors.Health{Healthy: true, DNSCapture: true}}
	var s sensors.Sensor = f
	dnsCaptureSensor.Store(&s)
	t.Cleanup(func() { dnsCaptureSensor.Store(nil) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runDNSCaptureMonitor(ctx, tr, nil)
	time.Sleep(1500 * time.Millisecond)
	if tr.Stats().LossEvents != 0 {
		t.Fatal("loss noted without any loss")
	}
	// (Health is read by value each poll; swap in a sensor reporting a drop.)
	f2 := &fakeDNSSensor{h: sensors.Health{Healthy: true, DNSCapture: true, DropDNSRateLimited: 1}}
	var s2 sensors.Sensor = f2
	dnsCaptureSensor.Store(&s2)
	deadline := time.Now().Add(3 * time.Second)
	for tr.Stats().LossEvents == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if tr.Stats().LossEvents == 0 {
		t.Fatal("rate-guard drop did not blank attribution")
	}
}

func dnsQueryRec(t *testing.T, pid uint32, sock uint64, id uint16, at time.Time) dnscapture.Record {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	data, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return dnscapture.Record{Dir: dnscapture.DirQuery, Proto: dnscapture.ProtoUDP, SockID: sock, LocalPort: 4000,
		Peer: netip.MustParseAddr("10.0.0.2"), PeerPort: 53, PeerKnown: true, Total: uint32(len(data)), Data: data,
		Proc: dnscapture.Process{PID: pid, StartBootNS: 1000 + uint64(pid)}, At: at}
}

// Review fix 3b: tracker pending/stream eviction under GLOBAL pressure is
// part of the loss total (it can hide an attributable answer), but
// Stats.Lost()'s LossEvents must not feed back, and a single process's quota
// overflow must not count.
func TestDNSCaptureLossTotalIncludesTrackerEvictions(t *testing.T) {
	now := time.Now()
	tr := dnscapture.New(dnscapture.Config{MaxPending: 2, MaxPendingPerProc: 100})
	h := sensors.Health{Healthy: true, DNSCapture: true}
	for i := 0; i < 5; i++ {
		tr.Observe(dnsQueryRec(t, uint32(10+i), 1, uint16(i), now))
	}
	if ev := tr.Stats().PendingEvicted; ev != 3 {
		t.Fatalf("setup: pending evicted %d", ev)
	}
	if total, _ := dnsCaptureLossTotal(h, nil, tr); total != 3 {
		t.Fatalf("loss total %d, want 3 (PendingEvicted)", total)
	}
	// LossEvents must not feed back into the total.
	tr.NoteLoss(now)
	if total, _ := dnsCaptureLossTotal(h, nil, tr); total != 3 {
		t.Fatalf("LossEvents fed back: %d", total)
	}
	// One flooding process (over its own quota) is not global loss.
	tr2 := dnscapture.New(dnscapture.Config{MaxPendingPerProc: 4})
	for i := 0; i < 50; i++ {
		tr2.Observe(dnsQueryRec(t, 99, uint64(i), uint16(i), now))
	}
	if st := tr2.Stats(); st.PendingProcOverflow == 0 {
		t.Fatalf("setup: no per-process overflow %+v", st)
	}
	if total, _ := dnsCaptureLossTotal(h, nil, tr2); total != 0 {
		t.Fatalf("per-process overflow counted as global loss: %d", total)
	}
}

func TestDNSCaptureAttrBrokenDegraded(t *testing.T) {
	if _, degraded := dnsCaptureLossTotal(sensors.Health{Healthy: true, DNSCapture: true, DNSAttrBroken: true}, nil, nil); !degraded {
		t.Fatal("DNSAttrBroken must be degraded")
	}
}
