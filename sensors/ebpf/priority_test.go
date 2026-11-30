package ebpf

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

func TestIsLowPriorityKind(t *testing.T) {
	for _, k := range []EventKind{KindNetBytes, KindSSLRead, KindNetClose, KindNetUDPClose} {
		if !IsLowPriorityKind(k) {
			t.Errorf("kind %v must be LOW", k)
		}
	}
	// lineage/taint/chain-critical kinds must NEVER be shed first
	for _, k := range []EventKind{KindProcSpawn, KindProcExit, KindProcFork, KindFileTaintHit, KindFileWrite, KindNetConnect, KindNetAccept,
		KindNetBind, KindModLoad, KindPtrace, KindBPFSyscall, KindMount, KindCapSet, KindDNSQuery, KindDNSAnswer, KindFCGIRequest, KindProcScrape} {
		if IsLowPriorityKind(k) {
			t.Errorf("kind %v must not be unconditionally LOW", k)
		}
	}
}

func fileWriteRecord(op uint32, flags uint32) []byte {
	raw := make([]byte, 88+48)
	binary.LittleEndian.PutUint32(raw[8:], uint32(KindFileWrite)|flags)
	binary.LittleEndian.PutUint32(raw[88+36:], op)
	return raw
}

func TestFileWriteLowOnlyForPlainWrite(t *testing.T) {
	v := hdrV2Flag | hdrV3Flag
	if !isLowPriorityRecord(fileWriteRecord(1, v)) {
		t.Error("plain write must be LOW")
	}
	for _, op := range []uint32{2, 3} { // chmod, write_flood
		if isLowPriorityRecord(fileWriteRecord(op, v)) {
			t.Errorf("op %d (chmod/flood) must be HIGH", op)
		}
	}
	if isLowPriorityRecord(fileWriteRecord(1, v)[:100]) {
		t.Error("truncated record must be HIGH (conservative)")
	}
	fork := make([]byte, 88+16)
	binary.LittleEndian.PutUint32(fork[8:], uint32(KindProcFork)|v)
	if isLowPriorityRecord(fork) {
		t.Error("fork must be HIGH")
	}
	nb := make([]byte, 88+16)
	binary.LittleEndian.PutUint32(nb[8:], uint32(KindNetBytes)|v)
	if !isLowPriorityRecord(nb) {
		t.Error("net bytes must be LOW")
	}
}

func TestRawKindMasksVersionFlags(t *testing.T) {
	raw := make([]byte, 88)
	binary.LittleEndian.PutUint32(raw[8:], uint32(KindProcSpawn)|hdrV2Flag|hdrV3Flag)
	if k, ok := rawKind(raw); !ok || k != KindProcSpawn {
		t.Fatalf("rawKind=%v,%v", k, ok)
	}
	if _, ok := rawKind(raw[:8]); ok {
		t.Fatal("short record must not parse")
	}
}

func ev(tag string) model.Event {
	e := model.NewEvent("ebpf", model.SeverityInfo)
	e.Tags = map[string]string{"n": tag}
	return e
}

func TestLanesLowShedFirstHighKeepsHeadroom(t *testing.T) {
	out := make(chan model.Event, 8) // lowLimit 6
	l := newLanes(out, 4)
	for i := 0; i < 20; i++ {
		l.offerLow(ev("low"))
	}
	if len(out) != 6 || l.dropLow.Load() != 14 {
		t.Fatalf("len=%d dropLow=%d, want 6/14", len(out), l.dropLow.Load())
	}
	// HIGH still fits in the reserved headroom.
	l.offerHigh(ev("h1"))
	l.offerHigh(ev("h2"))
	if len(out) != 8 || l.dropHigh.Load() != 0 {
		t.Fatalf("len=%d dropHigh=%d, want 8/0", len(out), l.dropHigh.Load())
	}
}

func TestLanesHighOverflowLaneOrderedAndBounded(t *testing.T) {
	out := make(chan model.Event, 2)
	l := newLanes(out, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, n := range []string{"a", "b", "c", "d", "e"} { // a,b fill out; c,d,e queue
		l.offerHigh(ev(n))
	}
	l.offerHigh(ev("f")) // lane full -> counted drop
	if l.dropHigh.Load() != 1 {
		t.Fatalf("dropHigh=%d want 1", l.dropHigh.Load())
	}
	if l.lowAdmissible() {
		t.Fatal("LOW must be shed while HIGH events are queued ahead")
	}
	go l.run(ctx)
	var got []string
	for len(got) < 5 {
		select {
		case e := <-out:
			got = append(got, e.Tags["n"])
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout, got %v", got)
		}
	}
	if want := "abcde"; got[0]+got[1]+got[2]+got[3]+got[4] != want {
		t.Fatalf("order %v want %s", got, want)
	}
	deadline := time.Now().Add(time.Second)
	for l.pending.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !l.lowAdmissible() {
		t.Fatal("LOW admissible again once the lane drained")
	}
}

func TestFloodTrackerAlarmIsBoundedAndCounted(t *testing.T) {
	f := newFloodTracker(5*time.Second, 100, 30*time.Second)
	t0 := time.Unix(1000, 0)
	if f.observe(t0, 0, 0, 0) {
		t.Fatal("first sample only primes")
	}
	if f.observe(t0.Add(time.Second), 10, 10, 0) {
		t.Fatal("below threshold must not alarm")
	}
	if !f.observe(t0.Add(2*time.Second), 80, 40, 0) { // 120 shed >= 100
		t.Fatal("threshold crossed must alarm")
	}
	if f.last.ShedKernelLow != 80 || f.last.ShedConsumerLow != 40 {
		t.Fatalf("last=%+v", f.last)
	}
	// keeps flooding inside the cooldown: counted, not re-alarmed
	for i := 3; i < 20; i++ {
		if f.observe(t0.Add(time.Duration(i)*time.Second), uint64(i)*1000, uint64(i)*1000, 0) {
			t.Fatalf("second alarm inside cooldown at %ds", i)
		}
	}
	if f.alarms != 1 || f.suppress == 0 {
		t.Fatalf("alarms=%d suppressed=%d", f.alarms, f.suppress)
	}
	if !f.observe(t0.Add(40*time.Second), 900000, 900000, 7) {
		t.Fatal("alarm again after cooldown")
	}
	if f.snapshot().Alarms != 2 || f.last.HighDropsTotal != 7 {
		t.Fatalf("snapshot=%+v", f.snapshot())
	}
}

func TestBackendDropAggregatesIncludeLanes(t *testing.T) {
	b := &linuxBackend{}
	b.lanes = newLanes(make(chan model.Event, 4), 1)
	b.lanes.dropLow.Add(3)
	b.lanes.dropHigh.Add(2)
	b.dropConsumerFull.Add(1)
	if b.DropConsumerFull() != 6 || b.dropConsumerLow() != 3 || b.dropConsumerHigh() != 2 {
		t.Fatalf("agg=%d low=%d high=%d", b.DropConsumerFull(), b.dropConsumerLow(), b.dropConsumerHigh())
	}
	if b.Drops() != 6 {
		t.Fatalf("Drops=%d", b.Drops())
	}
	h := b.Health()
	if h.DropConsumerLow != 3 || h.DropConsumerHigh != 2 || h.HighPriorityDropsTotal != 2 || h.DropConsumerFull != 6 {
		t.Fatalf("health=%+v", h)
	}
}

func TestOfferReportsShedAndKindStatsSnapshot(t *testing.T) {
	out := make(chan model.Event, 4)
	l := newLanes(out, 2)
	// lowLimit = 3: three LOW events fit, the fourth is shed.
	for i := 0; i < 3; i++ {
		if l.offerLow(model.Event{}) {
			t.Fatalf("LOW #%d shed while the channel was under the limit", i)
		}
	}
	if !l.offerLow(model.Event{}) {
		t.Fatal("LOW above the 75% limit must be reported as shed")
	}
	if l.dropLow.Load() != 1 {
		t.Fatalf("dropLow = %d, want 1", l.dropLow.Load())
	}

	var ks kindStats
	ks.recv[kindSlot(KindNetBytes)].Add(10)
	ks.shed[kindSlot(KindNetBytes)].Add(7)
	ks.recv[kindSlot(KindProcSpawn)].Add(2)
	ks.recv[kindSlot(EventKind(9999))].Add(1) // out-of-range kind folds into the last slot
	got := ks.snapshot()
	if len(got) != 3 {
		t.Fatalf("snapshot = %+v, want 3 kinds with traffic", got)
	}
	var nb sensors.KindCount
	for _, k := range got {
		if k.Kind == KindNetBytes.String() {
			nb = k
		}
	}
	if nb.Received != 10 || nb.Shed != 7 {
		t.Fatalf("net_bytes = %+v", nb)
	}
}
