package secrettaint

import (
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// floodShed feeds a bounded queue at rate events/s for dur and drains it with a
// consumer that does what the pipeline's single dispatch goroutine does for each
// event of a tracked process: StateForGeneration. It returns (offered, shed).
// This reproduces the live overload: with a journal write (fsync) per event the
// consumer drains a few hundred events/s and the producer-side shed ratio is huge.
func floodShed(t *testing.T, interval time.Duration, rate int, dur time.Duration) (offered, shed uint64) {
	t.Helper()
	old := touchPersistInterval
	touchPersistInterval = interval
	defer func() { touchPersistInterval = old }()

	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	st, err := openPersistentStore(filepath.Join(t.TempDir(), "s.sqlite"), 24*time.Hour, 4096, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// 64 pre-existing processes (journaled as tracking_overflow on first sight),
	// like the daemon sees on a busy host right after start.
	gens := make([]ProcessGeneration, 64)
	for i := range gens {
		gens[i] = ProcessGeneration{BootID: boot, PID: uint32(5000 + i), StartBootNS: nowBoot - 5, PIDNamespaceID: 9, CGroupID: uint64(100 + i)}
		st.StateForGeneration(gens[i], true, uint64(1000+i))
	}

	q := make(chan int, 4096)
	lowLimit := cap(q) * 3 / 4 // the sensor's LOW admission threshold
	done := make(chan struct{})
	var stop atomic.Bool
	go func() {
		defer close(done)
		for i := range q {
			if stop.Load() {
				continue // test over: just drain the backlog
			}
			st.StateForGeneration(gens[i%64], true, uint64(1000+i%64))
		}
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(dur)
	perTick := rate / 100
	n := 0
	for time.Now().Before(deadline) {
		<-tick.C
		for j := 0; j < perTick; j++ {
			offered++
			if len(q) >= lowLimit {
				shed++
				continue
			}
			q <- n
			n++
		}
	}
	stop.Store(true)
	close(q)
	<-done
	return offered, shed
}

func TestFloodConsumerShedBeforeAfterJournalThrottle(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	const rate, dur = 20000, 3 * time.Second
	bo, bs := floodShed(t, 0, rate, dur) // 0 == journal every event (old behaviour)
	ao, as := floodShed(t, 30*time.Second, rate, dur)
	t.Logf("BEFORE (journal+fsync per event): offered=%d shed=%d loss=%.1f%%", bo, bs, 100*float64(bs)/float64(bo))
	t.Logf("AFTER  (30s liveness throttle):   offered=%d shed=%d loss=%.1f%%", ao, as, 100*float64(as)/float64(ao))
	if float64(as) > 0.01*float64(ao) {
		t.Fatalf("after the fix the consumer still sheds %.1f%% at %d ev/s", 100*float64(as)/float64(ao), rate)
	}
	if as >= bs && bs > 0 {
		t.Fatalf("fix did not reduce shed: before=%d after=%d", bs, as)
	}
}
