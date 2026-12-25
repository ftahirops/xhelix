//go:build xhelix_vm

package main

import (
	"sync/atomic"
	"testing"
	"time"
)

func newTestClock(scale float64, frozen *atomic.Bool) *vclockT {
	now := time.Now()
	return &vclockT{scale: scale, rLast: now, vLast: now.UTC(), vStart: now.UTC(), chkAt: now,
		freezeFn: frozen.Load, saveFn: func(time.Time) {}}
}

func (c *vclockT) step() time.Time { c.mu.Lock(); defer c.mu.Unlock(); c.advance(); return c.vLast }

func TestVclockScalesAndFreezes(t *testing.T) {
	var frozen atomic.Bool
	c := newTestClock(1000, &frozen)
	v0 := c.step()
	time.Sleep(60 * time.Millisecond)
	if got := c.step().Sub(v0); got < 30*time.Second || got > 300*time.Second {
		t.Fatalf("virtual advance %v for ~60ms real at scale 1000", got)
	}
	frozen.Store(true)
	time.Sleep(150 * time.Millisecond) // > the 100ms freeze poll
	c.step()                           // observes the freeze
	v1 := c.step()
	time.Sleep(60 * time.Millisecond)
	if v2 := c.step(); !v2.Equal(v1) {
		t.Fatalf("frozen clock moved by %v", v2.Sub(v1))
	}
	frozen.Store(false)
	time.Sleep(150 * time.Millisecond)
	c.step()
	time.Sleep(30 * time.Millisecond)
	if c.step().Sub(v1) <= 0 {
		t.Fatal("unfrozen clock did not move")
	}
}

// useTempState keeps the singleton's state file off the host state directory.
func useTempState(t *testing.T) {
	t.Helper()
	old := daemonStateDir
	daemonStateDir = t.TempDir()
	t.Cleanup(func() { daemonStateDir = old })
	vclockGet()
}

func TestVclockIntervalDividesByScale(t *testing.T) {
	useTempState(t)
	old := vclockInst.scale
	defer func() { vclockInst.scale = old }()
	vclockInst.scale = 1000
	if d := vclockInterval(300 * time.Second); d != 300*time.Millisecond {
		t.Fatalf("interval %v", d)
	}
	vclockInst.scale = 1e9
	if d := vclockInterval(time.Second); d < vclockMinInterval {
		t.Fatalf("interval floor violated: %v", d)
	}
}

// An event stamped in the real past maps to the matching virtual past, so an
// event from 2 real seconds ago at scale 1800 lands one virtual hour back.
func TestVclockEventTimeMapsRealPastToVirtualPast(t *testing.T) {
	useTempState(t)
	old := vclockInst.scale
	defer func() { vclockInst.scale = old }()
	vclockInst.scale = 1800
	f := vclockEventTime()
	now := f(time.Now())
	back := f(time.Now().Add(-2 * time.Second))
	d := now.Sub(back)
	if d < 55*time.Minute || d > 65*time.Minute {
		t.Fatalf("2 real seconds mapped to %v virtual", d)
	}
}
