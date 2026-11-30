package main

import (
	"context"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

type fakeHealthSensor struct {
	name string
	h    sensors.Health
}

func (f *fakeHealthSensor) Name() string                                    { return f.name }
func (f *fakeHealthSensor) Start(context.Context, chan<- model.Event) error { return nil }
func (f *fakeHealthSensor) Stop(context.Context) error                      { return nil }
func (f *fakeHealthSensor) Health() sensors.Health                          { return f.h }

func TestSpawnLossScopedAndMonotonic(t *testing.T) {
	bpf := &fakeHealthSensor{name: "ebpf"}
	fim := &fakeHealthSensor{name: "fim"}
	dns := &fakeHealthSensor{name: "dns"}
	ss := []sensors.Sensor{bpf, fim, dns}
	var tr spawnLossTracker
	if got := tr.Total(ss); got != 0 {
		t.Fatalf("baseline %d", got)
	}
	// Non-spawn sensors dropping must not move the trigger.
	fim.h.DropCount, dns.h.DropCount, dns.h.DropKernel = 500, 500, 9
	if got := tr.Total(ss); got != 0 {
		t.Fatalf("FIM/DNS drops moved the spawn trigger: %d", got)
	}
	// ebpf counters count.
	bpf.h.DropKernel, bpf.h.DropForkRateLimited, bpf.h.DropRingbuf = 3, 4, 1
	if got := tr.Total(ss); got != 8 {
		t.Fatalf("ebpf delta: %d", got)
	}
	bpf.h.DropConsumerFull = 2
	if got := tr.Total(ss); got != 10 {
		t.Fatalf("%d", got)
	}
	// Sensor restart: counters reset to a small value, then grow. The total
	// never goes backwards and the post-reset loss is counted.
	bpf.h = sensors.Health{DropKernel: 1}
	if got := tr.Total(ss); got != 11 {
		t.Fatalf("after reset: %d", got)
	}
	bpf.h.DropKernel = 4
	if got := tr.Total(ss); got != 14 {
		t.Fatalf("after reset growth: %d", got)
	}
	// Unchanged => unchanged.
	if got := tr.Total(ss); got != 14 {
		t.Fatalf("idle: %d", got)
	}
}
