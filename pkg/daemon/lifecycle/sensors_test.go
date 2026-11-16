package lifecycle

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

type fakeSensor struct {
	name     string
	calls    *[]string
	startErr error
	stopErr  error
}

func (s *fakeSensor) Name() string { return s.name }
func (s *fakeSensor) Start(context.Context, chan<- model.Event) error {
	*s.calls = append(*s.calls, "start:"+s.name)
	return s.startErr
}
func (s *fakeSensor) Stop(context.Context) error {
	*s.calls = append(*s.calls, "stop:"+s.name)
	return s.stopErr
}
func (s *fakeSensor) Health() sensors.Health { return sensors.Health{Healthy: true} }

func TestGroupPreservesFailuresAndCleansAllAttemptsInReverse(t *testing.T) {
	var calls []string
	startErr := errors.New("object missing")
	stopErr := errors.New("close failed")
	last := &fakeSensor{name: "last", calls: &calls, stopErr: stopErr}
	g := NewSensorGroup([]sensors.Sensor{
		&fakeSensor{name: "first", calls: &calls},
		&fakeSensor{name: "broken", calls: &calls, startErr: startErr},
		last,
	})
	if err := g.Start(context.Background(), nil); !errors.Is(err, startErr) {
		t.Fatalf("startup error lost: %v", err)
	}
	if got := g.Started(); !reflect.DeepEqual(got, []string{"first", "last"}) {
		t.Fatalf("started list: %v", got)
	}
	if h := g.Sensors()[1].Health(); h.Healthy || h.Reason != "startup failed: object missing" {
		t.Fatalf("failed sensor appears healthy: %+v", h)
	}
	if err := g.Stop(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("shutdown error lost: %v", err)
	}
	last.stopErr = nil // cleanup can be retried after the first deadline/error
	if err := g.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"start:first", "start:broken", "start:last", "stop:last", "stop:broken", "stop:first", "stop:last"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("lifecycle: %v, want %v", calls, want)
	}
	if g.Sensors()[0].Health().Healthy {
		t.Fatal("stopped sensor appears healthy")
	}
	if err := g.Start(context.Background(), nil); err == nil {
		t.Fatal("group reused after shutdown")
	}
}

func TestCanceledStartupDoesNotAcquireResources(t *testing.T) {
	var calls []string
	g := NewSensorGroup([]sensors.Sensor{&fakeSensor{name: "sensor", calls: &calls}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.Start(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	if err := g.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("unstarted resources touched: %v", calls)
	}
}
