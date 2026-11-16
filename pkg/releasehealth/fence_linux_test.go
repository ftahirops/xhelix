//go:build linux

package releasehealth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testConfig() Config {
	return Config{NodeID: "node", BootID: "11111111-1111-1111-1111-111111111111", Interval: 20 * time.Millisecond, TTL: 3 * time.Second, CheckTimeout: time.Second, MinHealthy: 40 * time.Millisecond}
}
func fakeFence(t *testing.T, sources []Source, sink func(Fault) error) (*Fence, *atomic.Uint64) {
	t.Helper()
	f, err := New(testConfig(), sources, sink)
	if err != nil {
		t.Fatal(err)
	}
	at := &atomic.Uint64{}
	at.Store(uint64(100 * time.Second))
	f.bootNow = func() (uint64, error) { return at.Load(), nil }
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = f.Close(ctx)
	})
	return f, at
}
func waitFor(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !fn() {
		select {
		case <-deadline.C:
			t.Fatal("health condition did not complete")
		case <-tick.C:
		}
	}
}
func ready(t *testing.T, f *Fence, at *atomic.Uint64) {
	t.Helper()
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		for _, s := range f.Status().Sources {
			if s.Samples < 2 {
				return false
			}
		}
		return true
	})
	at.Add(uint64(testConfig().MinHealthy) + 1)
	if !f.Status().Ready {
		t.Fatal("repeated healthy evidence did not warm")
	}
}

func TestUnknownSourcesWarmupAndImmutableStatus(t *testing.T) {
	f, at := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error { return nil }}}, func(Fault) error { t.Error("healthy startup created a fault"); return nil })
	if err := f.WithHealthy(context.Background(), func(context.Context) error { t.Fatal("unknown health admitted"); return nil }); err == nil {
		t.Fatal("unstarted health allowed")
	}
	ready(t, f, at)
	if err := f.WithHealthy(context.Background(), func(ctx context.Context) error { return ctx.Err() }); err != nil {
		t.Fatal(err)
	}
	v := f.Status()
	v.Sources[0].Name = "changed"
	if f.Status().Sources[0].Name != "required" {
		t.Fatal("status aliases health state")
	}
	if err := f.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.Start(context.Background()); err == nil {
		t.Fatal("closed fence restarted")
	}
}

func TestStaleObservationCancelsInflightAndPersistsOnce(t *testing.T) {
	var block atomic.Bool
	entered := make(chan struct{})
	var once sync.Once
	var recorded atomic.Int64
	f, at := fakeFence(t, []Source{{Name: "required", Check: func(ctx context.Context) error {
		if block.Load() {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}}}, func(Fault) error { recorded.Add(1); return nil })
	ready(t, f, at)
	started := make(chan context.Context, 1)
	resume := make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- f.WithHealthy(context.Background(), func(ctx context.Context) error { started <- ctx; <-resume; return ctx.Err() })
	}()
	ctx := <-started
	block.Store(true)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("required source did not enter check")
	}
	at.Add(uint64(4 * time.Second))
	if ctx.Err() == nil {
		t.Fatal("stale authority survived immediate context check")
	}
	close(resume)
	if err := <-done; err == nil {
		t.Fatal("stale admission returned success")
	}
	waitFor(t, func() bool { return f.Status().Closed })
	v := f.Status()
	if v.Ready || v.Fault == nil || v.Fault.Source != "required" || !v.FaultRecorded || recorded.Load() != 1 {
		t.Fatalf("fault not latched/durable: %+v", v)
	}
	v.Fault.Reason = "changed"
	if f.Status().Fault.Reason == "changed" {
		t.Fatal("fault snapshot aliases state")
	}
	block.Store(false)
	if f.Status().Ready {
		t.Fatal("healthy return silently reset fault")
	}
}

func TestHungSourceRetainsOwnershipAndCloseDeadline(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	defer close(resume)
	f, at := fakeFence(t, []Source{{Name: "hung", Check: func(context.Context) error { close(entered); <-resume; return nil }}}, func(Fault) error { return nil })
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-entered
	at.Add(uint64(4 * time.Second))
	if f.Status().Ready {
		t.Fatal("missing source allowed")
	}
	waitFor(t, func() bool { return f.Status().FaultRecorded })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("close did not honor caller deadline: %v", err)
	}
	if f.Status().Closed {
		t.Fatal("hung source was reported joined")
	}
	if err := f.Start(context.Background()); err == nil {
		t.Fatal("replacement worker escaped hung source")
	}
}

func TestClockRegressionAndStartupFailureLatch(t *testing.T) {
	for _, mode := range []string{"regression", "startup"} {
		t.Run(mode, func(t *testing.T) {
			f, at := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error { return nil }}}, func(Fault) error { return nil })
			if mode == "startup" {
				at.Store(0)
				if err := f.Start(context.Background()); err == nil {
					t.Fatal("missing clock accepted")
				}
			} else {
				ready(t, f, at)
				at.Store(1)
				if f.Status().Ready {
					t.Fatal("clock regression admitted")
				}
			}
			waitFor(t, func() bool { return f.Status().Closed })
			v := f.Status()
			if v.Fault == nil || v.Fault.Source != "clock" || !v.FaultRecorded {
				t.Fatal("clock failure not durably latched")
			}
		})
	}
}

type invalidError struct{}

func (*invalidError) Error() string { panic("invalid error") }
func TestSourcePanicDeadlineAndSinkFailuresRemainVisible(t *testing.T) {
	for _, mode := range []string{"source-panic", "bad-error", "source-timeout", "sink-error", "sink-panic"} {
		t.Run(mode, func(t *testing.T) {
			check := func(ctx context.Context) error {
				switch mode {
				case "source-panic":
					panic("fixture")
				case "bad-error":
					return (*invalidError)(nil)
				case "source-timeout":
					<-ctx.Done()
					return nil
				}
				return fmt.Errorf("source failed")
			}
			sink := func(Fault) error {
				if mode == "sink-error" {
					return fmt.Errorf("disk unavailable")
				}
				if mode == "sink-panic" {
					panic("fixture")
				}
				return nil
			}
			f, _ := fakeFence(t, []Source{{Name: "required", Check: check}}, sink)
			if err := f.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return f.Status().Closed })
			v := f.Status()
			if v.Fault == nil || v.Ready {
				t.Fatal("source failure admitted")
			}
			failedSink := mode == "sink-error" || mode == "sink-panic"
			if failedSink {
				if v.FaultRecorded || v.PersistenceError == "" || f.Close(context.Background()) == nil {
					t.Fatal("fault persistence failure hidden")
				}
			} else if !v.FaultRecorded {
				t.Fatal("fault was not recorded")
			}
		})
	}
}

func TestAdmissionBudgetAndShutdownJoin(t *testing.T) {
	f, at := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error { return nil }}}, func(Fault) error { return nil })
	ready(t, f, at)
	resume := make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	done := make(chan error, MaxActive)
	started := make(chan struct{}, MaxActive)
	for i := 0; i < MaxActive; i++ {
		go func() {
			done <- f.WithHealthy(context.Background(), func(ctx context.Context) error { started <- struct{}{}; <-resume; return ctx.Err() })
		}()
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("admission failed: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("admission did not start")
		}
	}
	if err := f.WithHealthy(context.Background(), func(context.Context) error { t.Fatal("budget bypassed"); return nil }); err == nil {
		t.Fatal("health admission budget exceeded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Close(ctx); err == nil {
		t.Fatal("close ignored active callbacks")
	}
	if f.Status().Closed {
		t.Fatal("unjoined callbacks reported closed")
	}
	close(resume)
	for i := 0; i < MaxActive; i++ {
		if err := <-done; err == nil {
			t.Fatal("shutdown did not withdraw admission")
		}
	}
	if err := f.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.Status().Active != 0 {
		t.Fatal("health admission leaked")
	}
}

func TestFaultPersistenceJoinsEvenWhenCloseFollowsFault(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	f, _ := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error { return fmt.Errorf("failed") }}}, func(Fault) error { close(started); <-resume; return nil })
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Close(ctx); err == nil {
		t.Fatal("fault write not joined")
	}
	if f.Status().Closed {
		t.Fatal("pending persistence reported closed")
	}
	close(resume)
	if err := f.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.Status().FaultRecorded {
		t.Fatal("close skipped already-latched fault")
	}
}

type delayedPolicyContext struct {
	context.Context
	stopping atomic.Bool
}

func (c *delayedPolicyContext) Err() error {
	if c.stopping.Load() {
		return context.Canceled
	}
	return c.Context.Err()
}
func TestPolicyWithdrawalDoesNotDependOnAsyncDonePropagation(t *testing.T) {
	parent := &delayedPolicyContext{Context: context.Background()}
	var faults atomic.Int64
	f, at := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error {
		if parent.stopping.Load() {
			return fmt.Errorf("owner already closing")
		}
		return nil
	}}}, func(Fault) error { faults.Add(1); return nil })
	if err := f.Start(parent); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return f.Status().Sources[0].Samples >= 2 })
	at.Add(uint64(testConfig().MinHealthy) + 1)
	if !f.Status().Ready {
		t.Fatal("initial source did not warm")
	}
	parent.stopping.Store(true)
	if f.Status().Ready {
		t.Fatal("withdrawn startup policy remained ready")
	}
	waitFor(t, func() bool { return f.Status().Closed })
	if f.Status().Fault != nil || faults.Load() != 0 {
		t.Fatal("planned owner withdrawal invented incident during async propagation gap")
	}
}

func TestRequiredSourceAndTimingConfigurationCannotBeOmitted(t *testing.T) {
	good := Source{Name: "required", Check: func(context.Context) error { return nil }}
	for _, mode := range []string{"missing", "duplicate", "nil-check", "nil-sink", "reserved", "capacity", "ttl", "timeout", "interval", "overlapping-budget"} {
		t.Run(mode, func(t *testing.T) {
			cfg := testConfig()
			sources := []Source{good}
			sink := func(Fault) error { return nil }
			switch mode {
			case "missing":
				sources = nil
			case "duplicate":
				sources = append(sources, good)
			case "nil-check":
				sources[0].Check = nil
			case "nil-sink":
				sink = nil
			case "reserved":
				sources[0].Name = "clock"
			case "capacity":
				for i := 1; i <= MaxSources; i++ {
					sources = append(sources, Source{Name: fmt.Sprintf("source-%d", i), Check: good.Check})
				}
			case "ttl":
				cfg.TTL = cfg.Interval
			case "timeout":
				cfg.CheckTimeout = cfg.TTL
			case "interval":
				cfg.Interval = time.Nanosecond
			case "overlapping-budget":
				cfg.TTL = 3 * cfg.Interval
				cfg.CheckTimeout = cfg.TTL / 2
			}
			if f, err := New(cfg, sources, sink); err == nil {
				f.Close(context.Background())
				t.Fatal("invalid safety configuration accepted")
			}
		})
	}
	var zero Fence
	if err := zero.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHealthTelemetryDoesNotSerializeProviderErrorsOrPanicValues(t *testing.T) {
	const sensitive = "fixture-credential-must-not-enter-health-telemetry"
	for _, mode := range []string{"error", "panic", "sink"} {
		t.Run(mode, func(t *testing.T) {
			f, _ := fakeFence(t, []Source{{Name: "required", Check: func(context.Context) error {
				if mode == "panic" {
					panic(sensitive)
				}
				return fmt.Errorf("provider error: %s", sensitive)
			}}}, func(fault Fault) error {
				raw, _ := json.Marshal(fault)
				if bytes.Contains(raw, []byte(sensitive)) {
					t.Error("fault sink received raw provider detail")
				}
				if mode == "sink" {
					return fmt.Errorf("sink error: %s", sensitive)
				}
				return nil
			})
			if err := f.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return f.Status().Closed })
			raw, _ := json.Marshal(f.Status())
			if bytes.Contains(raw, []byte(sensitive)) {
				t.Fatal("health status leaked provider detail")
			}
			if f.Status().Fault == nil || f.Status().Fault.Code == "" {
				t.Fatal("redaction discarded required failure category")
			}
		})
	}
}
