package pipeline

import (
	"context"
	"crypto/ed25519"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rules"
)

// BenchmarkPipelineNetConnect measures a representative production Handle
// path: unauthenticated event admission, egress policy lookup, executable
// behavior projection, observation-baseline admission, and CEL rule eval.
// It intentionally does not claim kernel collection, durable sinks, signed
// workload verification, or enforcement effect coverage.
func BenchmarkPipelineNetConnect(b *testing.B) {
	root := b.TempDir()
	baseline, err := autobaseline.New(autobaseline.Options{
		DBPath:      filepath.Join(root, "autobaseline.db"),
		Observation: 24 * time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := baseline.Close(); err != nil {
			b.Errorf("close observation baseline: %v", err)
		}
	})
	policyStore, err := egresspolicy.NewStore(filepath.Join(root, "policies"), make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		b.Fatal(err)
	}
	engine, err := rules.NewEngine(func(model.Alert) {})
	if err != nil {
		b.Fatal(err)
	}
	rule := model.Rule{
		ID:          "benchmark.egress_observe",
		Desc:        "Benchmark rule traverses production CEL evaluation for egress events",
		Match:       `event.sensor == "ebpf.net" && event.tags["kind"] == "net_connect" && event.tags["egress_policy_action"] == "observe"`,
		SeverityRaw: "warn",
		ModeRaw:     "detect",
	}
	if err := rule.Normalize(); err != nil {
		b.Fatal(err)
	}
	if err := engine.Load([]model.Rule{rule}); err != nil {
		b.Fatal(err)
	}
	binary := filepath.Join(root, "nginx")
	if err := os.WriteFile(binary, []byte("synthetic benchmark executable"), 0o700); err != nil {
		b.Fatal(err)
	}
	images, err := imagecache.Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = images.Close() })
	p := &Pipeline{
		AutoBaseline: baseline,
		EgressPolicy: egresspolicy.New(policyStore, egresspolicy.ModeObserve),
		Rules:        engine,
		ImageCache:   images,
		Emit:         func(model.Alert) {},
	}
	ctx := context.Background()
	const bootID = "benchmark-boot"
	const startBootNS = uint64(100)
	const pid, cgroupID = uint32(4242), uint64(101)
	spawn := model.NewEvent("ebpf.proc", model.SeverityInfo)
	spawn.Time = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	spawn.PID, spawn.UID, spawn.CGroupID = pid, 33, cgroupID
	spawn.Comm, spawn.Image = "nginx", binary
	spawn.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: bootID, StartBootNS: startBootNS, EventBootNS: startBootNS + 1}
	spawn.Tags["kind"] = "proc_spawn"
	spawn.Tags["path"] = binary
	p.Handle(ctx, spawn) // seed the process-generation digest for network events
	makeEvent := func(i int) model.Event {
		e := model.NewEvent("ebpf.net", model.SeverityInfo)
		e.Time = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Millisecond)
		e.PID, e.UID, e.CGroupID = pid, 33, cgroupID
		e.Comm, e.Image = "nginx", binary
		e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: bootID, StartBootNS: startBootNS, EventBootNS: startBootNS + uint64(i) + 2}
		e.Tags["kind"] = "net_connect"
		e.Tags["direction"] = "outbound"
		e.Tags["dst_ip"] = "203.0.113.8"
		e.Tags["dst_port"] = "443"
		e.Tags["protocol"] = "tcp"
		e.Tags["sni"] = "static.example.test"
		return e
	}

	// Keep latency samples bounded even when `go test` scales b.N upward.
	const maxLatencySamples = 8192
	latencies := make([]int64, 0, maxLatencySamples)
	sampleEvery := (b.N + maxLatencySamples - 1) / maxLatencySamples
	if sampleEvery < 1 {
		sampleEvery = 1
	}
	var elapsed time.Duration
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		event := makeEvent(i)
		if i%sampleEvery == 0 && len(latencies) < maxLatencySamples {
			before := time.Now()
			p.Handle(ctx, event)
			latencies = append(latencies, time.Since(before).Nanoseconds())
		} else {
			p.Handle(ctx, event)
		}
	}
	elapsed = time.Since(start)
	b.StopTimer()
	if len(latencies) == 0 || elapsed <= 0 {
		b.Fatal("benchmark did not process events")
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	b.ReportMetric(float64(percentile(latencies, .50)), "p50-ns")
	b.ReportMetric(float64(percentile(latencies, .95)), "p95-ns")
	b.ReportMetric(float64(percentile(latencies, .99)), "p99-ns")
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "events/s")
	state := baseline.Status()
	b.ReportMetric(float64(state.MemoryBytes), "baseline-state-B")
	b.ReportMetric(float64(state.Limits.MaxBytes), "baseline-limit-B")
	b.ReportMetric(float64(len(latencies)), "latency-samples")
}

func percentile(values []int64, p float64) int64 {
	if len(values) == 0 || math.IsNaN(p) {
		return 0
	}
	if p < 0 {
		p = 0
	}
	if p > 1 {
		p = 1
	}
	i := int(math.Ceil(p*float64(len(values)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(values) {
		i = len(values) - 1
	}
	return values[i]
}

func TestBenchmarkPercentileDeterministicAndBounded(t *testing.T) {
	values := []int64{1, 2, 3, 4, 5}
	if got := percentile(values, .50); got != 3 {
		t.Fatalf("p50 = %d, want 3", got)
	}
	if got := percentile(values, .95); got != 5 {
		t.Fatalf("p95 = %d, want 5", got)
	}
	if got := percentile(values, -1); got != 1 {
		t.Fatalf("negative percentile = %d, want minimum", got)
	}
	if got := percentile(values, 2); got != 5 {
		t.Fatalf("percentile above one = %d, want maximum", got)
	}
	if got := percentile(nil, .95); got != 0 {
		t.Fatalf("empty percentile = %d, want zero", got)
	}
}
