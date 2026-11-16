# Behavior engine evaluation harness

This directory contains an offline replay harness for measuring a detector on
an explicitly labeled trace. The included traces and detector are synthetic
fixtures used to validate the harness. **Their scores are not evidence of
xhelix efficacy, production precision/recall, or real-world security.** L07
remains open until real workload traces, independently verified outcomes,
sustained-load measurements, and comparative evaluation are supplied.

## What it measures

`Evaluate` runs a detector through a strict two-window workflow:

1. Split samples at an explicit time cutoff.
2. In `temporal` mode, train on earlier observations and test on later ones.
   Malicious, ambiguous, and unsupported training samples are withheld.
3. In `holdout_app` mode, every app/tenant/role present in the test period is
   removed from training across all versions. This measures generalization to
   unseen app lineages, not only a later window of the same workload.
4. Replay the test window in stable event-time order. The detector receives
   observations without labels, incident IDs, or evaluator event IDs.
5. Score supported observations as TP/FP/FN/TN. Unsupported and ambiguous
   observations and threats are reported separately and do not silently
   increase recall.
6. Compute per-app-day false alert rate from supplied exposure intervals.
   Overlapping intervals for an app are merged; missing or unrelated app
   exposure is rejected. The harness never estimates uptime from event density.

The report includes event-level precision/recall, incident-level detection
latency from the first supported malicious event, undetected incident count,
detector-call time, replay wall time, mean time per scored event, throughput,
and unsupported/ambiguous counts. Precision and recall also include nominal
95% Wilson intervals and explicit numerator/denominator support in the
confusion matrix. These are event-level intervals: correlated events within a
workload violate the independent-trial assumption, so they are not confidence
claims about future workloads. For that, repeat across independently held-out
workloads and compute cluster-level bounds. Event-time detection latency is
separate from wall-clock processing overhead.

`ReadJSONL` rejects unknown fields, duplicate IDs, invalid labels/evidence,
missing subject dimensions, oversized records, and oversized traces. Input
limits are defined in `bench.go`.

## JSONL format

One sample per line; `at` must be an RFC3339 timestamp with an offset. Malicious
samples require an incident identifier. Evidence is one of `supported`,
`unsupported`, or `ambiguous`.

```json
{"event_id":"evt-1","at":"2026-01-01T00:00:00Z","org":"example","tenant":"shop","app":"web","version":"sha256:...","role":"frontend","label":"normal","evidence":"supported","feature":"connect:api.example:443"}
```

Labels and incident IDs are evaluator metadata and are not passed to the
detector interface. Keep them outside feature strings as well. Use stable
workload/app/version identities from trusted evidence; do not infer them from
PID or process name.

## Go API

An engine adapter implements:

```go
type Detector interface {
    Train([]Observation) error
    Detect(Observation) (bool, error)
}
```

Then call `ReadJSONL`, define an explicit `Split` and test `Exposure` intervals,
and call `Evaluate(samples, split, exposure, detector)`. A detector adapter
must create isolated training state for each evaluation run and must not read
the evaluator's `Sample.Label`, `Sample.Incident`, or `Sample.EventID`.

`NewXhelixScorerDetector` adapts the production `pkg/baseline.Scorer` set-diff
engine. Features use `peer=`, `child=`, `file_write=`, or `syscall=` class/value
syntax. Training features are collected into workload-scoped windows, and the
test replay applies xhelix's configured two-window hysteresis. Each test sample
must represent one complete hourly workload window; the adapter rejects two
observations for the same workload/hour instead of counting them as separate
hysteresis steps. Close it after evaluation to remove its private evidence
directory. Training is capped at 4,096 workload profiles and 4,096 features per
feature class in each profile:

```go
detector, err := behaviorbench.NewXhelixScorerDetector()
if err != nil { return err }
defer detector.Close()
report, err := behaviorbench.Evaluate(samples, split, exposure, detector)
```

This adapter uses the scorer's unauthenticated subject mode because the
benchmark observation schema has no signed workload proof. It evaluates the
set-diff detector, not authenticated production attribution, the complete
pipeline, kernel enforcement, or the full event aggregation path.

## Running the harness checks

```sh
go test -race -count=1 ./tests/behaviorbench
go test -run '^$' -bench BenchmarkEvaluateSyntheticTrace ./tests/behaviorbench
go test -run '^$' -bench BenchmarkXhelixScorerDetectKnownPeer -benchmem ./tests/behaviorbench
go test -run '^$' -bench '^BenchmarkPipelineNetConnect$' -benchmem -benchtime=3s ./pkg/pipeline
go test -v -count=1 ./pkg/ml -run '^TestHeldOutVolumeComparisonProductionMLAgainstFixedThreshold$'
```

`BenchmarkPipelineNetConnect` drives a synthetic nginx process and outbound
connection through the real `pkg/pipeline.Pipeline.Handle` path. It includes
process-generation executable digest binding, egress-policy lookup, baseline
observation admission, and CEL rule evaluation. It reports Go's `ns/op`,
`B/op`, and `allocs/op`, plus event throughput, latency percentiles, and the
baseline manager's admitted-state bytes versus its configured cap. Latency
sampling is deterministic, spread across the run, and capped at 8,192 samples.
Baseline-state bytes are conservative admission accounting, **not** process
heap or total resident memory. These in-process measurements omit kernel
collection, production sensors, durable alert/event sinks, authenticated
signed-workload registry lookup, database/secret operations, and actual kernel
enforcement. Do not treat one host/run as a release budget or efficacy claim.
Repeat on supported hardware and workloads with the complete daemon, and report
variance and false-block outcomes before using values as acceptance thresholds.

The last test runs a paired comparative replay: the production statistical
event-volume detector, through its `Observe` API and a deterministic test-only
clock, is compared with a fixed volume threshold on identical train/test
windows. `SyntheticVolumeFixture` uses a constant neutral feature and separate
scenario labels for eight stable training hours, one benign surge, and two
malicious volume increases. The test logs JSON metrics for reproducibility.
This validates the harness and exposes a sensitivity/false-alert tradeoff;
the synthetic labels and one-app trace do not establish detection quality.
The comparison uses strict temporal separation. `HoldoutApp` is separately
tested to exclude the tested app across every version and role; the current
statistical detector cannot learn a per-app profile from another held-out app,
so this comparison does not pretend to measure its cross-app generalization.
`processing_time` and throughput are adapter-call measurements on the synthetic
representation; candidates can perform different work per weighted record, so
these values are not a fair detector-vs-detector capacity comparison. They are
included to exercise measurement plumbing only. Real capacity comparisons need
the same raw event stream and production pipeline on stated hardware.

The benchmark only measures this in-process synthetic fixture on the machine
running it. It excludes sensors, sockets, signature verification, storage,
kernel enforcement, database adapters, production concurrency, and realistic
workload behavior. Do not use its numbers as an overhead budget or a detector
quality claim. `BenchmarkXhelixScorerDetectKnownPeer` does call the real
`pkg/baseline.Scorer`, but measures only a known-peer set-diff score in one
process; its memory and timing are not daemon or sensor overhead.

## What is still needed for L07

- A complete, independently labeled nginx → PHP-FPM → database workload plus
  background jobs, deploys, migrations, failover, and maintenance traces.
- First unauthorized egress, shared-address C2, cross-tenant secret access,
  and database extraction scenarios, including existing connections and slow
  multi-request extraction.
- Independent verification of whether a prohibited effect occurred or was
  prevented; detector alerts alone are not ground truth for enforcement.
- Held-out temporal windows and held-out app/version lineages with contamination
  and telemetry-loss accounting.
- Sustained-load latency/RSS/CPU/IO measurements and repeated runs with stated
  hardware, kernel, workload, and observation fidelity.
- Side-by-side comparisons against configured alternatives on identical
  traces, with the same labels, exclusions, policy scope, and enforcement
  evidence.
- Repeated independent held-out applications and versions are needed before
  reporting cluster-aware confidence bounds. One synthetic app and four
  labeled test windows provide no production-level uncertainty estimate.
