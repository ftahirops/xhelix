# Tetragon Adoption Development Specification

Status: **designed; implementation started**  
Date: 2026-11-24  
Scope: Linux xhelix agent; preserve CGO-free static builds, local-first operation, existing event schema, and explicit capability degradation.

## Objective

Adopt the most valuable Tetragon engineering patterns while retaining xhelix's application contracts, multi-event detection, response workflow, and signed forensic chain. The work is limited to the ten queued items in `TETRAGON_ADOPTION_BACKLOG.csv`. The queue supplements, and does not replace, the authoritative enterprise backlog.

## Design invariants

1. Never report a hook, policy, or enforcement path as active unless load/attach succeeded and that state is observable by the operator.
2. Missing kernel features, symbols, BTF, permissions, runtime APIs, or policy dependencies must be reported as partial/unavailable with a reason; no silent coverage downgrade.
3. Enforcement remains opt-in and staged. A monitor-mode policy cannot perform enforcement actions.
4. Kernel-side filters must be bounded and must not add unbounded maps, event volume, or per-event userspace work.
5. Kubernetes integration remains optional. Standalone Linux behavior must not gain a Kubernetes dependency.
6. New policy configuration must be versioned, validated before activation, atomically replaceable, and rollback-safe.
7. Preserve `CGO_ENABLED=0`; BPF C compilation remains a separately declared build step.

## Work item specifications

### TET-01 — eBPF artifact and loader qualification (P0)

**Scope:** Reconcile build, package, install, and runtime object paths. Validate required map/program ABI before activation, expose object identity and per-program load/attach outcomes, and fail startup when required telemetry has no viable source. Optional probes may degrade only with an explicit coverage reason.  
**Acceptance:** Fresh object build and package install use the same ABI; absent/stale/malformed objects produce actionable errors; required-vs-optional hook behavior is deterministic; loader health identifies attached/skipped hooks and loss counters. **Status: complete.** Required map/program ABI validation, missing object/actionable-error checks, per-program outcomes, and loss counters are implemented. A fresh full Debian package was extracted and its four BPF objects matched `make ebpf` outputs byte for byte; fresh object ABI tests passed. Broader kernel compatibility remains TET-09.  
**Existing trace:** `E3`, `J5`; sensor implementation in `sensors/ebpf`.

### TET-02 — Synchronous BPF-LSM enforcement qualification (P0)

**Scope:** Qualify exec and socket-connect denial as independent hooks. Expose loaded/attached state separately; report an unavailable hook accurately; preserve observe/load-only/enforce modes and rollback. Extend destination denial to IPv6 under TET-05.  
**Acceptance:** On disposable BPF-LSM-enabled kernels, denied exec is refused before execution and allowed exec succeeds; disabled LSM and attach failure report unavailable; socket hook failure never claims socket enforcement; close/restart removes links cleanly.  
**Existing trace:** `E3`, `E4`; implementation in `pkg/bpflsm` and `sensors/ebpf/progs/bpflsm.bpf.c`.

### TET-03 — Workload-scoped policy selectors (P1)

**Scope:** Add selectors for process identity, cgroup/container identity, namespace, executable identity, and optional Kubernetes labels through a provider interface. Compile selectors to bounded kernel filters where supported; retain a userspace fallback only for observational policy.  
**Acceptance:** Selector semantics are documented; policy cannot accidentally widen on missing identity; pod/cgroup churn updates scope; tests cover include/exclude combinations and unsupported identity reporting. A bounded exact-match selector package is wired into signed egress policies (schema 3). It covers PID, cgroup ID, observed PID namespace, executable path/SHA256, container ID, authenticated organization/tenant/application/role, and optional Kubernetes namespace/pod/labels through an injected trusted provider. Missing identities fail closed with an explicit unsupported/mismatch reason; scope uses current event identity so cgroup churn cannot preserve stale matches. Kernel filter compilation and production Kubernetes provider wiring remain outstanding.  
**Existing trace:** `J4`; keep Kubernetes adapter optional.

### TET-04 — Configurable kernel and user-space hook families (P1)

**Scope:** Add a versioned hook registry for tracepoints, fentry/fexit, uprobes, and USDT, with hook-specific argument decoding and capability negotiation. Start with tracepoints/fentry and a bounded allowlisted uprobe target model.  
**Acceptance:** Hook validation rejects unknown symbols/types and unsafe argument layouts; attach failures are reported individually; kernel/version fallback is explicit; untrusted policy cannot request arbitrary unbounded collection. `pkg/tracepolicy` provides a versioned finite symbol/argument registry, canonical symlink-resolved regular-file target-root checks, maximum hook count, and event budgets. Validated packs now persist atomically, load at restart, require Ed25519 promotion for enforce mode, and expose per-hook honest runtime status through API/CLI. Attachment-time file identity checks, actual generic backend attachment, and kernel capability fallback remain outstanding.
**Existing trace:** Extends `TET-01`; no existing general tracing-policy API is assumed.

### TET-05 — Complete process-linked socket lifecycle (P1)

**Scope:** Complete IPv4/IPv6 synchronous destination deny and add socket lifecycle events with sent/received byte counters, process/cgroup attribution, and explicit counter uncertainty.  
**Acceptance:** IPv4 and IPv6 deny behavior is independently reported; connect/send/receive/close lifecycle is correlated; counter loss/reset is visible; namespace and NAT cases have declared attribution limits.  
**Existing trace:** `E4`, `A3`; use bounded flow state and existing telemetry-health accounting.

### TET-06 — Runtime policy lifecycle and mode API (P1)

**Scope:** Add list/validate/load/enable/disable/set-mode operations for policy bundles. Support monitor-only and enforceable policy modes, persistent desired state, and atomic replacement with rollback.  
**Acceptance:** Invalid policies never partially activate; monitor-only policies reject enforcement mode; runtime status includes generation and last error; restart restores only verified policy state; CLI/API authorization follows existing controls. Existing signed egress policy storage verifies before activation and uses atomic persistence. Runtime status/API and `xhelixctl egress policy status` expose generation, verified/invalid inventory, desired mode, and explicitly report `decision_only` rather than inferring enforcement. Generic trace-policy list/install/enable/disable/mode/delete/reload lifecycle is now persistent and atomic, with `xhelixctl trace-policy` commands; mode promotion requires a valid Ed25519 operator signature. Effective hook activation and rollback still require the generic attachment backend.
**Existing trace:** Integrate with existing policy, web API, and CLI paths; avoid a parallel policy store.

### TET-07 — Prometheus-compatible health and event metrics (P2)

**Scope:** Export agent health, hook coverage, event counts, queue pressure, loss counters, enforcement outcomes, and policy state without high-cardinality labels.  
**Acceptance:** Metrics are opt-in/configurable, bound to a loopback listener, stable-name documented, and do not expose paths, argv, secrets, or tenant identifiers; scrape failure does not block detection. The endpoint now exports fixed-label delivered/lost event counters, degraded state, queue depth/capacity, aggregate hook coverage, BPF-LSM exec/socket attached state and kernel allow/deny outcomes, and verified/invalid/effective egress policy counts. Bind failure is captured in telemetry health and detection continues. Metric semantics are documented in `docs/TETRAGON_ADOPTION_METRICS.md`. Remaining: listener failure after a successful bind and end-to-end scrape lifecycle qualification.
**Existing trace:** `J5`; reuse telemetry-health sources.

### TET-08 — Operator-visible policy and hook status (P2)

**Scope:** Provide a unified view of desired, validated, loaded, attached, observing, enforcing, degraded, and failed state per policy/hook.  
**Acceptance:** CLI and API agree; stale status is marked; each failure has a reason; unsupported hooks are distinguishable from missing policies; status never infers enforcement from configuration alone.
**Existing trace:** `TET-01`, `TET-06`; reuse capability/coverage contracts.

### TET-09 — Compatibility and failure-behavior matrix (P2)

**Scope:** Publish supported kernel, architecture, BTF, LSM, cgroup, runtime, and privilege combinations, including graceful degradation and enforcement limits.  
**Acceptance:** Each declared row maps to a reproducible qualification fixture; unsupported combinations are explicit; deployment documentation explains recovery and rollback.
**Existing trace:** `J1`, `J5`.

### TET-10 — Curated policy library (P2)

**Scope:** Provide small policy packs for process execution, sensitive file access, capabilities, module/BPF changes, network activity, and privilege escalation. Policies use the same validator, status model, and mode controls as user policies.  
**Acceptance:** Each pack has a use case, required hooks, known limits, benign controls, and monitor-first defaults; enforcement policies require explicit operator promotion. Six validated embedded monitor packs now cover the requested categories, install through the same persistent trace-policy store and status model as custom policies, and require an Ed25519 operator signature for promotion. Actual hook activation remains open with the generic attachment backend.
**Existing trace:** `TET-03`, `TET-04`, `TET-06`.

## Sequencing

1. TET-01 and TET-02 establish truthful loader and enforcement status.
2. TET-03, TET-04, TET-05, and TET-06 build scoped collection and safe policy control.
3. TET-07 through TET-10 add operator visibility, compatibility evidence, and reusable policies.

TET-05 can proceed in parallel conceptually, but its IPv6 deny work must not be represented as complete until kernel and userspace map layouts match and the disposable-kernel acceptance passes.

## Implementation started

The first code slice is TET-02: expose BPF-LSM exec and socket-connect loaded/attached status independently, validate the exec-deny program/map ABI, and validate IPv4/IPv6 destination-map key sizes before collection creation. This addresses a current reporting gap where the socket-connect hook is optional but the final enforcement log named both hooks even if socket attachment failed. TET-05 has also started: the LSM socket hook has an IPv6 destination map, TCP/UDP byte events use successful kretprobe return sizes and carry protocol identity, and TCP close events now transition matching connection rows to closed. Successful positive returns below 64 bytes are now emitted. Byte totals remain lower bounds when bounded ring-buffer admission drops events; the admission-loss counter is exposed. A new isolated KVM fixture now verifies load-only status, allowed and denied exec, allowed and denied IPv4/IPv6 connects, disabled-LSM refusal, and link-close rollback on the actual fresh LSM ELF. UDP teardown is now observed through an optional `udp_destroy_sock` kprobe, and successful byte returns below 64 bytes are emitted. Runtime attach-failure injection, UDP close symbol coverage, and connection lifecycle/byte-loss qualification remain outstanding. TET-01 has started with pre-load validation of required process lifecycle sections and ring-buffer/loss-accounting map ABI; per-program attachment outcomes are exposed through sensor health. TET-08 has started by adding sensor and BPF-LSM hook outcomes to the telemetry-health API. Policy inventory status exposes desired mode, signature-validated state, and explicit non-enforcing decision-only state through API/CLI; generic trace-policy desired/effective state remains outstanding. Hook outcomes are also rendered by `xhelixctl telemetry health`.
