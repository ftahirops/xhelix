# Authenticated runtime adapter protocol

Implementation status: 2026-11-16. Optional, disabled by default. This is an application telemetry channel with Go instrumentation and explicit Python, Node, and PHP SDKs; PHP support is a synchronous PHP 8.1+ adapter and does not automatically instrument PHP-FPM, frameworks, or database drivers. It is not a database firewall, secret broker or proof of uncompromised application code. No live configuration, key provisioning, service installation or deployment was performed.

## Identity and trust boundaries

Enable `workload_identity` first using the independent trust policy described in `WORKLOAD_IDENTITY_PROTOCOL.md`. An application process must already have a valid signed deployment binding matching its exact host PID, process birth, boot identity, cgroup reference, scope and generation. The binding requires prior kernel evidence. Runtime report acceptance revalidates registered intent and event freshness, and the pipeline revalidates again before analysis. The report does not independently measure the reporting process's current cgroup or the actual sensitive operation.

Runtime keys are separately provisioned. A root/daemon-owned regular policy file, not writable by group/world, grants each key an exact organization/tenant/application scope, allowed host UIDs, and fixed module/workflow combinations. A source cannot promote a baseline, release an incident, or invoke management through this transport. Signatures authenticate the reporting source and its claims; a compromised application holding that key can lie or omit operations. Module names, database principals/objects and secret identities remain adapter assertions. A shared process serving multiple tenant scopes needs further causal identity support; one session cannot switch process, signer or workload.

The dedicated Unix `SOCK_SEQPACKET` socket defaults to `/run/xhelix-runtime/events.sock`. Its mode is 0666 so separately authorized application UIDs can connect. Its containing directory belongs to the deployment trust boundary and should remain root-owned and unwritable by applications. The management socket remains separate. The server checks connection UID admission, then verifies the actual kernel `SCM_CREDENTIALS` PID/UID on every packet, rather than trusting the connector PID on an inherited socket. Each packet also needs the authorized signature and exact registered process reference. The SDK validates the daemon UID. Unexpected passed file descriptors are closed and the packet rejected.

## Optional configuration

Example only; do not enable before provisioning reviewed policies and identities:

```yaml
workload_identity:
  enabled: true
  trust_policy_path: /etc/xhelix/identity/trust-policy.json
runtime_adapter:
  enabled: true
  socket_path: /run/xhelix-runtime/events.sock
  trust_policy_path: /etc/xhelix/runtime/trust-policy.json
```

Runtime policy shape (replace the public-key placeholder with a base64 Ed25519 public key, and UID/scope with the reviewed local values):

```json
{
  "version": 1,
  "signers": {
    "orders-go": {
      "public_key": "BASE64_ED25519_PUBLIC_KEY",
      "uids": [1001],
      "scope": {"organization": "example", "tenant": "tenant-a", "application": "shop"},
      "allow_learning": false,
      "modules": [{
        "module": "orders",
        "require_http_completion": true,
        "workflows": ["GET /orders"],
        "databases": [{"system": "postgres", "database": "shop", "principal": "orders_reader", "object": "orders", "verb": "SELECT"}],
        "secrets": [{"id": "orders/db-reader", "purpose": "query", "provider": "broker"}]
      }]
    }
  }
}
```

`allow_learning` defaults false and remains an explicit source-admission decision. Even true requires the operator recording window, healthy applicable gates, authenticated context and clean evidence. Resource rules compare exact database system/name/principal/object/verb or secret ID/purpose/provider. They do not enforce row/byte limits; nonzero volume and statement-shape fields in policy rules are rejected. An unexpected resource still produces an observed event and the high-severity `runtime.module_sensitive_access` alert (detect/log by default), with learning excluded. This does not deny the operation.

## Framing, causality and replay

The server issues a random 128-bit connection challenge. Signed version-1 frames use the separate `xhelix.runtime.report.v1` domain and bind node, boot, workload scope, generation, host process reference, challenge, exact next sequence, boot-clock time, stage and execution context. Reports must be fresh within the registry's 30-second acceptance bound. The receiver supplies execution start wall time from its own accepted begin, never from a report field. A new connection has a new challenge; old frames and old execution handles cannot resume silently after reconnect. Unknown schema fields, malformed identities, sequence gaps, missing begins, changed modules/workflows and per-message PID mismatches fail acceptance.

Each request/job begins with a fresh 128-bit execution ID and its begin sequence. Execution keys also bind source/session/scope/process/context. Parallel requests in the same PID remain distinct. Request headers, raw URLs and PID-only coincidence do not establish causal identity. The typed internal authentication flags cannot be supplied through JSON. Runtime observations carry `adapter_reported` fidelity and no fabricated `KernelIdentity`; kernel events do not borrow the current request by PID.

Operation reports contain only explicit metadata. Optional 128-bit operation IDs pair attempts and terminal results within an execution. Pairing compares resource identity and optional statement-shape hash, ignoring returned volume/outcome. Missing IDs, unmatched/duplicate results, reused attempt IDs, changed identities, tracking overflow and end-with-pending-attempt exclude the entire execution from learning. They remain observable for analysis. Completed IDs are retained until end to prevent reuse. This demonstrates consistency of the adapter's reports, not independent proof that every actual operation was reported.

Exclusions are sticky at the receiver. Begin/operation/end events carry a typed stage. End additionally asserts success/error/canceled/unknown; missing or non-success completion excludes learning. The Go job/HTTP wrappers report failure on panic, jobs preserve returned errors, and canceled invocations report cancellation. HTTP status/writer completion classification is now implemented; see `HTTP_RUNTIME_COMPLETION.md`. Successful handler completion still does not establish business success or client receipt. The recorder requires a received learnable begin and clean end; it never promotes unfinished runtime executions on its ordinary idle flush or shutdown. An excluded/nonlearnable event discards earlier accumulated edges. Later operations/end cannot recreate that execution's recorder state without a new begin. Incomplete runtime records expire after ten minutes without a recorded event, with a known-loss count, rather than being treated as clean. This conservative retention can discard long-running work even while source heartbeats remain healthy.

## Hourly learning coverage

Hourly windows preserve raw reports for detection independently of their learning eligibility. Runtime windows now carry versioned `runtime_coverage` with pending/completed counts and a sticky rejection marker. Every contributing execution must have a received, admitted begin and a clean authenticated end before that window is eligible for initial/history learning, proposal support or rate-model updates. One completed execution cannot clear another execution's pending gate. Missing begins, interrupted recording, failed completion, incident/risk exclusion or aggregation loss prevent admission. Each report carries the daemon acceptance time of its authenticated begin; admission checks retained incident history across that entire interval. A restriction opened and signed-released between reports still excludes the spanning execution. This admission check also protects workflow recording when hourly aggregation is disabled; without persistent incident control, runtime learning fails closed. Markerless legacy runtime history is ineligible too.

Novelty and rate detection continue against existing expectations while an execution is incomplete. Runtime adapter counts use the application/module/tenant-scoped hourly detector; they do not train the older process-name/UID volume model. These records remain observations and statistical support, not operation permissions.

The aggregator tracks up to 4096 active executions and 32 window references per execution within its existing shared window/feature byte budget. It retains identifiers rather than raw report buffers. Expiry after ten minutes without aggregated events and shutdown abandon unfinished executions, and later operations/end cannot recreate their coverage. Known abandonment/capacity loss appears as `baseline:runtime-executions` telemetry loss and blocks online promotion through the existing evidence-health gate. These are conservative evidence gaps, not precise numbers of missing sensitive operations.

A queued or emitted hourly record is immutable with respect to later execution completion. If a request outlives its window's retention, that record remains ineligible; a later end cannot retrospectively upgrade already persisted partial evidence. This can reject otherwise benign long-running or high-concurrency periods. The source must still report honestly, and clean lifecycle reports do not prove complete instrumentation, successful business processing, native resource attribution or independent sensor coverage.

## Go instrumentation

`pkg/runtimecontext` provides `Reporter`, fixed-registration HTTP middleware, `RunJob`, `ObserveSecret`, `Query`, `Exec`, and prepared-statement wrappers. Construct a reporter with explicit signed workload/process identity, separate runtime key, expected daemon UID and socket path. The caller owns and closes the reporter. Configure a heartbeat interval or explicitly call `Ping` to maintain idle source health. HTTP/job helpers own and join their execution heartbeat goroutine.

Pass the returned `context.Context` explicitly through application functions. Prepared statements hold connection/object metadata, not a prior caller's request identity. Query/exec/secret wrappers generate paired operation IDs. Actual SQL, parameters, result values, response bodies and secret bytes are never report fields; SQL and arguments stay local to the database call. Statement shape, if provided, must be a SHA-256 string. Logical resource metadata must still be chosen to avoid encoding sensitive values.

Database result metadata now includes explicit `rows_known`, `bytes_known`, `rows_kind` (`consumed` or `affected`) and `result_state` (`unknown`, `partial`, `complete`). Known zero is distinct from an unsupported or unavailable count. Nonzero counts without known flags are rejected. Attempts cannot assert result measurements. Unknown counts are omitted from projected `db_rows`/`db_bytes` tags, with their known flags retained explicitly. Query/exec wrappers reset caller-supplied measurement fields at each operation; stale counts cannot carry into a reused prepared statement.

Query rows count rows advanced by the application, across the result sets it actually visits. Fully qualified query completion requires the application's explicit `NextResultSet()` iteration to reach false after draining every set. Calling it while the current set is not exhausted records a skipped/partial result. `Close()` closes the native rows without advancing/fetching another result set; early close or end-of-set without confirmed end-of-all-sets remains partial evidence, even if the last visited set was empty. A Scan error is retained in the terminal report. Close concurrent with iteration preserves native close behavior and conservatively marks the in-flight count unknown when it wins terminal reporting. At most one terminal report is emitted.

Exec reports the driver's affected-row count when available, including a genuine zero. Unsupported, negative or panicking optional count metadata remains unknown and does not change the application's returned execution result/error. Prepared operations take the current caller context and fresh measurement state. Bytes remain unmeasured in the Go wrappers. These counts are adapter-reported application consumption/affected rows, not native database audit, fetched/server-processed totals, or network bytes. Partial/unmeasured successful results and error results exclude the execution from learning while retaining observations. Scoped hourly database-volume analysis is now implemented; see `DATABASE_VOLUME_DETECTION.md`. Native attribution, byte measurement, near-real-time quantitative detection and calibration remain required. Instrumentation is synchronous with a default RPC timeout of two seconds covering queue admission, connection setup and acknowledgement; telemetry failures do not stop the underlying wrapped application operation. Any reporting failure invalidates the affected execution, so a caller cannot ignore missing telemetry and later submit a clean end. Successful end consumes the handle. Active cancellation interrupts socket waits; already accepted reports cannot be recalled. Failed/uncertain acknowledgments are not replayed automatically. Applications should monitor `Reporter.Errors()` and use a nonblocking error callback.

## Python, Node, and PHP clients

`sdk/python`, `sdk/node`, and `sdk/php` implement the same signed packet protocol with explicit execution handles. Python provides best-effort job/request context managers and secret observation; Node provides async operation helpers through a Linux N-API packet addon on a worker thread; PHP provides synchronous explicit operation helpers using `ext-sockets` and `ext-sodium`. Their interoperability tests cover canonical signatures and credential-bound PHP packet sessions. They require explicit trusted identity/key provisioning and do not automatically instrument every framework or database driver. Java remains absent. PHP's socket API does not expose a supported `FD_CLOEXEC` control. See [SDK architecture and interoperability evidence](RUNTIME_SDK_INTEROPERABILITY.md) for installation, lifecycle, local pipeline proof and qualification limits.

## Bounds, health and storage

- Frames: 64 KiB; root policy: 1 MiB and bounded signer/module/resource lists.
- Connections: 64 total and 8 per UID; active executions: 1024 per connection.
- Operation tracking: 128 IDs per execution and 1024 per connection, including completed IDs until end. Overflow excludes learning without hiding the event.
- Per-context receiver idle expiry: five minutes. SDK keepalive refreshes receiver state; keepalive itself is not an operation.
- Source health requires an authenticated live connection and report/heartbeat within 60 seconds for every configured signer. Queue overflow, abandoned contexts and known-source failures contribute conservative gap counters. These are not exact missing-operation counts.
- Recorder accumulation: 4096 chains, 256 edges per chain, 8 KiB per edge key/raw pair, and 16 MiB estimated retained payload/bookkeeping. Estimates are not a measured Go-heap limit. Incomplete runtime expiry, capacity loss and shutdown discards are counted. `recorder.window` includes recorder counters when enabled; these do not establish complete historical sensor coverage.

Runtime shapes retain organization, tenant, application, digest, generation, role, module, workflow, kind, adapter and fidelity in separate scope metadata. Scoped hashes prevent identical edge sets from merging across these boundaries. Shape counts and exemplars commit in one SQLite transaction; failed exemplar writes cannot inflate trusted counts. The legacy kernel-profile synthesizer explicitly rejects scoped runtime evidence rather than converting it into broader kernel permissions. A semantic runtime contract exporter is still needed.

## Remaining acceptance work

Complete framework/business completion semantics and HTTP coverage qualification, near-real-time and calibrated quantitative volume analysis, native byte measurements, database audit/proxy and secret-broker enforcement, causal cross-process/queue propagation, Java adapters, complete Python/Node/PHP framework integration, and independent evidence of instrumentation coverage remain open. Hourly lifecycle admission now has local regression coverage; operational coverage, long-running workload behavior and sustained-load qualification remain open. Source compromise, lost reports and silent instrumentation omission remain explicit trust risks.

Packaging source includes the dedicated runtime directory and AppArmor Unix packet permissions. This does not prove installed-system policy compatibility. Supported-kernel attachment/effects, other LSM policies, sustained memory/latency overhead, failure qualification and independent adversarial evaluation remain required. No production-readiness or complete-maturity claim follows from local race tests.
