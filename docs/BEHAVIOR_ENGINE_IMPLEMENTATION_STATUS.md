# Behavior engine implementation status

Updated: 2026-11-17

## Baseline correctness milestone

Implemented in the working tree:

- Autobaseline restores observations and SHA history after restart during learning, without recounting persisted observations.
- Pending counters survive failed statements and commits; failed SQLite commits are rolled back on the owned connection before reuse.
- Detect mode is published only after durable seal persistence succeeds.
- Network suppression uses versioned exact IP/protocol/port or Unix socket keys. Legacy port-only rows cannot match the new projection. Missing endpoints and generic TLS presence do not become suppressible behavior.
- Whitespace-only image identities no longer panic.
- The hourly scorer does not admit repeated deviations automatically. Warmed live profiles and explicit in-memory admissions survive maintenance rebuilds.
- Historical seeding uses initial warmup windows rather than the entire historical union. A streaming metadata pass establishes the earliest observation before seeding, including out-of-order records. Corrupt history fails the rebuild and preserves previous state.
- Empty candidate windows reset hysteresis.
- The statistical detector uses completed hourly event counts instead of constant per-event values. Histories and profile counts are bounded; concurrent observation/scoring is synchronized.

Compatibility: exact network keys intentionally reduce baseline suppression for existing profiles. Operators may see additional alerts for destinations not learned under the new representation. No host configuration or running service was changed.

## Validation

- `go test -race ./pkg/ml ./pkg/autobaseline ./pkg/baseline`: passed.
- `go test ./pkg/pipeline ./cmd/xhelix`: passed.
- `go vet ./pkg/autobaseline ./pkg/baseline ./pkg/ml`: passed.
- `go vet ./...`: passed.
- `go test -race -count=1 ./...`: passed; changed baseline packages were checked again after the final streaming-load adjustment.
- `CGO_ENABLED=0 go build` for daemon and operator CLI: passed; daemon output confirmed statically linked.
- `git diff --check`: passed.

Regression scenarios cover failed commit/retry, unsealed restart and hit counts, failed durable seal, destination changes on the same port, repeated deviations, explicit admission, empty-window hysteresis, corrupt-history rebuild, event volume spikes, bounded history and concurrent access.

## Remaining maturity work

This milestone does not establish complete maturity or production certification.

1. Persist approved hourly envelopes and explicit admission decisions independently of rolling observation retention. Initial history seeding after process restart still depends on available files; retention can move the effective learning window. In-memory admission alone is not a durable approval workflow.
2. Replace initial time-only learning and automatic sealing with explicit evidence quality, coverage and review gates. Current initial observation remains susceptible to poisoning.
3. Tie behavioral profiles to application/tenant/version and trustworthy request/job identity. Executable/comm scope remains coarse.
4. Bound active-baseline feature cardinality. Historical files are streamed; per-binary feature unions still require explicit limits.
5. Ensure broad baseline-known suppression cannot override a more specific dangerous signal. Network key precision alone does not establish correct suppression across all detectors.
6. Wire real IOC rejection and reliable executable hashes on all relevant events.
7. Add bounded, contamination-aware statistical adaptation, calibrated thresholds and persistence. Hourly volume detection is a supporting signal, not permission or full behavioral semantics.
8. Prove synthesis -> review -> seal -> activate -> effect verification and rollback end to end.
9. Complete supported enforcement capability/readiness reporting; implement or explicitly exclude unimplemented backends.
10. Add semantic database/secret adapters and verify existing-connection extraction, concurrent worker attribution, and custom secret scopes.
11. Integrate XGenStack through a versioned authenticated protocol with one enforcement owner per surface and durable incident restrictions respected by recovery/deployment.
12. Complete kernel/distro testing, fault injection, performance budgets and independent adversarial assessment on disposable hosts.

No tests of live kernel enforcement or real application attacks were performed in this milestone. No deployment, quarantine or remediation was performed.

## Approved-envelope persistence component

Implemented after clarification that the requested goal is architectural implementation, not deployment:

- Explicit `Scorer.SealApproved(actor, reason)` writes a reviewed envelope to `approved-profile.json`, separate from observation JSONL retention.
- Atomic replacement, file/directory sync, restrictive permissions, schema/revision metadata and a content hash protect persistence against incomplete writes and accidental corruption.
- Startup/rebuild prioritizes an existing approved envelope. Invalid approval state reports an error and blocks automatic learning rather than falling back to history.
- Sealed profiles do not resume warmup; unknown binaries produce deviations rather than being learned.
- Legacy `MarkBenign` rejects sealed changes with an error. Reviewed replacement/permission-diff workflows still need implementation.
- Regression tests exercise restart after retention, corruption, failed writes and rejection of legacy mutation.

This is a persistence component, not the completed approval control plane. Operator CLI/API wiring, authenticated reviewer authorization, signed profiles, candidate diffs, coverage/health gates and explicit replacement remain open. The JSON content hash is not an authentication mechanism. No deployment or service changes were made; the deployment goal remains paused.

## Reviewed and signed approval control path

Implemented:

- Root-only daemon methods `behavior.review` and `behavior.seal`, plus `xhelixctl behavior review/seal`.
- Detached candidate snapshots with stable review hashes, warmup/readiness blockers and explicit workflow attestations. Workflow names are operator assertions, not automatic proof of complete coverage.
- Candidate comparison and commit share the scorer lock; stale reviews fail rather than approving changed contents.
- Ed25519 authorization binds the exact candidate, target machine identity, signer, rationale, workflow attestation and a maximum 15-minute validity interval. The CLI uses 5 minutes. Private keys never go to the daemon.
- The daemon requires signatures and loads public keys from `/etc/xhelix/behavior/trusted-keys.d/*.pub`; absence of trusted keys or target identity blocks promotion.
- Persisted signatures are checked against the approval timestamp, allowing a correctly approved profile to remain valid after the short-lived authorization expires.
- Profile content and attestation must match the signed approval. An ordinary recomputed content hash cannot authorize modified permissions.
- Missing approval files after a live seal, conflicting same-revision updates and observed revision rollback fail closed. Cross-restart rollback resistance still requires an independently protected monotonic revision anchor.
- Live sealing checks sensor startup/health, attached kernel-source coverage and cumulative recorded loss. These are conservative gates over available counters, not proof that every application operation was observable. Startup-to-review counters do not yet implement clean recording-window reset semantics.
- Approval emits an operational audit event. This does not yet provide a transactionally coupled, remotely anchored audit receipt.

Validation: race tests for `pkg/baseline`, `cmd/xhelix`, and `cmd/xhelixctl` passed; targeted vet passed. Tests cover changed/expired/wrong-target/untrusted authorizations, replayed revisions, signed-content tampering, trust-key aliasing, missing approvals, stale reviews, missing workflow attestation, unavailable health gates, and a CLI-signed local-socket request.

Operational usage (documented only; not executed against a running daemon):

1. Generate and protect an operator Ed25519 keypair outside the daemon's trust boundary. Existing `xhelixctl brp keygen` creates the supported base64 key format; use an operator-owned output directory.
2. Provision only the public key as `<signer>.pub` in the behavior trust directory through an authorized configuration process.
3. Run `xhelixctl behavior review` and inspect the complete candidate and blockers.
4. After exercising and reviewing the relevant workflows, run `xhelixctl behavior seal --review-hash HASH --reason REASON --workflow startup,request --key PRIVATE_KEY --signer SIGNER`.

Still required: explicit proposed permission differences and reviewed replacement/rejection; application/version/request-specific profiles; recording-window health/coverage evidence; persistent revision floor; atomic audit receipt; kernel effect verification; XGenStack protocol and incident restrictions. The active goal covers these remaining requirements. Deployment and service mutation remain excluded.

## Versioned changes, subjects, and evidence integrity

Implemented:

- `behavior review --changes FILE` builds a detached candidate from explicit allow/remove changes. `behavior seal --changes FILE ...` signs the same diff and resulting candidate hash. Review does not mutate the active envelope; failed persistence restores the previous active state. Unknown profiles, invalid operations/classes and duplicate/conflicting entries are rejected. New workload admission and persistent rejection decisions remain separate open work.
- `Subject` separates application, tenant, supplied workload version, phase, workflow class and identity source. Empty fields mean unknown, never wildcard. Scorer and rate identities use the full subject plus executable; alert text keeps the executable readable and attaches subject evidence separately.
- Application identity and initial workflow stamping run before rule evaluation. Aggregation/recorder admission and persistence run after final enrichment so stored events retain application, secret and BRP context. Known suspicious verdicts exclude recorder learning.
- Exact peer keys retain separate destinations within a network prefix, IPv6, loopback database peers and Unix sockets. Fleet CIDR cohorts stay separate, and uploads exclude newly added precise peers and local subject context.
- Parent-child application ownership is not invented from child context: scoped parent summaries require matching parent application evidence. Existing parent attribution is therefore intentionally incomplete until a trustworthy parent-app join is wired.
- Request ID presence alone no longer establishes precise fidelity. Verified request binding is separate, and ambiguous causal roots cannot become learnable.
- Delayed forensic signing snapshots tags, ancestry/argv and raw JSON. Mutating caller-owned data after admission cannot alter a buffered batch; large JSON integers are preserved without float conversion.
- Repeated anomalous volume buckets no longer update expected-volume models in the hourly rate detector or supporting statistical detector.
- Baseline suppression/downgrading requires explicit `baseline_gate.eligible_rules`. The built-in hard-alert floor is always retained and custom always-fire entries extend it. This intentionally changes old broad noise-suppression behavior.
- Aggregation bounds active+queued windows, feature cardinality, key sizes and conservative memory admission accounting. Overflow produces incomplete-evidence markers/counters and prevents approval; incomplete summaries do not train the scorer. Memory accounting is an admission estimate, not total Go heap measurement.
- Aggregation event/feature losses join the daemon telemetry health counters. Live review reports health blockers as well as candidate blockers.

Validation: full `go test -race -count=1 ./...` and `go vet ./...` passed after the main changes; changed daemon/gate/pipeline packages passed again after telemetry wiring. Additional scenarios cover signed allow/remove revisions, failed-write rollback, app/release separation across restart, same-prefix/local peers, attribution-before-aggregation, active+queued window limits, budget release, repeated attack-volume contamination, caller mutation of signing buffers, and suppression safety floors.

Remaining guarantees are not implied by these tests: supplied subject tags are not hardware-attested deployment identity; request/module adapters and generation-safe identity joins remain incomplete; the hourly envelope is a supporting detector, not a kernel permission grant; imported legacy data and initial observation still require review; persistent independently protected revision floors, complete workload coverage, semantic DB extraction detection and real enforcement-effect qualification remain open.


## Truthful response execution and suppression safety

Implemented backend error propagation and distinct success/failure/deferred results. An absent backend no longer produces `Ran`; failed snapshots block process kill on both legacy and planner paths. The executor validates plan structure and rule provenance, rejects canceled/expired plans, and rechecks cancellation, expiry and panic between effects. Result callbacks receive the final result once per accepted dispatch, including preflight/gate rejection.

The planner executor now applies monitor and observation gates. Familiarity gating requires explicit response eligibility and preserves the built-in hard-rule floor and every class-1 invariant. The same class-1 floor is used by the daemon alert gate. Cgroup isolation is explicitly unavailable rather than mapped to suspension of one PID. Runtime readiness reports a distinct workload-isolation backend flag, default false.

Removed the planner's pre-execution containment transition. Requested tier and backend success are logged as intent and unverified execution; they do not prove achieved containment. No new process/network action was run against the host. These changes intentionally do not implement durable incident locks or independently verified enforcement effects.

Validation: `go test -race -count=1 ./pkg/baselinegate ./pkg/response ./pkg/runtime ./pkg/daemon/wire ./cmd/xhelix` passed. Regressions cover absent/erroring backends, failed evidence preventing kill, cancellation between actions, expiry, invalid plans, mismatched rule provenance, monitor/observation gates, explicit familiarity eligibility, hard-invariant preservation, unavailable cgroup isolation and no fabricated containment-state transition. See `RESPONSE_DUAL_PATH.md` for current capability limits and remaining cutover work.


## Durable incident exclusions and reviewed recovery

Implemented `learning-incidents.json` beside the hourly baseline store. Restrictions have explicit host or application/tenant scope, stable incident IDs, rationale, actor and evidence references. Application scope intentionally spans versions and PIDs. Unattributed evidence, or matching applications with missing tenant evidence, cannot demonstrate that they are outside a restriction. A known different tenant remains distinct. Opening a restriction discards affected unapproved hourly training; approved envelopes remain available for detection.

The store retains released exclusion intervals, uses bounded records/bytes, a corruption-detection hash, atomic temporary-file replacement and file/directory synchronization. Linux file locks serialize mutations and a writer reloads the latest revision before updating, preventing stale cached writers from discarding another restriction. Failed or ambiguous writes and corrupt state block learning and promotion. This is local persistence under the daemon's filesystem trust boundary, not remote anti-rollback protection or protection against a privileged storage/signer compromise. The supported online owner remains one daemon; cached readers are not a distributed cache-coherence protocol.

Release requires an Ed25519 signature in the separate `xhelix.behavior.incident-release.v1` domain. It binds incident ID, exact global incident revision, target, signer, reason and at most 15 minutes of validity. CLI grants last five minutes. Stale/replayed/tampered/wrong-target releases fail. Releasing one incident does not clear another. Approval candidate hashes include the incident revision, so an authorization reviewed before an incident cannot silently be replayed after its release. Approved profiles also checkpoint the incident revision; detected older/missing incident history fails closed. This checkpoint does not detect every rollback before the next signed approval and is not an independent monotonic anchor.

Root-only API methods: `behavior.incidents`, `behavior.incident.open`, `behavior.incident.release`. The caller cannot supply the local actor. CLI commands: `xhelixctl behavior incident list`, `open`, `release`. The release command requires an explicitly inspected `--review-revision` and keeps the private key local. This is implemented without provisioning keys or touching running services.

Incident admission remains available when hourly scoring is disabled but baseline recording is enabled. The pipeline marks excluded observations and blocks workflow recorder admission. Hourly windows retain observed features with `learning_excluded`; these windows are excluded from initial/history training, and released incident hours remain excluded across rebuilds. Legacy image-baseline observation now receives final risk context, and its sealing path consults the incident gate. Familiarity tagging is withheld when admission is blocked. Volume models exclude risk/incident windows from expectations; rate scoring continues against existing expectations through `ScoreOnly`. No PID signal, network rule or deployment action was run by this implementation work.

Validation evidence is recorded below after the final checks finish. Remaining work includes automatic detector-to-incident admission with measured false-positive handling, retrospective workflow-accumulator invalidation, clean-window recovery coverage, independently protected revision anchors, durable action/effect receipts, enforcement-resource ownership and XGenStack guardian/deployment/recovery locks. These learning restrictions do not prove network, credential, database or deployment containment.

Operational examples (documentation only, not executed against a daemon):

```sh
xhelixctl behavior incident list
xhelixctl behavior incident open --scope application --application APP --tenant TENANT --reason 'confirmed incident' --evidence-id ALERT_ID
xhelixctl behavior incident release --incident-id ID --review-revision REVISION --key /operator/private.key --signer REVIEWER --reason 'reviewed recovery'
```

After a persistence error, admission remains blocked in that process. Diagnose storage and restart through the normal authorized operational process; do not treat an API error or wall-clock expiry as a release. Restrictions never auto-expire. Historical exclusion intervals remain retained; capacity exhaustion freezes learning pending an audited archive/migration mechanism rather than silently discarding old exclusions.


Incident milestone verification: full `go test -race -count=1 ./...` and `go vet ./...` passed. The final changed baseline/pipeline packages passed race tests again. CGO-disabled daemon and operator CLI builds passed; `file` reports both ELF binaries statically linked. Incident command help was verified without contacting a daemon. Regressions cover restart/version/tenant uncertainty, signed release and replay, independent simultaneous restrictions, stale-writer lost updates, persistence failure/corruption, checkpointed history deletion, retained historical exclusions, approval-hash invalidation, continued novel-peer/rate detection during freeze, legacy seal gating, and below-threshold incident exclusion from statistical history. These are local code tests and build checks, not live kernel-effect, supported-kernel qualification, sustained-load, or independent adversarial certification.


## Immutable proposals, rejection and selected workload admission

Added a durable proposal journal (`behavior-proposals.json`) separate from observations, statistical expectations and the signed active envelope. Root-only `behavior.proposal.create` constructs a proposal for one subject-qualified profile from an explicitly chosen completed hourly interval. `behavior.proposals` exposes snapshots, blockers and decision status. Creation does not expand an active baseline. Existing BRP enforcement contracts remain separate; a reviewed hourly anomaly envelope does not grant kernel, database or secret access.

A proposal retains schema version, target, application/version/identity-source context, projected permissions, actor/rationale, evidence reference and digest, observation interval and incident revision. Its domain-separated content hash is immutable. Source scans run outside the scorer lock and reject cancellation, malformed JSON, invalid or incomplete records and resource-budget violations. Scans allow at most 31 days, 64 matching files, 64 MiB decompressed input, 1 MiB per JSONL line, 256 values per permission dimension and 512 KiB per proposal. The journal allows 256 proposals and 16 MiB, with explicit failure instead of silent truncation. Repeated records within one hour do not count as distinct observation hours. Cohort-only legacy network evidence cannot be promoted as exact peer permission. Minimum distinct-hour support remains a support threshold, not proof of complete startup/request/maintenance workflow exercise.

`behavior review --proposal ID` previews admission of a selected immutable proposal, optionally with explicit permission allow/remove changes. `behavior seal --proposal ID ...` signs the exact proposal IDs and resulting envelope through the existing approval path. Up to 32 proposals can be selected in one review. A new version can be admitted without rebuilding every application's approved envelope. Existing active profiles retain their independent permissions; a proposal for an existing profile adds proposed features to the reviewed candidate and explicit removals remain visible in the diff. Unknown, blocked, rejected, already admitted or pre-incident-context proposals cannot be silently admitted.

Signed rejection uses the separate `xhelix.behavior.proposal-reject.v1` domain, binding target, exact proposal ID, journal revision, signer, reason and a maximum 15-minute validity interval (CLI: five minutes). Rejection survives restart, and an approval reviewed before a rejection cannot override it. An operator may deliberately create and review a new proposal; the old immutable proposal remains rejected. Authority roles still share the configured trusted-key set; independently scoped signer roles remain outstanding.

Admission status is derived from proposal references atomically included in the committed signed approval checkpoint. There is no second mutable accepted-status write that could disagree with a committed envelope after a crash. These references record admission history; inspect the current reviewed permission maps for current access expectations, especially after explicit removals. Proposal-journal revision changes invalidate stale approval candidates. Signed approval checkpoints also detect observed proposal-history rollback/deletion relative to that checkpoint; this does not replace an independent monotonic/remote anchor or detect all rollback of later rejection history.

Unified local checkpoint writes across approvals, incidents and proposals. A directory-sync failure after rename reports an ambiguous commit. The approval path blocks further admission instead of asserting that the disk transaction rolled back; authoritative reload verifies whichever signed checkpoint actually exists. Incident/proposal persistence failures retain their fail-closed state. Files use private temporary files, file synchronization, atomic rename and directory synchronization; proposal mutations are serialized across writers, and selected signed admissions lock the journal while validating and committing their references. The supported online control owner remains one daemon, not a distributed reader-coherence system.

The proposal snapshot retains projected evidence and its source digest, not an archival copy of every original observation. Evidence retention and remote anchoring remain necessary for independent reconstruction after ordinary observation retention. Supplied subject/source labels are not yet authenticated deployment or runtime-module identity. Live sensor health is checked by the existing review/seal boundary; complete historical workflow/coverage proof and independent key roles remain open. No service, production policy, operator key provisioning or deployment was changed by this work.

CLI workflow (documented only): `xhelixctl behavior proposal create --profile-id PROFILE --from START --until END --reason REASON --evidence-id EVIDENCE`; inspect `proposal list`; use `review --proposal ID` then signed `seal --proposal ID ...`, or signed `proposal reject --proposal-id ID --review-revision REV --key KEY --signer SIGNER --reason REASON`.


Proposal milestone verification: full `go test -race -count=1 ./...` passed, followed by final race tests for `pkg/baseline`, `cmd/xhelix`, and `cmd/xhelixctl` after the last admission guards. `go vet ./...` passed. Both daemon and operator CLI built with `CGO_ENABLED=0` and were reported statically linked; proposal and seal command help was inspected without contacting a daemon. Tests exercise the complete local API and CLI create/review/sign/seal/reject paths, new-workload persistence, no active permission change on proposal creation, canonical detached snapshots, continued novel-destination detection, signed rejection/replay, failed/ambiguous commits and authoritative reload, source corruption, excluded/duplicate-hour evidence, legacy cohort blockers, missing proposal-history checkpoints, incident-context invalidation and changed admission requirements. No live kernel-effect, sustained-load or independent adversarial qualification is implied.


## Authenticated workload intent and kernel birth evidence

Implemented `pkg/workloadidentity`: signed node/boot/organization/tenant/application/deployment-generation intent; independent local signer/cgroup floors; exact observed host-process birth matching; per-scope sequence/parent-hash continuity; refresh/revocation and retained ownership tombstones. A signer authorized for two tenants cannot move the same process lifetime between them. Intent cannot approve behavior permissions or release a learning incident. Opt-in daemon configuration uses a separate root-owned policy file and a process-lifetime exclusive checkpoint owner. No keys, policy floors or running-service settings were provisioned.

Added explicitly marked v2 kernel headers with TGID leader birth and event boot-clock timestamps, retaining legacy decoding offsets. The backend supplies boot identity and internal provenance; external JSON cannot self-assert those flags. Pipeline context now distinguishes authenticated intent from raw/inferred tags. Baseline subjects include authentication state, organization, generation and role; enabled identity requires authenticated context for review/admission. Missing/expired/revoked/stale or mismatched identity excludes learning while preserving observations. Request verification tags are cleared because deployment intent does not establish request/module causality.

Root-only `identity.workloads` and `identity.apply` APIs expose status/observed references and signed intent submission. `xhelixctl behavior workload list/sign/apply` provides a reviewable local producer path; signing stays offline and does not transmit the private key. This is a building block for XGenStack integration, not completed XGenStack guardian, deployment or enforcement reconciliation.

Corrected adjacent process-event routing: decoded exit events reach the exit path; a non-leader thread exit does not retire its TGID; credential/ptrace/mount events no longer masquerade as process creation and erase provenance. Spawn image enrichment now recognizes the actual emitted `ebpf.proc`/`proc_spawn` event. Full process-tree generation propagation, group-death semantics and namespace qualification remain outstanding.

Protocol, policy templates, limits and explicit trust boundaries are documented in `WORKLOAD_IDENTITY_PROTOCOL.md`. Retained local state is not independently rollback-anchored; intent does not attest running code or supply request, database, secret or operation-enforcement proof. Supported-kernel loading/verifier/effect qualification and historical signed-manifest audit archival remain open.


Identity milestone verification: full `go test -race -count=1 ./...` and `go vet ./...` passed. Final added trust-policy/subject tests passed race checks for `pkg/workloadidentity` and `pkg/baseline`. CGO-disabled daemon/CLI builds passed and were reported statically linked. `clang -O2 -g -Wall -Werror -target bpfel -D__TARGET_ARCH_x86 ...` compiled updated `all.bpf.c`; `readelf`/`file` identified a Linux BPF ELF object. No BPF object was loaded and no service was changed. API/CLI tests exercise offline signing, trusted observed process binding, readback, wrong-key rejection and preservation of local floors; other regressions cover PID reuse, cgroup movement, revocation/restart, queued-before-binding events, cross-tenant ownership, input aliasing, bounded caches, protected policy inputs and raw-JSON trust rejection. These checks do not qualify supported-kernel verifier/attachment, kernel effect prevention, overhead or independent adversarial assurance.

## Authenticated runtime reports, module-sensitive access and clean execution recording

Implemented the optional `runtime_adapter` sensor and `pkg/runtimecontext` protocol/Go SDK, dependent on independently provisioned authenticated workload intent. The dedicated telemetry-only Unix packet socket requires allowed kernel UID, actual per-message host PID, exact registered process/generation/scope and a separate source signature. Fresh connection challenges and exact sequences prevent replay and inherited-socket PID impersonation. External JSON cannot set internal authentication flags. Concurrent request/job contexts bind begin sequence, source, session, process and workload; no PID-only attribution or client trace-header verification is implied. Runtime fidelity remains `adapter_reported`, never an independently verified kernel/database/secret operation.

Exact per-source module/workflow database and logical-secret rules generate the `runtime.module_sensitive_access` alert on unexpected resource access. Violations, failures and non-admitted sources remain observable and excluded from learning. These rules are detect/log by default; they do not deny queries or secret release. The SDK provides explicit-context HTTP/job, secret-fetch, query/exec and prepared-statement wrappers. SQL, parameters, result values and secret bytes stay local, outside the report schema. Prepared reuse receives the current invocation's context rather than carrying a previous request identity.

Added optional operation IDs and bounded exact attempt/result tracking: 128 identities per execution, 1024 per connection, retained through end to prevent reuse. Missing/duplicate/mismatched results, reused IDs, capacity overflow and unfinished operations at end exclude the execution without dropping its sensitive-access observations. Go wrappers generate paired IDs. End reports explicitly assert success/error/canceled/unknown; omitted/non-success outcomes exclude learning. Job errors/cancellation and handler/job panic are preserved and reported as non-success. HTTP response status and application-specific error semantics still need implementation; a source's successful completion assertion is not independent application-health proof.

Fixed the recorder's earlier partial-workflow admission gap. Typed authenticated begin/end now govern runtime recording. Ordinary idle flush and shutdown cannot persist an unfinished request/job; suspicious or nonlearnable events discard its earlier edges. Later operation/end events cannot recreate discarded or expired runtime state. Completed clean chains can flush immediately on Tick. Abandoned runtime state expires after ten minutes without recorded events. This conservatively discards some long-running executions even while receiver/source heartbeats are healthy. Runtime accumulation is capped at 4096 chains, 256 edges per chain, 8 KiB per edge key/raw pair and 16 MiB estimated retained payload/bookkeeping; the byte estimate is not a measured Go heap ceiling. Counters expose active records, estimated bytes and known capacity/incomplete discards through `recorder.window` when recording is enabled. They are not complete historical coverage proof.

Recorder shapes now retain tenant, organization, deployment generation/digest, role, module, workflow, source and fidelity. Scoped hashes prevent equivalent edge sets from flattening across these boundaries. Shape counts and exemplars commit together; failed exemplar insertion rolls back count changes. Old recorder schema migrates without changing legacy shape identities. Existing kernel-only synthesis rejects runtime-scoped shapes until a semantic exporter exists; it must not turn adapter claims into broad kernel permissions.

Source health requires authenticated live connections and recent reports for all configured signers. Transport has frame/connection/context/policy bounds and conservative known-gap counters. Unexpected descriptor passing is rejected after closing received descriptors. Packaging source adds a separate runtime directory and Unix packet AppArmor allowance. Detailed protocol, configuration/policy templates and remaining trust boundaries are in `RUNTIME_ADAPTER_PROTOCOL.md`.

Remaining acceptance work includes complete hourly runtime-learning lifecycle/coverage qualification (recorder guards alone do not retract already-flushed statistical windows), native database audit/proxy and secret-broker enforcement, partial/unknown volume semantics, queue/retry/dead-letter handoffs, non-Go adapters, instrumentation coverage proof, independent rollback/audit protection, real effect receipts, full XGenStack ownership/guardian/recovery integration and sustained-load/supported-kernel/adversarial qualification. Runtime keys in a compromised application can lie or omit operations. No production keys/configuration or running services were changed.

Runtime milestone verification: full `go test -race -count=1 ./...` passed after recorder lifecycle/pairing/bounds changes. Subsequent explicit completion-outcome and panic/job-error changes passed race tests for `pkg/runtimecontext`, `sensors/runtimeadapter`, `pkg/recorder` and `pkg/pipeline`. `go vet ./...` and CGO-disabled daemon/CLI builds passed before the final completion changes; final verification follows below. AppArmor compiled with `--skip-kernel-load --skip-cache --ofile /tmp/...`; no policy was loaded. Package postinstall source passed `sh -n` without execution. Regression coverage includes real local credential-checked Unix packet transport, parallel request and prepared-statement reuse, unexpected module secret access, ignored spoofed headers, absence of SQL/parameter/value telemetry, pipeline alert plus late-contamination retraction after an intervening Tick, schema migration, atomic shape/exemplar failure, unmatched/reused/missing operation completion, bounded tracking/accumulation, idle/shutdown abandonment, admission interruption and application failure propagation. Kernel identities in transport fixtures are synthetic trusted test inputs; this is not proof of live supported-kernel attachment or native operation attribution.

Final runtime-completion verification: `go vet ./...` passed after the completion-outcome changes. Both daemon and CLI rebuilt with `CGO_ENABLED=0`; `file` reports statically linked ELF binaries. `git diff --check` passed. The goal remains active; the incomplete acceptance items above remain requirements, not deferred definitions of success.

## Hourly runtime lifecycle coverage and contamination-safe statistical admission

Closed the previously recorded gap where an hourly runtime window could train expectations before its request later failed. Hourly windows now serialize versioned `runtime_coverage` with pending/completed counts and sticky rejection. Every contributing execution requires an admitted begin and clean typed end outcome before initial learning, history reload, proposal support or rate-model adaptation. A completed overlapping execution cannot clear another's pending gate. Missing begins, interrupted admission, failed completion, excluded operations, lost aggregation events and tracking limits cannot be repaired by later operations/end. Markerless legacy adapter history is also ineligible. This supersedes the earlier open item about already-flushed hourly partial requests; independent instrumentation/operational coverage remains open.

Raw observation features remain available for detection. Scoring pending/rejected runtime windows against established envelopes continues to report novel operations with frozen/incomplete context, without expanding permissions or support counters. Rate spikes continue to score against existing expectations without updating their mean/history. Adapter reports use that scoped hourly rate path rather than training the older process-name/UID volume model, which lacks request/module/tenant lifecycle semantics.

Coverage bookkeeping retains bounded execution IDs and window references, not a second raw-event buffer. Limits are 4096 active executions and 32 retained window references per execution, charged against the aggregator's existing shared byte budget. Aggregation capacity failure invalidates earlier retained windows for the affected execution; expiry and shutdown discard pending coverage. Queued/emitted windows are never mutated by a later completion. A window emitted before completion remains ineligible permanently; there is no retrospective "clean" upgrade of an already persisted partial record. Known abandoned/capacity-discarded executions appear in aggregator stats and `baseline:runtime-executions` loss counters; the online promotion evidence-health gate checks them too.

This intentionally conservative gate can exclude benign high-concurrency or long-running periods. It checks consistency of admitted source reports, not native query execution, secret release, full application instrumentation or successful business processing. HTTP response-status semantics, partial/unknown resource volumes, native enforcement, causal propagation across processes/queues, sustained-load coverage and independent effect/rollback evidence remain required.

Targeted race regressions passed for baseline, ML, pipeline, runtime protocol, runtime sensor and daemon packages. Tests cover clean/unfinished/failed/interrupted executions, overlapping requests, late contamination across hour boundaries, immutable flushed evidence, missing events during capacity exhaustion, shared-budget accounting/release, markerless history, history/proposal support restricted to clean hours, preserved novelty/rate alerts without learning, source-to-pipeline clean completion and telemetry loss on abandonment. Full repository/static-build/benchmark verification is recorded below when complete. No deployment or running-service change was made.

Extended incident admission to the full runtime execution interval. Receiver context carries the daemon's acceptance time of the authenticated begin, without accepting a caller-supplied start wall time. Persistent admission checks every report against retained incident exclusions from that start through the event. A restriction opened and signed-released between reports still excludes the spanning request; release does not re-admit its earlier edges. This gate is independent of hourly aggregation in the pipeline, so disabling that optional aggregator cannot bypass recorder incident admission. With no persistent incident control available, runtime learning fails closed. A real Unix packet/pipeline/recorder regression proves this with no hourly aggregator: clean begin and paired secret operation, incident open, signed release, successful end; the spanning chain remains excluded even though point-in-time admission after release succeeds.

The initial local completed-execution aggregation microbenchmark (three runs, Linux/amd64, AMD Ryzen 5 3600) measured approximately 16.4–19.0 microseconds and 11,040–11,041 allocated bytes per begin/operation/end execution, 51 allocations. This measures synthetic in-process aggregation only; it excludes transport/signature/SDK/database costs, concurrency, sustained heap, native sensors and incident-interval checking. It is initial evidence, not a latency or production capacity guarantee.

Hourly coverage milestone final verification: full `go test -race -count=1 ./...` passed after lifecycle and whole-interval incident admission changes. The final gate-composition adjustment also passed race tests for pipeline, baseline, runtime protocol, runtime sensor and daemon packages; its regression proves an allowing independent gate cannot bypass a denying aggregation gate, and disabling aggregation cannot bypass an independent denial. Final `go vet ./...`, CGO-disabled daemon/CLI rebuilds and `git diff --check` passed. Earlier and final build artifacts are confined to `/tmp`; no daemon was started or changed. The full architecture goal remains active with the acceptance gaps above still required.

## Database result fidelity and incomplete-result learning exclusions

Added explicit database measurement metadata: known/unknown row and byte flags, consumed-versus-affected row semantics, and unknown/partial/complete result state. Known zero is distinct from a missing/unsupported count. Schema validation rejects contradictory nonzero unknown counts, unknown measurement kinds/states and result measurements attached to an attempt. Module database rules now optionally pin an exact canonical lowercase statement-shape SHA-256 in addition to exact system/database/principal/object/verb identity; missing or different reported shapes violate a shape-pinned rule. Rules without a shape remain identity-wide by explicit configuration. Result measurements still cannot be expressed as permissions. Attempt/result pairing retains the row measurement kind, while ignoring changing result counts/completeness. Projected event tags omit unknown numeric values and carry explicit known/state fields.

Go query/exec and prepared wrappers reset stale caller-supplied counts on each operation. Query iteration counts rows actually advanced across the application's visited result sets. Explicit `NextResultSet()` exhaustion proves end-of-all-sets; advancing before draining a set records a sticky partial result. Close performs native close without fetching/advancing another set. Early/unverified close remains partial, including a visited empty set with unverified additional results. Scan failures remain errors in the final report. Mutable measurement state is synchronized; concurrent native close can yield an unknown in-flight count instead of claiming a complete zero. Exactly one terminal operation report is emitted.

Exec preserves known zero affected rows and marks unsupported/negative/unavailable optional counts unknown. A panic in an optional driver metadata method is isolated to unavailable measurement rather than altering the application's execution result. Error results remain excluded. Partial or unmeasured successful database results also make receiver exclusion sticky through execution end, so recorder and hourly lifecycle admission cannot use them as clean normal evidence.

Targeted tests cover credential-checked transport with a separate test SQL driver whose result-set advancement and close count are independently observable. Cases include all sets drained, empty result, early close, unverified extra results, skipped sets, Scan errors, repeated Close, direct/prepared Exec, known-zero affected rows, unsupported affected rows, failed execution and stale measurement inputs. Contract regressions prove an exact query-shape match is admitted while a different or missing shape violates a shape-pinned rule, and reject noncanonical uppercase hashes. Additional schema and optional-driver-failure regressions cover known/unknown contradictions and panicking/negative count metadata. Application returned errors/count behavior is checked separately from telemetry assertions.

These are adapter-reported consumption/affected counts, not database-native processed/fetched row totals or network bytes. Byte measurement, per-resource quantitative extraction/slow-extraction detectors, independent database auditing/proxy enforcement, HTTP failure-status semantics and full performance/failure qualification remain required. The Go query wrapper intentionally requires explicit result-set exhaustion for complete learning evidence; ordinary Close alone does not prove complete consumption. Protocol documentation reflects this contract. No deployment, production database operation or running-service change was performed by these tests. Database fixtures use local SQLite or a dedicated in-process test driver. Final full-suite/build evidence follows below.

Database fidelity milestone verification: full `go test -race -count=1 ./...` passed. Final targeted race tests for runtime protocol, runtime sensor, baseline and pipeline passed. `go vet ./...`, CGO-disabled daemon/operator CLI builds and `git diff --check` passed. `file` reports both `/tmp` build artifacts statically linked. Legacy reports without explicit completeness/known-count evidence remain ineligible; contradictory positive unknown counts are rejected rather than interpreted as zero. These checks establish local code/build behavior, not native-database coverage, extraction detection, enforcement or production qualification. The full architecture goal remains active.

## Scoped database volume and accumulated-deviation detection

Implemented bounded `Window.database_usage` aggregation of terminal database results, independently of attempts and new connection events. Exact resource and consumed/affected measurement identity stays scoped by the existing authenticated application/tenant/version/generation/module/workflow profile. Known quantities, unknown quantities, partial/error results and overflow remain distinct. Resource map allocations share the aggregator's admission budget; overflow preserves incomplete/loss evidence.

Added `DatabaseVolumeDetector` with clean distinct-hour warmup, anchored post-warmup mean/variance and bounded observed-hour rolling suffix comparisons. It detects large reads on familiar resources and accumulation of smaller deviations across the same scope, without depending on new connections. Warmed expectations do not absorb subsequent extraction. Unknown metrics do not train zeros; known partial/excluded volume can score as a lower bound without establishing expectations. Models are not borrowed across tenants/modules/resources. This is statistical supporting evidence, not a permission or proof of exfiltration.

Daemon wiring consumes finalized windows and emits class-2 detect/log `baseline.database_volume` alerts with scoped identity, measurement basis, observed/expected volume, sigma and lower-bound context. The root local API exposes aggregate status through `behavior.database-volume`. Model loss/persistence blocking appears in telemetry health and blocks promotion through the existing evidence-health boundary. Current latency is hourly-window flush latency; near-real-time operation scoring remains unfinished.

Local state has bounded model/bucket/serialized-byte admission, an exclusive Linux process owner, protected file reads, schema/calibration/revision validation, corruption checksum, atomic durable writes and an initialization marker. Missing initialized or corrupt checkpoints cannot silently recreate expectations. Failed/ambiguous commits block updates and preserve authoritative in-memory references until verified reopen. Independent rollback/privileged-tamper protection and a durable alert outbox remain required; checkpoint-before-delivery crashes can lose an alert. Capacity does not silently evict established references.

Removed database usage and semantic database/secret feature identities from coarse fleet upload projection, preserving precise local evidence. Detailed defaults, trust boundaries, lifecycle and operational limitations are in `DATABASE_VOLUME_DETECTION.md`. Quantitative model migration/review tooling, per-request normalization, cross-workflow/longer-term budgets, native byte/audit/proxy evidence, near-real-time detection, native enforcement, sustained-load/false-positive calibration and delivery guarantees remain required. No deployment or running service was changed.

Targeted race regressions passed for model, baseline, runtime sensor and daemon packages. New cases cover bulk and accumulated deviations, unchanged expectations under repeated extraction, partial/unknown/scoped evidence, replay and bounded retention, budget release, fleet privacy, exclusive ownership, restart, missing initialized state, corruption, failed/ambiguous checkpoints and alerts reaching the operator path without connection events. Final repository-wide/build checks follow below.

Database-volume milestone final verification: `go test -race -count=1 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed. Both `/tmp` build artifacts are statically linked ELF binaries. Full regressions include ambiguous-commit authoritative reopen and corrupt-state rejection. No service was started, installed or changed. Local test success does not prove supported-kernel/native-database coverage, production calibration, near-real-time latency, durable alert delivery or achieved containment. The full architecture goal remains active.

## Durable database-alert outbox and local acceptance

Closed the previously recorded decision-checkpoint-to-alert loss gap for database-volume alerts. Model state format 2 includes a bounded pending-alert outbox in the same atomic checkpoint as the scored-hour advance. Existing format-1 expectations remain valid and adopt the versioned outbox on their next update; pre-upgrade historical notifications are not fabricated. Full SHA-256 delivery IDs and stable display/event ULIDs reconstruct the same alert body across restart. Pending reads clone mutable identity data. Startup before the emitter is available retains decisions instead of dropping them.

Added a bounded local SQLite durable inbox with FULL-sync WAL commits and directory confirmation. Identical ID/body acceptance is idempotent; conflicts and corrupt prior bodies cannot be acknowledged. A failed/ambiguous inbox confirmation leaves the producer pending. Batched acknowledgments are committed only after durable local acceptance; failed producer acknowledgment retains its items for verified retry. A five-second replay worker complements scoring-path dispatch. Existing local crash/restart cases now retain an authoritative accepted alert independently of live sinks.

Added root/daemon-authorized read-only `alerts.durable` API and `xhelixctl alerts durable --limit 100`. Producer pending state and inbox integrity participate in promotion evidence-health checks. Startup/promotion checks validate SQLite integrity, count/body-byte accounting and per-record checksums. Inbox/outbox capacity does not silently evict accepted/pending evidence. Defaults and gaps are documented in `DURABLE_ALERT_DELIVERY.md`; database volume documentation supersedes its earlier local-alert crash-gap limitation.

A CLI regression exposed precision loss in the shared local API's untyped response envelope. Frame/response decoding now preserves JSON integer literals through `json.Number` before re-marshaling into typed/raw results; unary and streaming paths no longer force a float64 round trip. Raw durable evidence and the CLI preserve large integers. Explicit generic float decoding by a caller still has its normal precision limitations. Durable responses are byte-capped below the API frame limit.

The acknowledgment boundary is local durable acceptance, not webhook/file/UI delivery or achieved action effects. Live forwarding happens on first inbox insertion and can still be missed after a commit-before-forward crash; the accepted record remains queryable. Other detection sources are not yet integrated into this outbox. Independent authenticity/rollback anchors, durable downstream transport/action receipts, audited archive/retention/pagination tooling and power-loss/load qualification remain required. No incident release, permission admission, deployment or running-service modification was performed.

Targeted race regressions passed for local API, alert, baseline, daemon and CLI packages. Cases include restart and stable replay, startup-emitter absence, format-1 reference preservation, full/failed inbox retention, failed producer acknowledgments, failed SQLite commit rollback on the owning connection, ambiguous confirmation, corruption, FULL-sync mode, bounded API responses, local API evidence visibility and exact CLI integers. Final full-suite/build evidence follows below.

Durable-alert milestone verification: changed-package race tests passed for local API, alert, baseline, daemon and CLI. `go vet ./...`, CGO-disabled daemon/CLI builds, offline `alerts durable --help` and `git diff --check` passed; both `/tmp` binaries are statically linked. The initial unrestricted `go test -race -count=1 ./...` finished with timing failures in existing `pkg/kintegrity.TestLifecycleShutdownJoinsCallback` (callback entry deadline) and `pkg/store.TestHotCanceledWriterDrainsAndRejects` (writer drain deadline). Both packages passed an isolated race rerun. Full `go test -race -count=1 -p 2 ./...` then passed. Original timeout assertions were not weakened. Default parallel-load timing sensitivity remains an explicit qualification issue; the capped passing run is not represented as proof that the initial failures cannot recur. No production daemon or service was changed. The full architecture goal remains active.

## HTTP response completion and learning integrity

Implemented metadata-only signed HTTP handler/writer completion in the Go adapter. The middleware observes explicit/inferred final status, accepted bytes and their uncertainty, handler return, cancellation, hijack, write errors and declared content-length consistency. It preserves original handler responses, write return/error values and panics. Informational responses do not hide a final failure; redundant status calls retain the first final status. HEAD, 204/304 and upgrades have explicit handling. HTTP metadata is accepted only on request end and must agree with the signed outcome; signing detaches its snapshot from caller mutation.

4xx/5xx, known write failure and panic cannot become clean normal evidence. Hijacked/upgraded or known truncated response completion stays uncertain; canceled contexts remain excluded. These end decisions reach the existing whole-execution learning gates, discarding earlier recorder edges and rejecting the corresponding hourly coverage. Successful handler/writer completion remains distinct from business success and client delivery. Error-rate security inference and body semantics are not fabricated.

Added optional `require_http_completion` on module rules. HTTP-required modules cannot admit generic end claims without this evidence or relabel them as background jobs to obtain normal learning. The policy floor is cloned and enforced independently of report assertions. Generic adapter compatibility keeps it opt-in; source learning remains default-off.

Pinned `github.com/felixge/httpsnoop v1.1.0` (within the current module's Go requirement) to preserve supported standard optional writer interfaces and optimized/controller paths. No local generation step was introduced. Flushing/error flushing, hijack, string/copy writes, deadlines, full duplex, push and close notification retain their supported/unsupported interface behavior. Custom interfaces, deliberate unwrap bypass, middleware transformation placement and network writes after handler return remain coverage limits. Full contract and policy examples are in `HTTP_RUNTIME_COMPLETION.md`.

Targeted race tests passed for runtime protocol, runtime sensor, pipeline and baseline packages. New real HTTP client/server plus signed Unix-packet/pipeline/recorder tests cover response status/body preservation, early hints, error status, truncation, HEAD/flush behavior, retained clean completion and whole-execution exclusion on failed/partial response. Unit tests cover optional interfaces/controller methods, copied-byte accounting, invalid end-stage/outcome combinations and HTTP-required module policy. Telemetry fixtures check that URI/body/secret values stay out of reports. Full validation evidence follows below. No service or production configuration was changed.

HTTP-completion milestone final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed. Both `/tmp` build artifacts are statically linked ELF binaries. The package-concurrency cap is retained because of the previously documented default parallel-load timing failures; this run does not erase that qualification issue. No daemon, kernel policy or production configuration was activated. Framework/business semantics, native delivery proof and broader operational qualification remain open, and the full architecture goal stays active.

## Detector-driven scoped learning restrictions

Wired authenticated runtime module-sensitive access violations into persistent incident admission before final recorder/hourly learning. Events/alerts link the resulting incident ID; a later clean execution cannot reset the application's restriction. Validated database-volume decisions also open/reuse their restriction before durable inbox acceptance. Alert acknowledgment remains independent of signed incident recovery and cannot release learning holds.

Automatic incidents coalesce by detector plus exact organization/tenant/application, spanning versions/PIDs/modules. Retained report-hash/delivery-ID replay is idempotent through restart and signed release; new post-recovery evidence opens a new incident. New distinct evidence advances the store revision and invalidates stale recovery grants. Earlier detected observations can extend the effective restriction interval backward. Unapproved training is discarded for the affected scope while approved envelopes remain usable for detection.

Added optional organization to incident scopes and manual CLI opening. Existing empty-organization manual scopes retain their earlier broad same-app/tenant behavior. Known different organizations remain separate; missing organization does not demonstrate separation. Snapshot/returned evidence lists are detached. Persisted records validate detector provenance, bounded unique evidence references and unambiguous evidence ownership.

Automatic incidents retain at most 64 references under existing store record/byte limits. Saturation marks the selected scope incomplete and blocks ordinary release; repeated saturated observations do not perform further writes. An audited archive/migration/recovery path is still needed, so this condition is a known operational gap rather than a completed recovery mechanism. Failed store writes/corruption block admission conservatively. Synchronous first-evidence admission, false-positive calibration, broader detector coverage, independent rollback protection and physical enforcement/recovery integration remain required.

Detailed scope, trigger and trust limits are in `DETECTOR_LEARNING_RESTRICTIONS.md`. Only runtime resource-contract violations and database-volume verdicts are integrated. Neither path proves confirmed intrusion or achieved containment. No host threat hunt, cleanup, service deployment or runtime policy activation was performed.

Targeted race regressions passed for baseline, pipeline, runtime sensor, daemon and CLI packages. Cases cover coalescing, stale recovery-signature rejection, evidence snapshots, known/missing organization, version separation, signed recovery plus retained-evidence replay, new evidence after release, scoped saturation, failed persistence, signed socket-to-pipeline automatic restriction and later-clean-request exclusion, and durable alert acknowledgement leaving learning restricted. Final whole-repository/static-build evidence follows below.

Detector-restriction milestone final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds, offline incident command help and `git diff --check` passed. Both `/tmp` build artifacts are statically linked; CLI help exposes organization scope. Package concurrency remains capped because of the previously documented default-load timing sensitivity. This does not qualify saturation recovery tooling, sustained detector-flood latency, native effects or independent adversarial assurance. No service or production policy was activated. The complete architecture goal remains active.

## Secret-broker fail-closed foundation and authenticated metadata

Removed the legacy broker's unconfigured/unmatched allow behavior. Unsupported attestation/freshness requirements deny instead of warning and allowing. Daemon key/policy errors disable decisions rather than substituting a known-zero key, built-in allow policy or partially loaded application contract set. Missing primary rules deny Layer-1 authorization. Primary YAML rejects unknown fields, extra documents, unsupported versions and invalid gate configuration.

New sealed objects use version 2 with domain-separated AES-GCM associated data binding every policy metadata field. Unseal authenticates metadata and ciphertext before use. Legacy v1 recovery requires an explicit operator-only flag with an existing key; ordinary decisions deny it, and v2 ciphertext cannot downgrade through recovery. Bounded parsing, private random atomic writes and file/directory sync replace predictable temporary writes. CLI status marks parsed metadata unverified. Explicit operator plaintext output refuses existing/symlink named destinations and propagates stdout failures.

Linux file-backed key custody rejects unsafe ownership/modes, zero/truncated keys, final symlinks and special files. Concurrent creation atomically publishes one key without overwrite. Nonblocking reads avoid hanging on FIFOs. Decision history detaches lineage snapshots from requests, results and readers. `SECRET_BROKER_ENVELOPE_SECURITY.md` documents migration and trust limits.

This does not complete native module/tenant secret authorization. Legacy caller lineage is not independent identity; diagnostic history is not durable release acceptance. Independently measured isolated roles, reviewed secret/purpose grants, incident gates, provider issuance/revocation, verified effects, XGenStack ownership, external key custody and privileged rollback protection remain required. No real credential was provisioned/migrated, and no running service or production policy was changed. Targeted and repository-wide verification results follow below.

Secret-broker foundation verification: targeted race regressions for broker, daemon and CLI passed, including isolated daemon key/primary-policy/application-policy failure cases. Full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed. Both `/tmp` binaries are statically linked, and offline CLI help exposes explicit legacy recovery. The package-concurrency cap retains the earlier documented default-load qualification issue. This evidence does not qualify native release enforcement, hardware-backed key custody, privileged tamper resistance or production containment. The complete architecture goal remains active; no service was deployed or changed.

## Concurrent role bindings and native observed-identity prerequisite

Closed a registry design gap that allowed only one binding per organization/tenant/application. Optional explicit scope role partitions allow concurrent web and database-worker bindings with independent sequence/hash chains and revocation. Scope role must equal manifest role and match an exact separately configured trust floor. A process lifetime cannot be assigned to multiple roles. Empty legacy scopes retain serialized signature/hash identity and remain exact single-binding scopes, never role wildcards.

Workload context carries authenticated binding role through signed runtime transport and dispatch revalidation. Baseline profile keys and recorder scoped shapes distinguish explicit bindings from legacy profiles, preventing implicit inheritance when other identity fields match. Empty additions preserve old legacy keys. This is signed role attribution, not proof of process confinement or in-process module isolation.

Added an internal observed-process admission boundary deriving scope and role from current signed intent plus fresh post-pin kernel observations. It denies missing, stale, future, conflicting, wrong-UID, pre-pin, unbound, roleless, moved, removed and revoked identities. Admission callbacks serialize with registry binding writes. A separately bounded per-owned-PID native cache keeps monotonic latest observations independently of general discovery-cache churn, so older allowed events cannot hide later disqualifying moves. Unexpected native capacity failure exposes sticky loss and blocks admission instead of evicting evidence. Actual live-peer pinning/current-cgroup verification, telemetry completeness, native secret grants and durable release remain required; this callback alone cannot release a secret.

Targeted tests cover concurrent roles, independent revoke/restart, trust-floor separation, role spoofing, process ownership, runtime socket-to-dispatch propagation, legacy key separation, kernel identity uncertainty, callback error propagation, discovery-cache churn, out-of-order movement evidence and final-admission/revoke serialization. `WORKLOAD_IDENTITY_PROTOCOL.md` documents compatibility, operational limitations and the remaining native boundary. No live service, workload binding, key, credential or production policy was changed. Final validation evidence follows below.

Role-binding milestone final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed against the final stable source. Both `/tmp` binaries are statically linked. An earlier broad run overlapped edits to the recorder scope test and failed with an import/build snapshot mismatch; it was not accepted as verification and was superseded by the complete stable-source run. Targeted race tests also passed across registry, baseline, recorder, runtime protocol, signed socket sensor and pipeline. The concurrency cap retains the previously documented default-load qualification limitation. Tests use synthetic kernel evidence and isolated sockets/stores; they do not prove real kernel collection, live process/cgroup pinning, role confinement or secret-release effects. Native release and the complete architecture goal remain unfinished and active. No service or production policy was activated.

## Native secret-release signed transaction core

Added `pkg/secretrelease` with domain-separated Ed25519 single-use grants binding exact node/boot/application/tenant/role, deployment generation/digest/manifest, UID/process lifetime/cgroup, secret, purpose and immutable v2 object hash. Every approval also requires an exact local signer floor. Authority snapshots, field/array limits, fifteen-minute grant maximum and 64-KiB native secret budget bound the transaction. Observed normality cannot create or broaden this authority.

The public release API performs registry admission internally and holds its read lock through the mandatory gate, durable authorization and delivery. Cached caller identity cannot bypass a later binding revoke. Observed identity now carries signed binding expiry for revalidation across durable IO. The production gate implementation remains required; a missing gate never defaults to allow.

Authorization acceptance uses the existing FULL-sync bounded journal before decryption/delivery. Single-use identity is signer/node/boot/nonce, surviving concurrent attempts and restart; re-signing a changed body with the same nonce does not renew it. Acceptance consumes the grant even if later crypto, expiry, cancellation or delivery fails. Rechecks surround durable IO/decryption, and borrowed plaintext buffers clear on normal/error/panic returns. Authorization receipts contain approval/identity metadata and explicitly leave delivery/revocation unproven; no values are recorded.

Race testing exposed a timeout in the prior recent-journal query, which sorted large evidence bodies without an ordering index. Added a timestamp/ID index for new/existing journals and an EXPLAIN query-plan regression rejecting temporary body sorts. Targeted indexed journal/grant regressions passed; original read deadlines were not weakened.

`NATIVE_SECRET_RELEASE_GRANTS.md` specifies trust boundaries, ordering, failure semantics and outstanding work. This is a library, not a daemon-wired native socket service. Actual kernel peer pinning/current-cgroup checks, protected policy/catalog loading, transactional incident/health/owner gate, denial alerts, issuance tooling, provider leases/revocation, downstream receipts, floor replacement and independent rollback anchors remain required. Tests use isolated stores and synthetic kernel evidence; no real secret, service, policy or workload was changed. The full architecture goal remains active. Final repository/build evidence follows below.

Secret-release core final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed against final stable source. Both `/tmp` binaries are statically linked. The full run includes public registry-owned release/revocation tests and the indexed durable-journal response/query-plan regressions. Earlier targeted runs exposed the unindexed recent-query timeout; those failures were corrected with the index, not longer deadlines. An intermediate broad run was explicitly stopped before revising public API lock ownership and is not counted as verification. Existing default-parallel-load qualification concerns remain; the passing package concurrency is capped at two. Signed capabilities and local receipt consumption do not prove live transport identity, application delivery, external revocation, trusted clock/rollback resistance or completed XGenStack coordination. The complete architecture goal remains active; no running service or production policy was changed.

## Live process boundary for native secret release

Added a Linux pidfd/proc/cgroup observer requiring explicit independently approved host namespace identity, pinned trusted kernel filesystem roots and kernel boot identity. It uses bounded beneath/no-symlink reads, rejects special files and malformed/hybrid/traversing cgroup paths, and requires nondelegated root-owned ordinary domain cgroups with protected process/thread membership controls. Nonzero stable leader UIDs, no-new-privileges and empty effective/permitted/inheritable/ambient capabilities are required. Unsupported/unknown views deny rather than falling back to PID-only identity.

The public release API now requires a live pin instead of caller-created PID/UID fields. It holds that boundary through registry admission, the mandatory gate and delivery, rechecking current process/cgroup identity immediately before sending plaintext after durable authorization/decryption. Sender exit, changed current cgroup, revoke or closed boundaries return no plaintext; already accepted capabilities remain consumed. This is point-in-time leader readback, not an atomic cgroup freeze, all-thread credential proof or achieved confinement.

Observers cap ownership at 128 pidfds. Closing a pin releases capacity; shutdown drains owned handles and concurrent closes join completion without inverting pin/observer locks. Zero-value cleanup does not close unowned descriptors. Callback lock-order/re-entry restrictions and remaining lifecycle/endpoint obligations are documented.

`NATIVE_SECRET_PEER_BOUNDARY.md` records the host-view authority requirement, kernel source basis for the 64-bit cgroup join, tests and residual limits. Isolated real-process fixtures passed pin/readback/exit and public release/replay/revoke/exit-during-admission tests using synthetic kernel events. Additional regressions cover unsafe credentials/views/paths/controls, cap enforcement, concurrent shutdown and bounded special-file reads. No production cgroup or service was changed; only owned disposable test children were started/stopped.

Native Unix transport/challenge validation, protected host-view/policy/catalog loading, actual BPF-to-readback supported-kernel comparison, all-thread/role confinement, incident/health/one-owner gate, denied-request alerting, provider revocation and operational qualification remain required. The full architecture goal stays active. Final repository/build evidence follows below.


Live-boundary review/verification corrections: a broad race run exposed `EINTR` from process readiness polling during the pin-budget scenario. Added bounded interrupted-poll retries that still deny unknown/exited states, with regressions for transient interruption, exit after interruption and exhausted retries. Review also found that plain directory `dup` cleared close-on-exec; root duplication now uses atomic `F_DUPFD_CLOEXEC`, with an actual descriptor-flag regression. Targeted race tests passed after both corrections. Original tests/deadlines were not weakened. Final stable-source repository evidence follows below.

Live-peer milestone final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed after the interrupted-readiness and close-on-exec corrections. Both `/tmp` binaries are statically linked. The passing suite includes isolated real-process pin/readback/release tests, sender exit before delivery, revoke, bounded handle ownership, joined concurrent shutdown, zero-value descriptor safety, unsafe-path/control rejection and signal/exec inheritance regressions. Current-host live fixtures passed without skips in the targeted verbose run. Registry kernel events remain synthetic; no BPF collection, socket challenge/transfer protection, all-thread confinement, independent host-view authority provisioning or supported-kernel matrix is thereby qualified. Existing default-parallel-load timing concerns remain documented; passing package concurrency is capped at two. Native socket/gate wiring and the full architecture goal remain unfinished and active. No installed service, secret, cgroup control or production policy was changed.

## Native secret socket library and client

Added a dedicated Unix-seqpacket server/client exposing only one signed secret release per connection. Opening and request packets require per-message kernel credentials matching the connecting sender. A fresh random challenge follows live pin creation, preventing stale connection data from serving as the request. Fork/inherited descriptor senders are rejected before and after challenge. The client verifies daemon UID and per-message PID/UID. Requests cannot select arbitrary filesystem paths, providers or management methods.

The immutable encrypted catalog has entry/byte limits and must satisfy exact engine authority floor object hashes/purposes. Construction requires the matching live observer boot/view and unprivileged native authorities. Connection, per-UID, burst/rate, request/reply and absolute deadline budgets bound exposure. Ordinary telemetry keeps its 64-KiB packet default; a bounded shared receiver variant supports native prefix-plus-64-KiB binary replies and clears rejected buffers. Received rights/truncation deny; descriptor cleanup is proven through pipe EOF.

The transport clears temporary plaintext packet buffers and never automatically retries. Counters distinguish completed local writes from denials and errors/panics after a write, preserving uncertainty about client receipt. Shutdown joins accept/watchers/handlers and drains pins; replacement files and existing paths are preserved. Capability/catalog mutation and incident-release operations are not available on this socket.

Targeted race tests passed across secret release, runtime protocol and runtime sensor. Real low-privilege subprocess/socket cases cover authorized delivery, replay, wrong purpose/challenge, forked senders, rights/oversize/management rejection, timeout/close, quotas and post-write error/panic semantics. Client tests cover daemon identity/sender changes, maximum replies, descriptor rejection/closure and cancellation. Lifecycle/catalog tests cover ownership-safe cleanup, concurrent stop, immutable ciphertext, dependency rejection and deterministic admission/refill budgets. A race in the initial descriptor-test fixture's writer-FD/close synchronization was corrected; no test was weakened.

`NATIVE_SECRET_SOCKET_PROTOCOL.md` documents the production blockers. In particular, ordinary challenge/SDK writes do not themselves create the fresh post-pin kernel observation required by admission. A real syscall/task probe bridge and readiness gate are still required; positive tests inject that evidence. Production incident/health/confinement/ownership gate, durable denial/incident handling, protected authority/catalog loading, issuance tooling, daemon wiring, XGenStack integration and kernel/load qualification remain unfinished. No running service, cgroup policy or installed secret was changed. The complete architecture goal remains active. Final repository/build evidence follows below.

Native socket milestone final verification: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check` passed. Both `/tmp` binaries are statically linked. The full run includes the native socket/client, runtime packet receiver and existing sensor regressions. Positive native socket cases use real Unix credentials, pidfds and proc/cgroup readback but synthetic trusted kernel generation events; they do not establish actual BPF collection or production readiness. Source inspection confirms the current consolidated BPF programs provide TCP send/receive and selected proc-open events, not a dedicated native-request task probe. Wiring a reliable post-pin measurement producer and requiring its health is the next concrete kernel-side gap; the freshness check must not be relaxed to make the SDK appear ready. Production gate, durable denial alerts, protected configuration/issuance and daemon/XGenStack activation remain unfinished. Default-load timing qualification remains open; package concurrency was capped at two. No installed service, secret, cgroup control or production policy was changed. The complete architecture goal remains active.

## Native kernel task-measurement producer and socket bridge

Added a standalone metadata-only raw-syscall BPF probe plus `pkg/taskprobe`. Explicit PID leases arm an epoch before challenge; the kernel captures TGID/UID/cgroup/group-leader start/event boot times without payloads. Immutable per-epoch insertion avoids torn in-place result consumption. Targets/leases, result storage, TTL, polling and maintenance are bounded. Concurrent PID watches keep independent freshness/expiry and cannot shorten another caller's measurement window. Kernel/map/cleanup/clock failures restrict the source instead of silently accepting stale identity.

The protected loader requires an independently trusted object SHA-256, current boot and regular daemon-owned nonwritable artifact. Exact program/map/resource/byte-order schema checks precede loading. Actual self-measurement is required before Open can report readiness; successful parsing alone is insufficient. No memlock/service settings are changed. All attachment remains explicit; no program was loaded or attached on this shared host.

The socket now requires a healthy matching-boot source at construction/start, arms it before challenge, validates its post-request sample and refreshes registry identity from that trusted boundary. Source health is checked again before plaintext write. Positive probe-only bridge and lost/old/wrong-UID/wrong-birth/during-gate-failure regressions preserve the distinction between fresh identity, durable permission and actual delivery. Test producers remain synthetic and are not production readiness evidence.

Full release tooling freshly builds and requires `xhelix-taskprobe.o` as a third object; limited mode explicitly omits all kernel objects. Offline clang compilation produced all three valid BPF ELFs. Pure ELF parsing validated the compiled task probe schema; packaging regressions passed. Driver race tests cover pending/fresh evidence, immutable results, concurrent watches, budgets, cancellation, expiry, orphan maintenance, failed/malformed measurements, clock regression and sticky health errors. A disposable-kernel integration harness was compiled with attachment disabled and skipped, not counted as actual kernel execution.

`KERNEL_TASK_IDENTITY_PROBE.md` documents the implementation and residual limits. Real verifier/attach/BTF/nonroot/cgroup/kernel-matrix and syscall-overhead qualification, production gate, protected bootstrap/issuance, daemon startup, durable denial/effect records and XGenStack coordination remain unfinished. No installed secret, cgroup control, production policy or running service was changed. The complete architecture goal remains active. Final repository/build evidence follows below.

Task-probe milestone final verification: full `go test -race -count=1 -p 2 ./...` with the compiled object supplied to pure schema tests, `go vet ./...`, CGO-disabled daemon/CLI/standalone-verifier builds and `git diff --check` passed. All three `/tmp` binaries are statically linked. Offline release compilation generated the sensor, LSM and task-probe ELFs; all ten Python release regressions passed. The explicitly disposable kernel test compiled but skipped with attachment disabled, so no live verifier/attach/BTF/task-coordinate/kernel-matrix or overhead assurance is claimed. Driver tests use a memory backend, and positive socket-source tests use synthetic measurements. The native source path is implemented and required by the socket library, while protected daemon bootstrap, production gate, durable denial/effect records, issuer tooling, XGenStack coordination and live qualification remain unfinished. Passing repository race concurrency stays capped at two because of the earlier documented default-load timing concerns. No service, cgroup control, installed secret or production policy was changed. The complete architecture goal remains active.

## Cancellable native release admission

Changed the mandatory gate callback to supply its policy context, intersected
with the original caller context. Both authorities are checked synchronously
around identity validation, durable authorization, decryption, final live-peer
readback and transport admission. The earlier deadline wins; nil admission
contexts deny and a background policy cannot erase caller cancellation. The
durable journal receives the combined cancellation context.

Delivery callbacks now carry that context. Native seqpacket writes check it and
expire their write deadline on withdrawal; the interrupt callback joins before
handler return. Post-authorization failures keep the grant consumed. A successful
kernel write remains potentially delivered even if cancellation races it; no
retraction or remote-receipt guarantee is inferred.

Targeted race regressions passed for nil/expired/canceled policy, canceled caller
with background policy, synchronous cancellation checks, earlier deadlines,
post-commit and final pre-delivery withdrawal, withdrawal during authenticated
decryption with plaintext clearing, and an actual saturated Unix-seqpacket queue
whose pending write is interrupted. Existing gate misuse, transport, identity,
replay and lifecycle regressions remain enabled. Vet and CGO-disabled static
daemon/CLI builds passed. Full repository race verification is pending below.

This implements the cancellation plumbing, not durable native holds, signed
ownership leases/recovery or a production health/confinement gate. Existing
learning incidents retain their documented learning-only meaning. Protected
bootstrap, daemon activation, XGenStack enforcement ownership and live kernel/
performance qualification remain open. No running service, installed secret,
production cgroup/policy or deployment was changed; the full goal remains active.

Cancellable-admission final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
passed (log: /tmp/xhelix-admission-context-race.log), as did
`go vet ./...`, CGO-disabled daemon/CLI builds and `git diff --check`.
Both /tmp binaries are statically linked. The targeted secret-release race suite
passed after the decryption-withdrawal regression was added. Ten repeated race
runs of the cancellation, post-acceptance, decryption-clearing and saturated
real-socket cases also passed. No deadlines/assertions were weakened.
Full-suite package concurrency remains capped at two; previously recorded
default-load qualification concerns remain open. Kernel integration attachment
was disabled, and this milestone adds no live-BPF or production containment
qualification. Durable native ownership/holds and the complete production gate
remain the next required implementation work; the architecture goal is active.

## Durable native ownership, holds and guarded engine composition

Added `pkg/nativecontrol` with bounded, signed exact node/boot/resource/object/
controller-instance ownership leases, local resource/controller signer floors,
expected state revision/hash and monotonic replacement generation. Recovery keys
are separate from ownership keys, including alias/key reuse rejection. New
resources default unavailable; old-boot ownership cannot release. Renewals do
not extend an in-flight admission's old deadline.

Native host/application/optional-role holds span process lifetimes, versions and
boots. Trusted local detector/control operations persist actor, reason and stable
evidence identity; replay cannot reopen recovered holds. A distinct signed,
time-limited recovery must name the exact hold and current state revision/hash.
These controls remain separate from baseline learning-only incidents.

Valid restriction/ownership withdrawal cancels affected admissions before
persistence, with no mutex held across application delivery. Failed/ambiguous
writes, lost custody, backward clock movement and retained-history exhaustion
restrict the store and cancel all admissions. An active-session marker is durable
before Open succeeds and retained after failed/unclean sessions. Restart cannot
silently resume an old permissive state following failed hold persistence.
Audited session recovery tooling is not yet implemented.

The store pins a private directory, rejects symlink traversal and unsafe/special/
hardlinked files, bounds reads/state/history/admissions, serializes writers and
uses file+directory sync with atomic rename. Missing initialized state denies.
Clean shutdown cancels/joins callbacks, persists a wall-time checkpoint and only
then clears the session marker/releases the writer lock. Caller timeout retains
the lock while callbacks remain. Local stamps/checksums and clock checkpoints
are not independent anti-rollback or trusted-time authorities.

Added `secretrelease.AuthorityGate`: it matches store and observed node/boot,
derives app scope from authenticated workload identity and exact resource/object
from the signed grant, and preserves ownership cancellation through a separate
mandatory health/confinement guard. No permissive production guard or daemon
activation was added. Existing gate nil/typed-nil validation is shared.

Targeted race tests passed after stable cancellation-cause corrections. Coverage
includes exact/default-deny ownership, floors/signatures/replay/generation,
separate recovery, holds/reboot/restart, invalid commands not canceling admissions,
transfer/shortening/renewal, failed and ambiguous persistence, custody changes,
unsafe/special/oversized state, clocks, closing writer retention, immutable
snapshots, nested calls/panic cleanup, active limits and retained-history
saturation. Engine tests cover an inner guard erasing its input context, holds
before/during admission and after durable grant acceptance; an accepted grant
stays consumed when release is withdrawn.

`NATIVE_RELEASE_AUTHORITY_FENCE.md` records invariants and limits. Actual detector
policy/hold wiring, verified all-thread confinement, qualified health, protected
bootstrap/issuer/CLI, audited session/history recovery, durable denial/effect
records, XGenStack/Guardian/deployer coordination, provider revocation,
independent anchors and live kernel/crash/load qualification remain open. The
full architecture goal remains active; nothing was deployed and no running
service, installed secret or production cgroup/policy was changed. Full repository
and build results follow below.

Native-authority milestone final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
passed (log: /tmp/xhelix-native-authority-race.log), as did
`go vet ./...` (log: /tmp/xhelix-native-authority-vet.log),
CGO-disabled daemon/CLI/standalone-verifier builds and `git diff --check`.
All three /tmp binaries are statically linked. Targeted nativecontrol and
secretrelease race suites passed after the stable deadline-cause correction; an
additional nativecontrol race run including ambiguous post-write confirmation
passed (log: /tmp/xhelix-native-authority-targeted.log). Tests/assertions were not
weakened. Package concurrency remains capped at two, leaving the earlier
default-load qualification issue open. Live BPF attachment was disabled; no
power-loss, external-controller, all-thread-confinement or production readiness
claim follows from these runs. Libraries and tests are implemented; the new
authority path is not activated in daemon startup. The full architecture goal
remains active and no deployment/running-service changes were made.

## Signed offline native-session repair and operator commands

Implemented `InspectSession`, `SignSessionRecovery` and `RecoverSession` with
exclusive offline custody, exact state/session review binding, independent
recovery signatures and durable receipts. New session markers carry random
nonces, node/boot, starting hash and timestamp. The exact original target-only
marker remains explicitly identifiable/recoverable as legacy format.

Repair preserves existing holds and owner records, adds a conservative host hold
for potentially unpersisted incident restrictions and advances ownership epoch.
Old leases cannot authorize release afterward; separate signed hold recovery and
fresh increased-generation ownership approvals are necessary. Optional zero
epoch/absent receipt fields preserve original signature/state-hash encoding.
Startup revalidates receipt signatures, required protective holds and epoch
history. Recovery never guesses missing/corrupt security state.

State sync/rename precedes exact session-marker removal. A same-approval retry can
finish/confirm an already committed repair after lost write/clear confirmation,
without duplicating holds or epochs, but cannot clear a newer nonce/session or
operate after approval expiry. Receipt/history limits fail closed without
eviction. Clock-before-checkpoint/session checks remain conservative local
evidence, not an independent time authority.

Added `xhelixctl native-authority session inspect|approve|recover`. Inspection
does not initialize missing state or start a session; a live writer is refused.
Approval signs only explicit reviewed revision/state/session hashes and performs
no target mutation. Recovery takes signed artifacts and preserves restrictions.
Protected, bounded no-symlink/nonblocking regular-file readers enforce private
file/directory custody for policy/review/approval/key artifacts. Key consistency
and private-buffer clearing are checked; the private key remains local.

Targeted race suites passed for nativecontrol, secretrelease and xhelixctl.
Regression cases include unpersisted hold write followed by repair, independent
key separation, stale/substituted/expired/future approvals, replay against a newer
session, original-hold preservation, epoch/generation reapproval, before/after
write/clear failures, receipt reload/tampering, legacy sessions, read-only/live
writer behavior, unsafe/oversized/special artifacts, key consistency and complete
CLI inspect/approve/recover flow. No tests/assertions were weakened.

`NATIVE_RELEASE_AUTHORITY_FENCE.md` documents format, workflow and remaining
requirements. Ownership/grant issuance, ordinary native hold-release CLI, archive/
migration, production detector/health/confinement wiring, daemon startup and
XGenStack coordination remain incomplete. No running service, deployed policy,
installed secret or production directory was changed. The full goal remains
active; repository-wide verification follows below.

Signed-session-repair milestone final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
passed (log: /tmp/xhelix-session-recovery-race.log), as did
`go vet ./...` (log: /tmp/xhelix-session-recovery-vet.log),
CGO-disabled daemon/CLI/standalone-verifier builds and `git diff --check`.
All three /tmp binaries are statically linked. The /tmp CLI's
`native-authority session --help` exposes inspect/approve/recover without
touching a store. Final targeted race suites passed for nativecontrol,
secretrelease and xhelixctl after session-clock/hash consistency checks and CLI/
artifact regressions. No deadlines/assertions were weakened. Passing full-suite
package concurrency remains capped at two; the earlier default-load timing
qualification concern remains open. Failure stages are injected around actual
local persistence calls, not physical power-loss experiments. Live BPF attachment
was disabled. No daemon startup/native service activation, deployment, production
policy/secret mutation or installed-service operation occurred. The full
architecture goal remains active.

## Requirement-count progress audit — 2026-11-15

Re-audited against the full agreed design using the frozen 96-item checklist in `BEHAVIOR_ENGINE_PROGRESS_AUDIT_2026-11-15.csv`. Completed: 40; partial: 47; missing: 8; unverified: 1. Strict completion is 40/96 = 41.666667% (41.67% rounded), with no partial credit. This supersedes the previous rough 50% estimate. See `BEHAVIOR_ENGINE_PROGRESS_AUDIT_2026-11-15.md` for scoring scope, source findings and limitations. These are equal-weight requirement counts, not an objectively exact engineering-effort or security-strength measure. The new native health work is partly implemented and targeted-tested, but its timing-budget review and final whole-worktree verification remain open; the missing old verification handles/incomplete log are not accepted as a pass. Nothing deployed; full goal remains active.

## Required-source native health and joined controller custody

Implemented `pkg/releasehealth`: explicit bounded trusted sources, repeated clean
startup checks, boot-time freshness and check-duration budgets, sticky failure,
in-flight context withdrawal, safe bounded fault categories, owned source and
fault-sink workers and joined callback shutdown. Raw provider error strings and
panic values are not serialized into health telemetry. Timing configuration now
requires two check budgets plus a poll interval to fit strictly inside TTL,
because observations age from check entry. Defaults remain 200-ms polling, 2-s
freshness, 500-ms check budget and 2-s initial healthy interval. Performance and
scheduling/load qualification remain open.

Added `secretrelease.NewNativeGate` composing signed native authority, required
source health and a separate mandatory confinement guard. Sources cover the exact
task probe, workload registry, peer observer and authority store, plus explicit
startup extensions. Engine, socket, pin, observer, registry and probe affinity
checks reject substituted dependencies. No permissive production confinement
implementation or daemon activation was introduced.

A first validated health fault cancels admissions and persists a native host hold
with safe source/category/boot metadata. Fresh healthy controllers remain blocked
until independently signed hold recovery. Lost/failed fault persistence makes the
owned store unclean, preserving signed session repair rather than restarting with
older permission. Ordinary learning incidents retain their learning-only scope.

Registry NativeHealth is an immutable atomic readiness projection, avoiding a
recursive read lock while release retains registry ownership. Unchanged healthy
events do not allocate another projection. Registry and peer observer readiness
withdraw before their closing write locks are obtained, so retained release locks
cannot hide closing state. Actual live-peer readback and kernel evidence remain
separate obligations; these flags do not attest modules or all threads.

Native authority dependencies retain the store's process lock until controller
work joins. Store Close requests controller shutdown, waits for pending source/
admission/fault work and permits a retained dependency to mark an unrecorded
restriction unclean during closing. Normal owner cancellation is checked directly
as well as through asynchronous Done forwarding; planned shutdown does not
invent a health incident in that propagation gap.

Targeted race suites passed across releasehealth, nativecontrol, workloadidentity
and secretrelease after timing validation. Coverage includes unknown/warming/
stale sources, clocks, panic/timeout, sink failure, telemetry redaction, blocked
source ownership, immutable status, admission/dependency limits, queued closing
writers, allocation stability, inner guard context replacement, post-authorization
withdrawal, persistent holds across healthy replacement, signed recovery,
dependency affinity and clean store shutdown. An initial persistence test did not
reach persistence because its intent lacked independent observation; the fixture
was corrected to supply that prerequisite, not to weaken the engine or assertion.

`NATIVE_RELEASE_HEALTH_GATE.md` records semantics and residual limits. Complete
protected-source selection, production confinement, bootstrap/readiness/API wiring,
IOC admission, verified effects, XGenStack coordination and live kernel/load/
independent assurance remain open. The first broad verification attempt lost its
process handles and has an incomplete log; it is not counted. Final stable-source
repository/build evidence follows below. No running service, installed secret,
production cgroup/policy or deployment was changed. Full goal remains active.

Native-health milestone final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
passed (269 package-result lines; log: /tmp/xhelix-native-health-final-race.log).
`go vet ./...` passed (log: /tmp/xhelix-native-health-final-vet.log), as did
CGO-disabled daemon/CLI/standalone-verifier builds and `git diff --check`.
All three /tmp binaries are statically linked. The final targeted race suite
passed (log: /tmp/xhelix-native-health-final-targeted.log). No deadlines or
assertions were weakened. This supersedes the lost-handle/incomplete broad run,
which is not counted. Passing package concurrency remains capped at two; default
CI-load timing qualification remains open. No BPF attachment, deployment, live
service/secret/cgroup/policy changes or production confinement qualification
occurred.


Frozen checklist update: G07 advances from partial to complete for the bounded
required-source health/controller component. Counts are now 41/96 complete
(42.708333%, 42.71% rounded), 46 partial, 8 missing and 1 unverified.
The denominator and requirement IDs are unchanged. Native daemon bootstrap and
verified confinement remain G08 partial; live operational qualification remains
open. The full architecture goal is active. Next baseline gap confirmed in source:
the daemon IOC callback always returns false and the legacy observation entrypoint
only invokes the hook for SHA, never its destination-IP argument. Correcting it
requires trusted indicator provenance, explicit unknown/freshness handling and
engine-to-alert proof; attacker-extracted candidate strings must not be treated
as confirmed malicious indicators.

## Real negative-IOC admission hook and CIDR correctness

Replaced the unconditional-false daemon callback with configured intel-manager
lookups for exact operator-approved SHA-256 hashes and network destinations.
Added bounded all-or-nothing approved-hash import and trusted static-policy
loading with optional `sha256` entries. Absolute protected paths replace the
working-directory fallback; bounded nonblocking no-symlink regular-file reads,
strict schema/version/document validation and validated IP/hash inputs avoid
partially importing malformed policy. Attacker-extracted candidate strings are
not automatically upgraded to malicious assertions.

Autobaseline now supplies destination IP, including IPv6 and hashless network
observations. Known matches reject recording and emit the daemon's class-1 poison
signal. Alert callbacks are outside the baseline lock. IsKnown rechecks current
negative intelligence so a newly listed indicator cannot retain old familiarity.
Pipeline exclusions precede familiarity and survive to hourly/recorder admission;
the independent final learning gate checks configured intel even when legacy
autobaselining is unavailable and checks hashes on unprojected event shapes.
Excluded evidence remains observed rather than being erased or treated normal.

Corrected network-feed CIDRs that previously matched only their base address.
Bounded prefix lookup covers interior IPv4/IPv6 hosts without expanding networks.
HTTP read/parse now occurs outside the hot lookup mutex; malformed/canceled/
oversized feeds cannot partially commit or pin event lookups behind a slow body.
Previous negative evidence is retained on refresh failure. Retirement, stale
reassignment and downstream exact-IP enforcement are explicitly not solved by
that retained negative cache.

Targeted race tests passed for intel, autobaseline, pipeline and daemon packages.
New regressions cover approved hash normalization/atomicity/capacity, strict and
unsafe static files, real daemon callback lookup, IPv4/IPv6 and hashless rejection,
post-seal familiarity denial, callback reentry, excluded hourly visibility,
legacy-manager absence, CIDR interiors and a stalled or malformed feed.
`BASELINE_IOC_ADMISSION.md` documents exact trust boundaries and remaining work.
A no-match is not a health or benignity verdict. Missing/stale required-source
promotion policy, per-source retirement, remote authenticated catalogs and full
hash instrumentation remain open; A11 is partial rather than complete. No host
IOC hunt, cleanup, running-service or production policy/deployment change occurred.
Full repository verification follows below.

IOC callback review correction: the older binary-swap callback also held the
autobaseline write lock. It now executes after unlocking, with a dedicated
re-entry regression; Observe retains its documented sequential no-op behavior in
detect/off mode. Final targeted races passed after this correction. The earlier
broad run passed before that final callback change and is not used as final-source
verification; the stable final run is recorded below after completion.

Frozen checklist A11 moves missing -> partial, preserving all 96 requirement IDs
and no partial-credit scoring. Counts remain 41 complete (42.708333%), now
47 partial, 7 missing and 1 unverified. The real callback replaces the stub but
does not complete the source-health/promotion lifecycle.

IOC negative-admission milestone final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
passed after the callback correction (log:
/tmp/xhelix-admission-ioc-final-race.log). `go vet ./...` passed
(/tmp/xhelix-admission-ioc-final-vet.log), as did final targeted race tests
(/tmp/xhelix-admission-ioc-final-targeted.log), CGO-disabled daemon/CLI/
standalone-verifier builds and `git diff --check`. All three /tmp binaries are
statically linked. No deadlines/assertions were weakened. The package-concurrency
cap leaves earlier default-load timing qualification open. No installed service,
production policy/indicator file, secret, network enforcement or deployment was
changed. Tests used reviewed fixture indicators and local temporary resources,
not manual threat hunting. A11 remains partial for its stated unfinished
source-health/promotion obligations; the full architecture goal is active.

## Required-intelligence admission and signed-review evidence

Added explicit `baseline.required_intelligence` policy with bounded unique source
names and age limits. Daemon learning, aggregator/recorder admission, legacy
sealing and baseline approval now apply the same readiness policy. Required
sources remain required when intelligence is disabled or no manager exists.
Missing, unqualified, failed, expired, closed and clock-invalid sources cannot
count as clean new learning. Observations are retained with learning exclusions.
No new mandatory source is silently imposed on existing configurations.

Source metadata is published atomically with successful bounded negative-cache
imports. Retrieval start wall/boot time establishes feed age; empty/comment-only
and malformed responses fail without partially changing indicators. A failed
refresh preserves old negative evidence for detection but blocks required-source
admission. Clock regression latches an unavailable state. Protected static v1
policy remains negative-only; v2 requires reviewed/expiry dates and revision.
Reopening old static policy does not renew its dates. Revision rollback/conflict
and mutated loader snapshots fail, mark the source unavailable and cannot
partially import IP/hash indicators. Cross-restart independent rollback anchors
are not supplied by this in-memory revision fence.

Review fingerprints bind required policy and exact source content/revisions into
candidate hashes and signed profile verification. Approval rechecks evidence
before persistence, including transitions from optional empty evidence, and
rejects changed or missing evidence. Empty optional stamps preserve old signed
encoding. Existing approved contracts remain independently loadable; readiness
is not a retroactive assertion about their original history. Root-local
`behavior.intelligence` and `xhelixctl behavior intelligence` expose bounded
readiness/blockers without catalog contents, URLs or raw refresh errors.
See `BASELINE_REQUIRED_INTELLIGENCE.md` for configuration and limitations.

Regressions cover required/optional manager absence, configuration duration
parsing, source success/failure/expiry, retained negatives, atomic malformed
refreshes, wall/boot clock failure, closed manager, static validity and rollback,
changed signed-review evidence, pre-persist transitions, signature tampering,
and operator CLI status. Targeted race tests passed; final repository checks
are recorded separately once completed. No installed daemon, policy file,
network enforcement or production configuration was changed.

A11 remains partial: historical per-window source-health provenance, indicator
retirement/reassignment and independently authenticated/anchored source policy
remain unfinished. Frozen checklist totals stay 41 complete / 96 (42.708333%).
Current readiness must not be presented as proof of a clean historical training
interval or as full end-to-end enforcement maturity.

Required-intelligence milestone final verification: full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...` passed
(`/tmp/xhelix-required-intel-final-race.log`), including the final daemon gate,
CLI and signed-evidence regressions. `go vet ./...` passed
(`/tmp/xhelix-required-intel-final-vet.log`). CGO-disabled daemon, CLI and
standalone verifier built at `/tmp/*-required-intel-final`; `file` confirmed all
three statically linked. `git diff --check` passed. The package-concurrency cap
does not establish default-load timing, sustained overhead or live supported-
kernel qualification. Required historical provenance and other full-goal gaps
remain open; no completion credit was added and the full goal remains active.

## Historical per-observation learning provenance and policy migration fence

Required-source collection now attaches bounded `learning_evidence` coverage to
retained hourly windows through a trusted callback. Policy/source fingerprints,
contribution count, observation time bounds and sticky rejection survive JSONL
storage. Event tags cannot mint the marker. Parent-child derived contributions
receive the same qualification. A separate 384-byte admission reserve covers
the bounded metadata; capacity failure excludes learning and records incomplete
evidence. Local source-policy metadata is omitted from cohort uploads.

Failure, source/policy fingerprint transitions or missing evidence cannot be
healed by later clean observations in that retained window. A successful refresh
also conservatively excludes its transition window. History rebuilds and live
scoring reject markerless/malformed/mismatched required-policy evidence; the
shared window gate also prevents secondary rate/database training. New policy
requirements cannot retroactively warm up from old observations. Existing signed
contracts remain independently loadable. Frozen observation proposals bind the
required policy into their immutable IDs; old pending proposals cannot bypass a
new source policy. Empty optional-policy fields preserve previous encodings.

Successful source import now records qualification time separately from review/
retrieval freshness time. New qualification cannot retrospectively authorize
queued event learning or an authenticated request/job that began before every
required source qualified. Subsequent source refresh/requalification therefore
conservatively excludes affected in-flight execution reports. This also protects
the shared legacy/recorder admission gate from delayed-event qualification.

Targeted race regressions passed for collection, parent contributions, fixed
memory-budget exhaustion, missing callbacks and forged tags, sticky source/policy
changes, persisted/restarted history, malformed counts/times/hashes, proposal
policy migration, signed-evidence callback requirements, and delayed/in-flight
observations. One initial test incorrectly expected a single-class verdict under
the multi-class defaults; its fixture now explicitly configures single-class,
one-observation detection, retains the original denial assertions and additionally
checks that unqualified windows cannot inflate support or introduce permissions.
No production assertion or deadline was weakened.

This is local per-observation provenance, not independently attested continuous
source health or resistance to a privileged history writer. Catalog archives,
retrospective negative-IOC promotion checks, interval coverage across observation
gaps, retirement and independent time/rollback anchors remain open. A11 remains
partial and no frozen-checklist completion credit is added. Final repository
verification follows when its running checks finish. No deployment, live service,
production policy or host-enforcement change occurred.

Audit scope clarification: A11's frozen criterion is the real IOC rejection
callback during initial admission. Its remaining completion blocker is current
negative-intelligence reevaluation for historical/proposal admission, rather than
using only the catalog that qualified collection. Independent attestation,
retirement and time/rollback work remain broader architecture obligations; they
must not silently expand this single checklist criterion. The companion CSV now
states that narrower, criterion-relevant blocker explicitly; its status and the
96-item denominator are unchanged.

Historical learning-provenance milestone final verification passed:
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
(`/tmp/xhelix-learning-provenance-final-race.log`), `go vet ./...`
(`/tmp/xhelix-learning-provenance-final-vet.log`), and `git diff --check`.
CGO-disabled daemon, CLI and standalone verifier built successfully at
`/tmp/*-learning-provenance-final`; all three are statically linked. The final
full run includes the strengthened allocation-window and required-policy
validation checks. No default-load, sustained-performance or real BPF/kernel
qualification is inferred from these results. The 96-item checklist stays at
41 complete, 47 partial, 7 missing and 1 unverified; the full goal remains active.

## Current negative intelligence at historical and final permission admission

The daemon's persistent scorer now receives real negative-admission and catalog-
revision callbacks at construction when intelligence is enabled. Initial history
loading is deferred until the manager is initialized; a missing or closed bound
manager cannot silently qualify history. Per-candidate checks evaluate observed
hashes and exact IP destinations against one locked catalog view. Existing
required-source readiness/provenance gates remain independent.

Historical warmup/features, live-window learning and proposal construction reject
current negative matches. Process-local catalog revisions fence long scans against
mixed views. Newly imported IP/hash/prefix negatives advance the fence; duplicates
do not. Exhaustion denies admission before mutation and retains previous negatives.
Legacy AddStatic import is now bounded and capacity-atomic. Failed feed/static/hash
imports preserve prior negative evidence. This local epoch is not an independent
cross-restart rollback anchor.

Frozen proposals are rechecked before admission; current candidate review and
approval persistence independently recheck the final permissions. A stale signed
grant, direct local approval or unsigned feedback cannot bypass new negative
intelligence. Signed production policy also rejects legacy MarkBenign mutation.
Feedback rejection preserves the candidate. Reviewed removal of a newly listed
endpoint can produce and commit a clean signed replacement; the engine does not
silently revoke or rewrite an existing signed contract on a catalog refresh.

Profiles retain at most 256 distinct contributing artifact hashes in the optional,
signed `observed_shas` field. Hash evidence survives reload and detached proposal/
review copies; malformed/overflowed evidence blocks approval. Collector windows
retain own executable hashes separately from newly recorded related child hashes.
This preserves the child-to-parent negative signal without falsely identifying a
child hash as the parent's executable. Related maps obey normal feature/memory
bounds and are omitted from cohort uploads. Old envelopes without the new optional
field preserve their encoding; absent instrumentation is not invented or described
as proof of benignity.

Negative admission requires exact destinations. CIDR cohort-only history cannot
qualify exact network permissions under the configured checker. IPv4, IPv6, mapped
IPv4 and feed prefix interiors are handled; a Unix-like protocol cannot conceal a
network destination. Ordinary Unix peers remain separately recognized. The full
policy and limits are documented in `BASELINE_NEGATIVE_PROMOTION.md`.

Targeted race regressions passed for late hash/IP listings, historical support,
frozen proposals, mixed-catalog scans, stale signed grants, transitions before
persistence validation, signed artifact-evidence tampering, bounded hash retention,
related child artifacts, feedback bypass, signed endpoint removal, revision
exhaustion, missing/closed manager and actual daemon callback binding. Initial new
test compilation/fixture errors were corrected without weakening production checks,
existing assertions or deadlines. Full repository verification follows below once
its running checks finish. No deployment, host threat hunt, remediation, production
policy, credential or live kernel-enforcement change occurred.

This closes A11's remaining implementation path within its frozen real-IOC-admission
criterion, subject to the final verification record. Independent source attestation,
retirement/reassignment, source archives and time/rollback anchors remain separate
unfinished architecture work. A no-match never proves benign behavior or complete
instrumentation; checks qualify the decision boundary rather than freezing remote
catalogs or guaranteeing future safety. The overall implementation goal remains
active.

Current negative-admission milestone final verification passed:
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`
(`/tmp/xhelix-negative-promotion-final-race.log`), `go vet ./...`
(`/tmp/xhelix-negative-promotion-final-vet.log`), and `git diff --check`.
CGO-disabled daemon, CLI and standalone verifier built at
`/tmp/*-negative-promotion-final`; all three are statically linked. The final
full race run includes the signed endpoint-removal commit and child/protocol
regressions. No test deadline or existing production assertion was weakened.
Default-load timing, sustained performance and live supported-kernel qualification
remain unverified and receive no completion credit.

A11 now changes partial -> complete within its frozen real-IOC-admission scope.
The unchanged 96-ID checklist has 42 complete, 46 partial, 7 missing and
1 unverified: 42/96 = 43.75%. Broader source custody, continuous health coverage,
retirement, attribution, XGenStack integration and native enforcement obligations
remain in their existing architecture/checklist scope. This milestone is not full
architecture completion; the original full implementation goal remains active.

## Four-agent attribution, scope and confidence milestone

At the user's explicit request, implementation is now performed with three
specialist agents alongside the root integrator (four total, the available session
limit), using separate file ownership and independent review. This preference
continues for subsequent implementation work; final integration checks remain a
shared-tree responsibility. No deployment, installed-service modification,
manual host threat hunt, remediation, git staging/commit/push or third-party code
import was performed.

Production learning no longer becomes permissive when workload identity is
disabled. Qualified typed deployment/process scope is mandatory in the daemon,
pipeline, aggregation admission and persistent scorer. Heuristic/raw labels stay
explicitly unknown and cannot supply baseline familiarity, warmup support,
observation proposals or new permission approvals. Typed app/tenant/version/role
wins over conflicting tags. Native process evidence cannot invent request,
module or maintenance labels. Authenticated adapter context remains explicitly
reported rather than independently attested module identity.

Runtime stage, source learning authorization and clean-end eligibility are checked
consistently. The assessment's private qualification bit cannot be restored from
JSON or minted through a public status flag. Unknown attribution is distinct from
known-but-ineligible source context and from unavailable reference models. Separate
admission counters and `behavior.learning` / `xhelixctl behavior learning` expose
the policy and exclusion state without claiming workflow/sensor coverage. Unknown
or reference-free observations no longer emit invented behavioral deviations.
Derived parent records cannot borrow a child's authenticated subject.

Legacy host-wide baselines now run in diagnostic `record` mode in the daemon:
old seals do not grant application familiarity, no silent-monitor tag is implied,
and automatic/manual seals cannot authorize those records. Incoming familiarity/
observe tags are cleared. Retention is bounded across observation, database load
and review: default 4096 images, 256 behaviors/image, 65536 total behaviors,
64 SHA variants/image and 32 MiB conservative key/entry accounting. Loss is visible
and sticky, does not grant familiarity or sealing, and persists through the existing
flush transaction. There is no new session protocol or pre-flush crash-loss proof.
Accounting is not a total Go/SQLite/daemon heap or sustained-performance guarantee.

Recorder scopes preserve authenticated tenant/version/role/generation, authoritative
app identity and native process fidelity. Concurrent scopes cannot merge through
a shared app/chain label; later exclusions retract bounded matching chains. Old
synthesis refuses to flatten scoped process/runtime records. BRP matching now clamps
all tiers to declared confidence, and runtime envelope authority defensively rejects
unprofiled/unknown/invalid confidence. Hard invariants remain independent. The
role-only BRP egress adapter reports its missing scoped capability; after existing
floors the guard routes it to Verify instead of granting declared-peer credit or
falling back to permissive empty-source behavior. Full scoped authorization and
verified default-deny effects remain E05/E06 work.

Existing baseline directories now undergo checked no-symlink traversal and
ownership/mode validation before creation or use. Load, review and proposal scans
apply the helper. Unsafe existing directories are rejected, not repaired. Tests
executed foreign-owner rejection cases; a non-Linux stub compiled. This is
point-in-time directory custody, not individual-file authentication, retained read
FDs, independent source provenance or rollback resistance.

The optional IP reputation component no longer calls any HTTP 2xx a malicious
listing. Bounded provider-specific parsing checks returned IP identity, evidence,
JSON ambiguity/size/depth, context/deadline behavior and redirect policy. Suspicious
VT evidence remains separate; AbuseIPDB confidence is data, not an automatic deny
threshold. Default-off makes no network calls. This package still has no production
call sites; no outbound reputation behavior was newly enabled. The implementation
was independent, using official provider schemas; VectorOne code was not imported.

The newer architecture reconciliation is now concrete:
`ARCHITECTURE_REQUIREMENT_CROSSWALK_2026-11-15.md` maps nine addenda's substantive
families to 64 existing checklist IDs and identifies U01-U11 specificity/proof gaps.
It does not claim every normative sentence has an independently verified acceptance
record. `ATTRIBUTION_LEARNING_ADMISSION.md` and `ATTRIBUTION_CONFIDENCE_REVIEW.md`
describe the implementation and boundaries. Frozen counts remain 42 complete,
46 partial, 7 missing and 1 unverified (43.75% of 96), not an independently measured
percentage of all expanded architecture detail. C05 remains partial for the broader
source-history/provenance and integrated-surface obligations; no premature credit
is granted. D07 wording now reflects its real remaining provider/instrumentation
work rather than the already fixed binary-admission callback.

## Joined-tree verification for the four-agent milestone

Final `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...` passed
(`/tmp/xhelix-attribution-team-final-race.log`). `go vet ./...` passed
(`/tmp/xhelix-attribution-team-final-vet.log`). CGO-disabled daemon, CLI and
standalone verifier built at `/tmp/*-attribution-team-final`; all three are
statically linked. `git diff --check` passed. Package checks also passed for the
reputation parser, recorder/synth, BRP confidence, egress unavailable-scope handling,
directory custody/ownership, model qualification and legacy retention bounds.
An intermediate compilation observed an in-progress Limits declaration during
parallel editing; it is excluded as stable-source evidence. The final broad run
used the source-frozen joined tree and supersedes intermediate attempts. No
production assertion or test deadline was weakened. Default-load timing,
sustained performance, independent adversarial assessment and live supported-kernel
qualification remain open. The original full architecture goal remains active.

## Python/Node SDK milestone — joined verification pending

The source tree now includes `sdk/python` and `sdk/node`, with real Linux Unix
packet transport, per-packet daemon credential checks, Go-compatible Ed25519
canonical frames, exact uint64 handling and explicit request/job/operation/end
handles. These are authorized-source **reported** contexts, not native module
attestation, secret/database enforcement or proof of complete operation coverage.
Python supplies best-effort context managers/secret observation; Node supplies
explicit async secret/database/HTTP completion APIs. PHP and Java remain absent.
See [SDK architecture and evidence](RUNTIME_SDK_INTEROPERABILITY.md).

Protocol/uncertain-ACK failures invalidate old executions without replay. Node also
latches metadata/capacity/enqueue/deadline failure, rejects pending/ready work,
clears timers and terminates its worker. Enqueue-to-result deadlines include worker
readiness and queueing; a shared abort flag gates queued sends. Python bounds lock
admission/I/O, invalidates handles on failure and rejects inherited reporters after
fork without using inherited synchronization. An already transmitted packet may
have been accepted; neither SDK relabels uncertain delivery as clean completion.

Current-source Python 15 and Node 23 regressions passed with exit 0
(`/tmp/xhelix-python-sdk-joined-final.log`,
`/tmp/xhelix-node-sdk-joined-final.log`). Strict race-enabled raw receiver interop
passed (`/tmp/xhelix-sdk-strict-prepipeline.log`): Go-compatible signatures,
real child credentials, replay rejection, authenticated reported scope and logical
secret-contract deviation/exclusion. Bindings use synthetic registry observations,
not actual eBPF attribution. Joined pipeline regression and current milestone broad
race/vet/static-build verification remain pending. Older final broad passes above
cover their earlier source snapshots. CI now configures `runtime-sdks` with required
foreign-prerequisite interop mode; local YAML parsing does not establish remote CI
success or a required branch-protection status.

Custody clarification superseding the earlier directory-only paragraph: individual
baseline and proposal-history reads now pin checked directory/file descriptors,
validate regular-file ownership/mode/link/size and use bounded readers. Later reads
do not reopen the unrelated history pathname. Trusted writers/existing writable
FDs can still mutate an inode; writer transactions, independent provenance,
multi-file snapshot isolation and rollback/root-compromise resistance remain gaps.

C09 changes missing → partial only. The unchanged 96-ID audit now has 42 complete,
47 partial, 6 missing and 1 unverified; completion remains 43.75%. No deployment,
installed-service change, host threat hunt, remediation or native enforcement
activation occurred for this milestone. The full architecture goal remains active.

Python install metadata is present and CI configures package installation plus an
import outside the source directory. Local pip/ensurepip/wheel tools are absent;
installation/wheel validation and remote CI remain pending rather than implied by
the source-tree Python unit-test pass.

## Joined SDK pipeline and Go lifecycle verification

The actual Python/Node receiver outputs now pass through the real pipeline,
aggregator and persistent incident scorer in the strict interoperability suite
(`/tmp/xhelix-runtime-sdk-pipeline-interop-race.log`, exit 0). Normal sessions
complete without alerts/restrictions; unauthorized secret attempt/result metadata
emits two detect/log alerts, coalesces into one incident with both report hashes,
and excludes affected baseline windows. Restrictions survive scorer restart and
deployment version changes without crossing tenant scope. Native observations in
these fixtures remain synthetic; no deployed sensor or resource-blocking effect
is proven.

The Go reporter now invalidates an execution after every reporting failure and
consumes successful completion handles. Queueing, connection setup and ACK share
one timeout; active cancellation interrupts socket waits and callback shutdown is
joined before connection reuse. Targeted race and vet passed
(`/tmp/xhelix-go-reporter-invalidation-{race,vet}.log`). Business wrapper outputs
remain unchanged. Already accepted reports cannot be recalled; a caller-provided
OnError callback remains outside the telemetry deadline.

Current-tree vet passed (`/tmp/xhelix-runtime-sdk-final-vet.log`); daemon, CLI and
verifier built CGO-disabled and were checked statically linked
(`/tmp/xhelix-runtime-sdk-final-static.log`). The full strict-foreign-SDK race
suite is still running; no broad-suite pass is claimed here yet. Python source
distribution build succeeded and includes the module/metadata
(`/tmp/xhelix-python-sdk-sdist.log`); wheel/install testing remains pending due
to absent local packaging tools. No deployment or running-service change occurred.

## SDK milestone final verification

The full joined Go race suite completed with terminal exit 0:
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`
(`/tmp/xhelix-runtime-sdk-final-race.log`). This supersedes the preceding pending
broad-suite statements. Vet passed and three CGO-disabled static binaries built
as recorded above; final whitespace checks passed. No assertion or test timeout
was weakened. Package concurrency two is an explicit verification constraint,
not a sustained/default-load qualification result.

A Python-only post-ACK follow-up closed a deterministic concurrency gap: invalid
metadata on another thread while end waits for ACK now prevents local clean
success and drops the session. The already transmitted end can still have been
accepted remotely; no packet recall or independent completeness claim is made.
Python's final count is 16 passing tests
(`/tmp/xhelix-python-sdk-postack-final.log`), superseding the earlier 15. Fresh
strict interoperability race tests also passed after this follow-up
(`/tmp/xhelix-runtime-sdk-postack-final-race.log`). Node remains 23 passing tests.
Python source distribution was rebuilt from this final source. Wheel/install and
remote CI remain unverified; the CI job is configured, not claimed executed.

Frozen audit counts remain 42 complete, 47 partial, 6 missing, 1 unverified
(42/96 = 43.75%). The full architecture goal remains active. Production native
release composition and an independently qualified confinement provider,
additional runtime/framework coverage, verified enforcement effects, XGenStack
control integration and broader qualification remain unfinished. No deployment,
installed-service modification, commit or push occurred.

## Protected native daemon bootstrap and narrow confinement provider

G08 advances within partial scope: default-disabled `native_release` configuration
now locates protected startup policy before daemon background work. Strict pinned
artifact loading joins independently provisioned node/boot/host namespaces,
task-probe digest, native ownership/recovery and secret-grant floors, catalog,
existing master key and signed confinement authority. Enabled malformed or
unavailable policy fails startup. Native release independently requires the
durable journal; it does not depend on statistical scoring or reuse the legacy
broker's disabled-object fallback as readiness.

Real daemon composition constructs the authority store, peer observer, actual
task probe, narrow AppArmor verifier, NativeGate, engine and socket, preserving
exact dependency affinity. The verifier requires actual kernel global lock and
enforce state, SHA256 profile introspection, userns mediation and exact signed
pre-exec launch/workload binding. Distinct role scopes cannot share a configured
UID. External protected launcher, compiled-policy review/issuer workflow and
complete production provisioning remain required; helpers/signatures and current
leader readback are not independent all-thread isolation proof. No live policy
was loaded or changed.

Detector bridging imports retained incident history even when baseline-released,
normalizes away baseline release fields, and hashes contributing evidence so new
coalesced evidence requires a fresh native hold. Independent native recovery
requires exact current native revision/hash and cannot substitute for baseline
recovery, ownership or secret-grant authority. Incident admission reloads under
cross-writer custody and retains it through synchronous delivery. Final review
identified and corrected an invocation gap for incident evidence added and
already baseline-released by another writer between daemon imports. Admission
now receives a detached fresh retained-state snapshot under the same custody,
imports it into the enclosing native authority, and checks its context before
delivery. A real WithAuthority regression verifies cancellation on newly
imported evidence and successful delivery only after separate signed native
recovery. Final joined verification after this correction is pending.

Management adds signed native ownership/recovery APIs and
`xhelixctl native-release status|inspect|ownership|recover`. Startup failure
retains a retryable cleanup owner when teardown cannot join. Shutdown drains
socket/gate before confinement/observer/probe/custody/authority. Health-source
contention on the retained scorer lock can exhaust the default 500-ms check
budget and cause conservative persistent withdrawal; broader load/availability
qualification and complete deployment-specific source coverage remain unfinished.

Targeted confinement race/vet passed
(`/tmp/xhelix-confinement-final-race.log`,
`/tmp/xhelix-confinement-final-vet.log`); assembly targeted race passed as reported
by its owner. Current joined-tree strict race/vet/static-build checks are pending
(`/tmp/xhelix-native-daemon-final-race.log` and companion logs). Earlier broad
passes describe earlier source snapshots. Opt-in real AppArmor readback and live
BPF/launcher/adversarial kernel tests were not run. No deployment, installed
service change, live threat hunt, remediation, commit or push occurred.

Details: `NATIVE_RELEASE_DAEMON_BOOTSTRAP.md` and
`pkg/secretrelease/confinement.md`. G08 remains partial. Frozen counts remain
42 complete, 47 partial, 6 missing and 1 unverified; 42/96 = 43.75%. The complete
architecture goal remains active.

## Native daemon milestone final joined verification

The stable joined tree passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`
with terminal exit 0 and 236 passing packages
(`/tmp/xhelix-native-daemon-final2-race.log`). Full vet passed
(`/tmp/xhelix-native-daemon-final2-vet.log`). Daemon, CLI and standalone verifier
built with CGO disabled to `/tmp/*-native-daemon-final2`; all three were checked
statically linked (`/tmp/xhelix-native-daemon-final2-static.log`). Final
`git diff --check` passed. These supersede preceding pending statements for
this milestone and the earlier pre-follow-up broad run.

The final source includes protected native policy/key/catalog loading, narrow
AppArmor verifier, mandatory initial incident import, actual production dependency
assembly, startup cleanup retry ownership, separate signed native control APIs,
and fresh cross-writer incident admission through delivery. Targeted root bridge
regressions passed in the joined suite: new coalesced evidence invalidates prior
native recovery; old baseline recovery cannot silently clear native history;
malformed/unknown scope fails conservatively; unsigned/stale ownership and unsigned
recovery are rejected; externally created and baseline-released incidents are
imported under admission custody and cancel native delivery until separate native
recovery. These use temporary durable stores and synthetic identity/lifecycle
fixtures. They do not prove live AppArmor/BPF enforcement or real plaintext
delivery to a production-isolated application.

Several early test fixtures were rejected for nonprivate authority directories
and unqualified detector metadata; the fixtures were corrected to satisfy the
real contracts. No production assertion, custody requirement or test timeout was
weakened. Linux-specific incident/assembly tests carry build tags. The local
package-concurrency limit remains two; sustained/default-load performance is not
established.

The trusted pre-exec launcher and independent compiled-policy/provisioning
workflow are not supplied by this milestone. Real supported-kernel adversarial
qualification, complete source coverage, provider revocation, verified external
action effects and XGenStack ownership composition remain unfinished. G08 stays
partial; frozen counts remain 42 complete / 47 partial / 6 missing / 1 unverified
(43.75% complete). The full architecture goal remains active. No deployment,
service modification, live policy load, host threat hunt, remediation, commit or
push was performed.

## Measured protected role launch and supervised native admission

The earlier absent-launcher source gap now has an implementation:
`pkg/rolelauncher` supplies the protected parent API and authenticated daemon
activator, and a separate helper-only static binary supplies fixed helper and
watchdog modes. Pinned static ELF execution, cleared credentials/capabilities,
thread-self AppArmor on-exec transition, fresh task-source birth evidence,
post-exec readback and parent-signed v2 receipts are connected in source. The
child receives no signing key, receipt handle or native-control descriptor.
Pre-exec Go runtime sibling threads are not claimed application-confined;
successful exec discards them before application code starts under the approved
immutable inherited profile. The independent pidfd/cgroup watchdog joins group
termination rather than relying on PDEATHSIG surviving AppArmor exec.

Independently signed role floors contain known-before-spawn role/deployment/UID/
GID/profile/helper/app authority. Exact manifest-bound dynamic admission follows
real process measurement, removing the prior PID/manifest circularity. V2 secret
policy maps exact role-floor digest/resource/purpose/object hashes to separately
approved grants. Six critical measured-bootstrap authority roles have distinct
raw keys; a launcher receipt key cannot self-authorize deployment. Measured
configuration has no v1 fallback. Actual provider callback entry is proven by a
private, scoped, one-use token; a wrapper returning a real provider pointer is
not sufficient. Durable secret capability acceptance remains single-use too.

V2 evidence now includes parent/watchdog exact lifetimes and watchdog image.
The provider repeats fresh daemon-owned kernel birth/cgroup/root-UID checks,
proc ticks/namespaces and watchdog approved-image/hardening checks on admission.
Retained pidfds support direct synchronous context Err checks as well as joined
cancellation workers, closing the simultaneous-controller/watchdog-death gap
when the application group survives. This cannot recall already written bytes
or revoke a previously disclosed static credential. Responsive supervisors,
correct independent policy review and a trusted kernel/controller remain
explicit assumptions.

Dynamic binding state persists signed admission/retirement histories and random
per-store instances, preventing an old first approval from replaying into a fresh
same-node/boot store. Missing/unsafe/ambiguous state fails closed. Independent
archive/reprovisioning is still required after an unclean binding session; no
unsigned reset or qualified signed crash-repair workflow is provided. Whole-store
privileged rollback resistance remains unproven.

The actual local API adapter pins/authenticates the root daemon, preserves caller
budgets, verifies exact active signed-binding acknowledgements and reports
uncertain commits. Daemon `ValidateIntent` preflights independent signatures and
scope without mutation before native measurement; actual Apply still rechecks
current state. Registry intent and provider admission commit separately: if the
second fails, intent-only partial success is explicit and no native permission
is invented. `Approve` remains a required external independent authority
callback. There is no turnkey production signer/policy issuer or orchestration
CLI, and no complete reference-stack deployment qualification.

Current joined targeted race passed
(`/tmp/xhelix-measured-launch-joined-targeted-race.log`). Vet completed with exit 0;
release build completed with exit 0 and verified all 13 binaries statically linked
(`/tmp/xhelix-measured-launch-release-build.log`); helper-only CGO-disabled tagged
checks passed. Provider supervisor/fresh-instance race and vet passed
(`/tmp/xhelix-confinement-supervisors-final-race.log`,
`/tmp/xhelix-confinement-supervisors-final-vet.log`). Full strict foreign-SDK race
is still running (`/tmp/xhelix-measured-launch-final-race.log`), so no current broad
pass is claimed here. VM preflight is in progress and supplies no functional
kernel/launcher qualification claim.

`MEASURED_ROLE_LAUNCHER.md` records implementation, authority roles, invariants,
availability limits and residual gaps. Audit wording now reflects implemented
launcher/provider/daemon source rather than an absent launcher. G08 remains
partial; frozen counts stay 42 complete, 47 partial, 6 missing, 1 unverified
(42/96 = 43.75%). No live production policy/cgroup/secret/service change,
deployment, commit or push occurred. The full architecture goal remains active.

## Measured launcher: final joined checks and isolated VM preflight

The stable source passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`
with terminal exit 0 and 237 passing packages
(`/tmp/xhelix-measured-launch-final-race.log`). Full vet passed
(`/tmp/xhelix-measured-launch-final-vet.log`). The release builder produced and
checked all 13 CGO-disabled static binaries, including the helper-only tagged
image (`/tmp/xhelix-measured-launch-release-build.log`). Tagged CGO-disabled
helper tests passed (`/tmp/xhelix-measured-helper-final-tests.log`), release
contract tests passed (`/tmp/xhelix-launch-release-final-tests.log`), and final
whitespace checks passed. These supersede pending joined-check statements for
this source snapshot. Earlier in-progress fixture failures are excluded. No
production custody requirement or assertion was weakened.

An actual disposable KVM guest booted the installed Linux 6.8 kernel using a
private initramfs, two virtual CPUs, 2 GiB RAM, no network, no host filesystem
sharing and no disk image. QEMU ran unprivileged with zero capabilities and NNP.
The final feature preflight exited 0 with FAILURES=0 and all required provider
AppArmor SHA256/profile, userns mediation, enforce/root-namespace/unstacked/global
lock checks passing. A guest-only attempted profile replacement after lock was
denied. Guest BTF, BPF-LSM capability and child cgroup-v2 domain/kill interfaces
also passed. Authoritative serial/result evidence is under
`/tmp/xhelix-native-vm/preflight-88qjlcqh/`; QEMU PID 3284898 joined after 2.649s.
The first setup attempt failed before guest boot on root-only kernel descriptor
transport; sealed readable memfd copies fixed that. A second guest check
incorrectly expected cgroup.type on the root cgroup; the test was corrected to
the actual target child group, matching production. Neither failure was counted
as a successful preflight. No host policy/cgroup/service was modified.

This is real kernel feature/readback evidence, not successful measured-launch,
secret-delivery, supervision-death or adversarial qualification. The tagged
end-to-end VM fixture is being implemented separately in tests/vm. G08 and the
full architecture remain incomplete. Counts remain 42 complete, 47 partial,
6 missing and 1 unverified across the frozen 96-item checklist (43.75%).

## Native terminal evidence and real-kernel launch debugging

The native packet server now persists a terminal audit independently of the
pre-decryption authorization-consumption receipt. Actual engine hooks capture
independently joined actors and distinguish signature/identity/policy/replay
denials from unknown operational faults. Terminal records distinguish attempted,
written and unconfirmed transport effects; application receipt/use remains
unknown. Request-derived references are hashes with explicit trust status, and
secret/capability contents are excluded. Persistence and fanout run after guarded
admission unwinds; server-owned draining custody outlives request cancellation.
Sticky persistence/emitter-panic failure cancels the listener immediately and
feeds native health admission. The daemon publishes that checker atomically
before socket Start. Pre-reservation overload remains statistics-only, the
cooperative emitter has no forced execution bound, and a complete incident policy
and external completeness/consumer acknowledgement remain unfinished.

Joined targeted race checks passed for pkg/secretrelease and cmd/xhelix
(`/tmp/xhelix-native-terminal-audit-first-race.log`). A new bootstrap assembly
regression verifies checker publication before Start, concurrent source polling,
later failure propagation, cancellation and the daemon emitter dependency
(`/tmp/xhelix-native-audit-bootstrap-race.log`, pass); cmd/xhelix vet also exited
0 (`/tmp/xhelix-native-audit-bootstrap-vet.log`). A first test compile with an
unused import failed, was corrected, and is excluded from passing evidence.

The real VM fixture has now reached actual daemon native-health readiness. It
also exposed a production node-target validation mismatch: the health fence used
metric-name syntax and rejected the daemon's machine:<machine-id> authority ID.
Node targets now have their own bounded validation, preserving strict source
names; releasehealth, secretrelease and daemon race tests passed in
`/tmp/xhelix-machine-node-target-race.log`.

Functional measured launch is still failing and is not qualified. Actual guest
serial evidence in `/tmp/xhelix-native-vm/preflight-plp8nnaq/serial.log` identifies
`epollwait` EBADF and Go's fatal netpoll failure: immediate helper close_range
closed the runtime's own descriptor before subsequent Go work. The production
helper and watchdog need a descriptor-lifecycle correction and a fresh real VM
run; feature preflight or prior unit tests do not prove this path. No host
services, policies, cgroups, production secrets or deployments were modified.
The full goal and G08 remain incomplete; no checklist count is promoted here.

### Follow-up: terminal-evidence shutdown and queued-journal cancellation

Runtime shutdown now checks the socket's final sticky audit fault after handlers
join, independently of periodic health sampling. It marks retained runtime
custody unclean and reports the error while continuing ordered teardown. The
assembly regression proves resources close, repeated Close preserves the error,
and the authority cannot reopen as a clean same-boot session without explicit
recovery. This closes the poll-versus-shutdown gap without treating every denied
request as a new incident or permanently blocking joined dependency teardown.

Durable journal Accept, Recent and Check now acquire their shared mutex within
the caller's context and existing operation budget. A regression blocks the
actual owned directory-sync callback after commit, verifies all three queued
operations return DeadlineExceeded while the original owner remains pending,
then releases and joins that owner and confirms only its record exists. Nil and
already-canceled contexts are rejected. Stats and Close retain synchronous joined
semantics; this does not force interruption of kernel/filesystem operations or
establish fairness under sustained load.

Joined race tests for alert, secretrelease and cmd/xhelix exited 0
(`/tmp/xhelix-native-terminal-journal-race.log`); matching vet exited 0
(`/tmp/xhelix-native-terminal-journal-vet.log`). The updated bootstrap audit race
also exited 0 (`/tmp/xhelix-native-audit-bootstrap-race.log`). These are current
component checks; full-source release/kernel qualification still awaits the
helper descriptor-lifecycle fix and final joined checks.

### Joined broad snapshot and subsequent real-VM admission diagnostics

The full strict foreign-SDK race command again exited 0 with 237 passing
packages (`/tmp/xhelix-native-terminal-final-race.log`, disposable host-kernel
tests disabled, package concurrency two). Whole-tree vet exited 0
(`/tmp/xhelix-native-terminal-final-vet.log`), all 13 release binaries built and
passed static-link checks (`/tmp/xhelix-native-terminal-release-build.log`), and
11 release contract tests passed (`/tmp/xhelix-native-terminal-release-contracts.log`).
This snapshot includes native terminal evidence and the runtime descriptor fix;
later joined-gate shutdown and finer diagnostic-stage edits need their own final
joined verification. It is not sustained/default-load or kernel-matrix proof.

Real functional VM6 reached measured application launch after the descriptor
correction, then failed the first native secret release. VM8 used the current
static daemon and obtained its own durable terminal evidence through the
authenticated alerts.durable API after the handler drained
(`/tmp/xhelix-native-vm/preflight-g1yxugu0/serial.log`). The actor retained exact
kernel process birth/cgroup/UID and signed application/tenant/reader role. The
engine recorded an operational admission failure, no authorization consumption
and no attempted secret write; native health remained ready and no hold existed.
This rules out completed delivery and narrows investigation to pre-acceptance
admission. It does not identify the cause or prove successful release.

Guest policy corrections permitted runtime self-signals and supervisor kill
reception while retaining secret-read, privilege, ptrace and profile boundaries.
They did not by themselves fix release. A first immediate diagnostic raced the
terminal handler; the fixture now waits within a bounded interval for the
engine's own durable record. No failed functional run is counted as PASS.

### Follow-up: exact gate join and identified supervisor root-cgroup mismatch

Independent review identified a terminal-error distinction in shutdown. The real
health gate can finish joining its fence and native dependency yet keep returning
a permanent persistence error. Runtime teardown now advances past that error
only when the gate's exact ShutdownJoined projection confirms its own completion;
the fence's Closed status alone is insufficient. The error and unclean authority
session remain retained. Actual gate/store tests distinguish this completed error
from a timeout with an active callback still owning custody
(`/tmp/xhelix-native-gate-joined-final-race.log`, pass). Root assembly tests prove
remaining dependencies close without allowing a clean authority restart.

Fixed audit stages now distinguish reviewed admission boundaries without raw
provider error strings. Joined secretrelease/daemon race and vet passed for those
changes (`/tmp/xhelix-native-staged-joined-{race,vet}.log`). The actual staged
CGO-disabled daemon built successfully (`/tmp/xhelix-native-staged-daemon-build.log`).
VM9 used that binary and recorded supervisor_parent_readback as the failing
pre-authorization stage (`/tmp/xhelix-native-vm/preflight-uec720iu/serial.log`).
Source inspection then identified a concrete mismatch: root-supervisor readback
reused the ordinary application cgroup validator, which requires cgroup.type.
The real parent/watchdog were in the kernel hierarchy root, where that file does
not exist. The launcher could publish that valid root coordinate, but release
readback rejected it. A supervisor-only verified-root correction and a new
functional VM run are pending; application domain-cgroup checks must stay strict.

## Actual composed native-release VM qualification: first passing fixture

VM11 passed the complete currently defined static native-release fixture on
Linux 6.8.0-147-generic. Root independently inspected serial and result metadata
under `/tmp/xhelix-native-vm/preflight-nxrpv2g2/`. QEMU PID3645866 terminated with
exit 0, guest verdict PASS, no stop reason, elapsed 7.124 seconds, 30,320 serial
bytes and 121,463,095 artifact bytes. The unprivileged, capability-free, NNP QEMU
had two CPUs/2GiB, no network, disks or host filesystem sharing. The payload
contained actual daemon/helper/taskprobe objects, independently signed fixture
policies and the separate static role application; authority separation in this
test controller does not establish independent production key custody.

The kernel SHA256 was
`41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`.
Actual daemon SHA256 was
`8b743ba8374dfe43f1ef6f685c47c8956e1dd8dd91bcab1062e26be903fe7f45`;
helper SHA256 was
`268a480ebfef0fb6f7e6253a1744569684c5f1355a407bfb347fd1470fd5a7fe`.
The exact remaining payload/initramfs hashes and command are in result.json.

Actual measured launch reached parent108/app114/watchdog120. The app received
exactly 64KiB with the expected digest. Replay and wrong-scope requests returned
no bytes; actual server counters confirmed one secret packet and two denials.
The authenticated durable-alert API showed exactly three uniquely identified,
qualified, non-learning terminal outcomes: packet written with consumed
authorization, capability replay denied, and wrong-scope identity denied.
Application receipt/use remained unknown in those evidence records.

Killing the watchdog caused actual app pidfd death and an empty role cgroup.
A separately approved second launch (parent130/app136/watchdog142) likewise
ended with app death and an empty cgroup when its parent was killed. The actual
daemon then exited 0 on SIGTERM before the guest emitted PASS. This proves the
separate supervisor-death cleanup scenarios for this fixture, not simultaneous
supervisor death or recall of already delivered plaintext.

The passing run required engine fixes proven against prior actual failures:
preserving Go runtime descriptors until exec; treating the supervisor hierarchy
root separately from strict application domain cgroups; and reading task-owned
AppArmor proc attributes using actual pinned procfs semantics rather than static
root-owned artifact custody. The real app attribute was UID/GID10001, mode0666.
Its new reader requires procfs on both root and opened regular descriptor, fixed
PID path, beneath/no-symlink/no-magic-link/no-cross-device traversal, 512-byte
bound, single-line parsing and the exact approved enforce label. Static policy
and receipt custody remains unchanged. A controlled nonroot actual-proc
regression ran without skipping; full package race and vet passed
(`/tmp/xhelix-confinement-proc-label-race.log`,
`/tmp/xhelix-confinement-proc-label-vet.log`).

Fresh observations also exposed a replay-evidence mismatch, proven by a failing
regression before the fix (`/tmp/xhelix-native-fresh-replay-before.log`). The
capability path now uses a transactional first-receipt operation: preserve the
original authorization evidence for its immutable nonce ID, reject subsequent
consumption as replay, and keep fresh context in the separate terminal record.
Ordinary journal Accept retains strict ID/body conflict semantics. Stored
checksum/JSON corruption still fails as an operational error. Concurrent first
writers, duplicate at quota, strict conflicts and corrupt records are tested.
Joined alert/secretrelease/daemon race passed
(`/tmp/xhelix-native-supervisor-root-replay-race.log`).

`tests/vm/README.md` documents reproduction, actual prior failures and limits.
This is a meaningful composed-kernel milestone, not completion of G08, all
runtime/kernel support, adversarial root resistance, performance qualification,
independent rollback/key custody, provider-wide credential revocation or the
full architecture. The frozen checklist count remains unchanged. A final
source-frozen broad race/vet/static build is running; later fixture extensions
must obtain their own actual PASS before adding new claims. No production
service, policy, cgroup or secret was modified and no deployment/commit/push
occurred.

### Actual signed binding retirement while the application remains alive

VM12 extended the passing native fixture without production changes and passed
again. Root inspected `/tmp/xhelix-native-vm/preflight-p7fwk82y/{serial.log,result.json}`:
QEMU3656977 exit0, guest PASS, no stop reason, 7.365 seconds, 30,477 serial bytes,
121,484,028 artifact bytes. Daemon/helper hashes match VM11; the changed fixture
controller hash is
`dfe665eae4a131718ad6745e93e84b41a4b8bb601e0ce3dd2d23458637604f82`.

After preserving the original delivery/replay/wrong-scope proofs, the controller
used the actual current binding revision/hash and independent signing key to
retire that exact active process/nonce through the daemon API. It verified the
signed retirement persisted, confirmed the app remained alive, then sent a fresh
correctly signed grant with a new capability nonce to that same app. Actual Fetch
returned no plaintext, no new authorization receipt appeared, no secret packet
was written, and the fourth durable terminal record retained the qualified actor
and pre-authorization/not-attempted effect. The daemon remained healthy; server
counters were one secret packet and three denials. Both original separate
supervisor-death cleanup cases and actual clean daemon shutdown passed again.

The current retirement diagnostic is conservatively an operational admission
failure at measured_binding_active_admission; no malicious-intent or Class1
attack claim is invented for normal authorization withdrawal. An explicit typed
withdrawal code remains an improvement. This proves local binding retirement
denies new access in the recorded fixture. It does not revoke an external
credential or recall plaintext already delivered. Simultaneous supervisor death
with a still-live orphan's actual fresh request remains the next separate proof.

### Final joined verification of the passing production snapshot

After production source froze, the full strict foreign-SDK race command exited
0 with 237 passing packages
(`/tmp/xhelix-native-vm-qualified-final-race.log`, package concurrency two,
disposable host-kernel tests disabled). Full vet exited 0
(`/tmp/xhelix-native-vm-qualified-final-vet.log`). The release builder exited 0
and verified all 13 binaries statically linked
(`/tmp/xhelix-native-vm-qualified-release-build.log`). These supersede pending
joined-check statements for the VM11/VM12 production snapshot. Later fixture-only
extensions are separate snapshots and require their own actual VM evidence.
Default-load, sustained performance, other kernels and complete architecture
acceptance remain open; the goal remains active.

### Frozen-checklist reconciliation after real kernel evidence

Independent scope review advances only L06 from missing to partial: VM11/VM12
qualify one real Linux 6.8 x86_64 taskprobe/verifier/BTF/AppArmor/cgroup/native
fixture cell. The main eight-program sensor artifact/event matrix and other
kernels/distros/configurations remain unqualified. L01 stays partial despite
the current passing source checks because default-concurrency/load and remote
required-CI execution remain unverified. The companion CSV and audit headline
now agree on 42 complete, 48 partial, 5 missing and 1 unverified across the same
96 IDs. Completed-checklist arithmetic remains 42/96 = 43.75%; no broader
architecture-completion or security-strength percentage is inferred.

### Both supervisors dead: actual live-orphan denial

VM13 passed the stronger orphan scenario with unchanged production daemon,
helper, app and profile hashes. Root inspected
`/tmp/xhelix-native-vm/preflight-_qj7rhmh/{serial.log,result.json}`: QEMU3671520
exit0, guest PASS, no stop reason, 7.586 seconds, 31,090 serial bytes and
121,531,237 artifact bytes. The new fixture controller SHA256 is
`b5e6c343cfdb7d83e87f35e58336222e05a0ee699d396ee562a84e39742f6d7d`.

The controller retained the app's standard-input writer/output reader through
a fixture-only parent mode. Production launcher descriptors and app/profile
permissions were unchanged. It stopped and killed both exact supervisor pidfds,
confirmed their exit and reaped them, and independently proved the orphan app
was still alive. That actual app then sent a fresh correctly signed grant using
its own socket credentials. Fetch returned zero plaintext, no authorization or
secret write occurred, and the durable terminal record qualified the actual
actor and supervisor failure. The app remained alive after denial, excluding
ordinary process cleanup as the explanation. The controller then killed/joined
only its third declared cgroup and verified it empty. Every earlier VM12
delivery/replay/scope/retirement/separate-death assertion and actual clean daemon
shutdown passed again. Independent read-only review caught and corrected fixture
cleanup defer ordering before this run; no earlier unrun candidate is a PASS.

### Confirmed same-role replica integration limitation

Source review found a remaining availability/integration gap: the protected
parent and daemon activator require a one-process manifest, while the registry
stores current intent by organization/tenant/application/role. A second native
launch in that same exact role replaces current intent and invalidates the first
process's manifest-bound authority. Generic process-list representation does not
complete a concurrent native replica lifecycle; changing a combined membership
manifest also changes the digest bound into old receipts. This fails closed and
is not a demonstrated permission bypass. It remains within partial G08.

The required design direction is stable reviewed role policy plus independently
signed immutable per-lifetime binding/replica identity, with bounded cardinality,
persisted replay/retirement state, role-wide incident cancellation and exact
per-process retirement. Do not remove manifest/identity checks or broaden role
permissions to make replicas work. Before that extension, clean-restart proof
can use one still-live app across sequential active and retired restarts, keeping
all original identity, receipts and stores rather than re-admitting it.

### Actual same-boot clean restart: active and retired lifetime persistence

VM14 passed with the same production daemon/helper/app/profile as VM11–VM13.
Root inspected `/tmp/xhelix-native-vm/preflight-rld66txs/{serial.log,result.json}`:
QEMU3703903 exit0, guest PASS, no stop reason, 11.902 seconds, 31,997 serial
bytes and 121,554,402 artifact bytes. The new fixture controller SHA256 is
`874af3edb681d346d4c2128fda43bad36820dba2194b601983f7635636b2827c`.

The exact app114/parent108/watchdog119 lifetimes survived two joined daemon
restarts without re-admission, replacement approval, owner-lease replay or recovery.
The controller compared the original signed binding, receipt, manifest,
configuration, signed owner lease/epoch and retained journal prefix. It did not
mistake the authority's legitimate clean-close checkpoint revision/hash advance
for a changed lease. Original receipt alert bytes and acceptance timestamp stayed
unchanged across every tested action, including replay with fresh observations.

After the first restart, the original consumed grant was denied as replay and a
fresh valid grant succeeded. The controller then retired the binding and proved
immediate denial of another fresh grant while the app stayed alive. After the
second restart, another fresh valid grant was denied by retained retirement.
Each phase required exact new qualified durable outcomes and per-daemon counter
deltas; journal evidence persisted while socket counters correctly reset.

Actual raw socket probes confirmed absence throughout the initial default
two-second startup interval (190 probes spanning 0–1989ms, then 189 spanning
1–1998ms). Subsequent actual readiness and fresh-grant behavior were required.
The test uses the production default MinHealthy; no unsupported health JSON
configuration or early health-API availability is claimed. Existing separate
supervisor-death cleanup, both-dead live-orphan denial/owned cleanup and actual
clean final daemon exit all passed again. Independent read-only review checked
single captured daemon Wait ownership, bounded stop/cleanup, exact persistence
comparisons and immutable receipt-prefix assertions before the run.

This qualifies the recorded clean same-boot lifecycle. Crash/power-loss recovery,
other kernels, multi-replica membership, explicit lease renewal and independent
rollback/key custody remain separate required work. The proposed new replica and
renewal protocols in MEASURED_ROLE_LAUNCHER.md are explicitly not implemented and
receive no completion credit. No production service or deployment changed.

### Next implementation bundle: immutable replica identities and ledger

After closing the VM14 qualification snapshot, parallel implementation started
for separately typed workload V2 signed messages and a bounded durable replica
role/lifetime ledger. Legacy golden-vector regressions are being captured before
any old codec change. Existing registry, native grant/receipt codecs and daemon
activation are reserved for a later coordinated bridge; a new ledger alone must
not expose native readiness, accept caller-asserted kernel facts or bypass legacy
mode migration. The new source is in progress and is not covered by the earlier
237-package frozen-snapshot result or the VM14 artifact hashes. No requirement
is promoted for incomplete protocol/library work. Completion still requires
actual same-role A/B independence, shared incident/epoch restrictions, exact
retirement, migration/restart/rollback fences, V3 native/SDK integration and
long-lived lease qualification under the documented authority boundaries.

## Replica protocol, durable intent ledger and migration withdrawal primitives

The separate workload V2 messages now implement exact purpose-separated
signatures, canonical hashes, bounded strict decoding and protected trust floors.
Key validity/retirement distinguishes trusted historical verification time from
current authority. Mutable role-state sequence is separate from immutable
generation/lifetime identity. No signature or reported identity by itself claims
kernel provenance or permission. Focused protocol/legacy race and vet passed
(`/tmp/xhelix-replica-protocol-final-race.log` and companion vet evidence).

The new replica intent ledger provides pinned protected directory/file custody,
exclusive ownership, random instance/revision/hash, verified signed replay,
per-lifetime ownership/session tombstones, rolling generation removal and epoch
fences, bounded role/replica leases, and withdrawal before durable acknowledgement.
Original role/generation/binding keys remain live prerequisites; replacing a
current role signature cannot wash retirement of an initial role signer.
Observed local time and expired deadlines cannot roll backward into authority;
clean close checkpoints the observation and unclean/uncertain sessions refuse
reopen. A real owned-child file-size-limit write failure is included in failure
regressions. Exact-source full workloadidentity race and vet passed before the
subsequent migration extension (`/tmp/xhelix-replica-store-origin-final-*.log`).
The ledger alone exposes no native-ready/admission API. OriginDigest is still a
signed assertion until joined to actual trusted launcher/kernel evidence;
generation approval expiry remains an authorization ceiling.

Six fixed legacy wire vectors and eight regressions cover old workload bind/
revoke, native grant V1/V2 and launch receipt V1/V2. Canonical bytes, payload
hashes and signatures were captured before old-code changes and independently
checked with Python Ed25519/SHA using public fixture seeds. Optional/null/large
integer/version behavior and the exact cross-version consumed-capability ID are
frozen (`/tmp/xhelix-legacy-protocol-golden-final-{race,vet}.log`, pass).

The separate native V3 grant codec binds exact target/epoch/generation,
deployment, immutable generation/lifetime/origin digests, binding ID, process,
UID, resource/object/purpose and validity under a new signature domain. It keeps
the old node/boot/signer/nonce consumption identity. Full secretrelease race,
focused V3/legacy race and vet passed
(`/tmp/xhelix-native-grant-v3-{full-race,focused-race,vet}.log`). Existing grant,
receipt and socket formats were not silently upgraded; V3 runtime acceptance is
not wired by these functions.

Root added actual-registry migration review snapshots covering current signed
intent, all retained current-boot scoped process lifetimes and generation
high-water. A mode signature binds that full snapshot hash, rather than just
the latest manifest. Ambiguous unpartitioned legacy applications require a
separate reviewed partition migration and are rejected by this initial bridge.
Scoped withdrawals deny legacy Apply/idempotent replay, preflight, SDK/native
identity and learnability; future empty-role aliases for the same app also deny.
Unrelated explicit roles preserve the schema/fences and remain usable.

Explicit migration trust enables protected relative checkpoint I/O, actual held
lock lineage, initialized/active markers and schema-2 refusal. Default-config
openers repeat marker refusal after acquiring the real writer lock, closing a
cross-writer pre-schema race. Cached read admissions detect directory/lock/file
custody changes and latch a lock-free health fault; repairing metadata does not
silently clear it. Unclean Close reports failure while still joining custody.
Post-unlink directory-sync failure now attempts durable marker restoration before
releasing the lock, preserving original and restoration errors. The regression
failed before that fix and passed afterward for both pre-upgrade and committed
withdrawal states (`/tmp/xhelix-legacy-close-uncertainty-{before,after}.log`);
full package race/vet then passed (`/tmp/xhelix-legacy-close-uncertainty-final-*.log`).

The private ledger migration proof is minted only from actual retained registry
withdrawal with registry and ledger locks held in order. Matching namespace
records import old lifetime tombstones and require new replica generations to
exceed the legacy ceiling. Root commit acknowledgement persists only after the
ledger record exists. Pending or mismatched halves provide no new authority.
Focused root snapshot/withdrawal/commit tests passed
(`/tmp/xhelix-replica-mode-commit-race.log`); latest strict joined checks are still
running in `/tmp/xhelix-replica-namespace-joined-{race,vet}.log` while migration
tests finish. Earlier passes certify only their earlier source snapshots.

Native V3 origin/confinement/resource-gate enforcement, real kernel observations
for replica resolution, shared incident admission, main daemon/client/SDK wiring,
key reload/recovery and full lease renewal are still required. Cross-boot
reprovision/archive and independent rollback/clock/key custody remain unfinished.
No checklist requirement is promoted for these partial integration components.
VM14 remains evidence for its recorded legacy-native production snapshot, not
this newer replica bundle. No production deployment, service/policy/cgroup change,
commit or push occurred.

### Replica namespace bundle: joined component verification

The strict joined race command completed with exit0 for workloadidentity,
secretrelease, runtimecontext, actual foreign SDK interop and cmd/xhelix
(`/tmp/xhelix-replica-namespace-joined-race.log`); matching vet completed exit0
(`/tmp/xhelix-replica-namespace-joined-vet.log`). This is component-scope evidence,
not a new whole-tree or V3 kernel qualification. The final in-progress migration
history/private-intent test extension must obtain its own exact-source checks
after source freeze. No public native readiness or runtime permission follows
from the new signed codecs, intent ledger or namespace commit alone.

### Replica observation lifecycle and reviewed pending recovery (2026-11-16)

The pre-recovery joined workloadidentity package passed race and vet after the
root resolver fixtures were corrected to actually submit signed retirements
(`/tmp/xhelix-replica-mode-borrow-postfixture-{race,vet}.log`; race 41.652s).
Earlier failed runs only signed retirement messages without applying them and
are not counted as passing evidence. The focused observed-replica tests passed
(`/tmp/xhelix-replica-observed-second-race.log`; 5.869s).

The resolver joins actual protected registry/ledger instances, both committed
namespace halves, immutable migration record digest, current binding and leases,
and fresh trusted kernel observation facts. Same-role siblings retain separate
lifetime identity. A separately bounded set of 128 joined callback uses prevents
retirement cancellation from being mistaken for completed use: timed-out ledger
close retains file descriptors, writer lock and active-session custody until
callbacks return. Its lock-free PID projection includes retained lifetime owners
so retired identities and PID reuse cannot silently disappear from observation.
This is identity evidence; it does not authorize native resource release.

Independent review identified and root addressed two further resolver lifecycle
boundaries: freshness is rechecked after ledger access and bounds callback lifetime;
registry shutdown cancels before waiting for the callback's registry read lock.
The delivered context checks caller/shutdown cancellation and absolute deadline
directly in Err, with asynchronous wakeup used only for Done. New tests exercise
these paths; their exact-source qualification is pending below.

A phase-one-only migration could previously become stranded after clean ledger
close appended its clock checkpoint. The implementation now introduces a separate
purpose-signed pending-recovery protocol binding the original full signed mode,
legacy snapshot, immutable withdrawal witness, target/epoch and newly reviewed
actual ledger instance/revision/hash. It preserves the original mode and withdrawal
acceptance time. Recovery is staged while both real owners are locked and cannot
replace an already committed namespace; a later head change requires another
explicit review. Both committed halves retain and compare the exact recovery.
Historical original acceptance and current recovery authority are checked at their
respective boundaries. Source and tests are being integrated; no pass is inferred
from the previous namespace bundle.

Native V3 provider/resource-gate, complete daemon/socket/SDK propagation and actual
same-role replica kernel qualification remain incomplete. No requirement completion
count changes on the strength of these identity/library components alone.

#### Frozen recovery/resolver bundle: terminal verification

The final workloadidentity race suite passed in 53.903s, including signed recovery,
real protected-owner restart, unchanged original withdrawal, every-head re-review,
expired original mode with fresh recovery, recovery expiry at actual first append,
rehashed/tampered replay refusal, both namespace halves, sibling retirement,
post-custody freshness, bounded callback lifetime and registry shutdown cancellation
(`/tmp/xhelix-replica-recovery-ledger-final-package-race.log`). Focused recovery/
resolver tests passed in 19.447s (`/tmp/xhelix-replica-recovery-ledger-final-focused-race.log`);
protocol and legacy-golden focused race passed in 18.654s
(`/tmp/xhelix-mode-recovery-protocol-final-race.log`). The first restart fixture
incorrectly kept its test clock frozen, so close legitimately wrote no new clock
record. The corrected fixture advances to actual elapsed time and explicitly
asserts a changed durable head before testing stale-CAS denial. Earlier failure
and setup-error logs remain excluded from passing evidence.

The neighboring race command used XHELIX_DISPOSABLE_KERNEL=0,
XHELIX_REQUIRE_FOREIGN_SDK=1 and -p 2. It passed secretrelease (48.191s),
runtimecontext (4.235s), actual foreign SDK interoperability (8.899s) and cmd/xhelix
(7.926s), recorded in `/tmp/xhelix-replica-recovery-neighbors-race.log`.
After the last protocol source freeze, vet passed across all five packages
(`/tmp/xhelix-replica-recovery-final-joined-vet.log`); scoped whitespace checks passed.
These are package/component checks, not whole-tree, sustained-load or new kernel
qualification. Current acceptance counts remain unchanged.

The next native integration must retain the original socket pidfd and genuine
post-pin observation, join current replica authority with independently admitted
V3 origin and confinement evidence, verify real kernel/image/profile/supervisor
facts, and consume a private one-use V3 provider marker at the actual release
boundary. It must not synthesize a legacy manifest hash or cast a V3 grant to V2.
Origin/admission records require separate protected durable storage and exact
binding/lifetime/store affinity. Existing role-floor expiry remains a hard ceiling
until a separately reviewed renewal protocol exists. The measured launcher,
engine/socket route, final resource gate, incidents and daemon readiness must be
composed before actual same-role replica kernel qualification can prove readiness.

### Native V3 provider, protected origin store and typed gate (2026-11-16)

The next replica bundle is implemented at component scope. The actual concrete
provider derives identity through Registry.WithObservedReplica and borrows the
actual protected replica ledger and separately protected V3 origin store. It
joins the grant's lifetime/generation/origin references to independently signed
confinement approval and the exact immutable role floor. Same launcher names
must also carry the same public key across the two protected policy owners.
It preserves the original socket pin rather than rearming/re-pinning a process
already blocked awaiting release. The early coordinator lookup uses immutable
pin coordinates; the physical callback retains and verifies that same original
handle with cancellation-aware lock acquisition.

The separate schema-3 origin store preserves signed admission/origin history,
actual accepted times, random instance and revision/hash CAS, bounded lifetime/
process-birth/session ownership, protected descriptor-relative disk custody and
active/initialized crash-refusal markers. Current launcher/admission key authority
is distinct from historical payload expiry; a live independently reviewed replica
lease is still mandatory at the provider. Its 128-use bound counts unjoined uses,
and Close retains the actual writer lock/descriptors until callbacks join.
The callback's Err rechecks actual store custody, retained use, current policy,
source cancellation and absolute deadlines before effects; metadata repair does
not clear a latched uncertainty. Scope key expiry is not a global store fault.

The Linux physical path verifies actual kernel/source/observer affinity, the
original pidfd, fresh post-pin kernel identity, executable, credentials/capabilities,
NNP, enforce profile, host namespaces and both live measured supervisors. Its
context performs direct final checks and invalidates escaped callbacks before
closing descriptors. Shared V3 health checks global kernel/source custody and
locked AppArmor controls; per-role expiry/profile decisions remain per-admission.
The existing dual legacy/V3 NativeGate constructor still inherits the legacy
confinement health behavior. A V3-only assembly must address that dependency
without weakening the existing V1/V2 behavior.

The typed V3 native gate combines actual provider-derived identity with health,
resource ownership and scoped native-control holds, then consumes a private,
one-use provider marker immediately before its callback. Marker propagation
preserves original authority cancellation and cannot substitute Background.
Replica terminal audit fields use explicit binding/epoch/generation/ledger and
migration identities; OriginReference is the signed lease's assertion, not proof
of successful physical admission. No legacy ManifestHash or authenticated legacy
WorkloadContext is fabricated and these terminal events are nonlearnable.

Focused checks passed for the protected origin store (5.035s), physical path
(1.113s), native ownership/marker gate (6.699s) and initial coordinator tests
(1.066s), with new coordinator key-identity tests included in the joined run now
in progress. Evidence: `/tmp/xhelix-origin-store-final-focused-race.log`,
`/tmp/xhelix-replica-physical-frozen-race.log`,
`/tmp/xhelix-replica-native-gate-focused-race.log` and
`/tmp/xhelix-replica-provider-coordinator-focused-race.log`.
The gate's positive ownership tests deliberately use synthetic upstream physical
proof; physical tests and this ledger make no actual V3 kernel-success claim.

Still required: explicit V3 resource-signing policy and Engine.ReleaseReplica,
strict V3 socket/client routing with the original credential challenge, actual
launcher/admission workflow, complete semantic incident/model propagation,
protected daemon provisioning/assembly and real two-replica kernel qualification.
The V3 assembly must share the actual provider's borrowed PeerObserver with its
socket and native gate: the independently constructed legacy runtime observer
cannot satisfy that strict affinity. This bundle is not native-ready merely
because its codecs, store, provider and gate exist. No acceptance count changes,
production deployment, running-service/policy change, commit or push.

#### Frozen native V3 component bundle: terminal verification

The final frozen joined race command completed with exit0 across secretrelease
(74.689s), workloadidentity (68.508s), runtimecontext (2.507s), actual foreign SDK
interoperability (3.755s) and cmd/xhelix (9.098s). It used
XHELIX_DISPOSABLE_KERNEL=0, XHELIX_REQUIRE_FOREIGN_SDK=1 and package concurrency
-p 2; `/tmp/xhelix-replica-provider-frozen-final-race.log` records the results.
Matching vet completed exit0 (`/tmp/xhelix-replica-provider-frozen-final-vet.log`).
The CGO-disabled daemon build completed exit0 and file inspection confirmed a
statically linked x86-64 ELF at `/tmp/xhelix-replica-provider-build/xhelix`
(`/tmp/xhelix-replica-provider-frozen-build.log`). Scoped whitespace checks passed;
replica source digests are recorded in `/tmp/xhelix-replica-provider-source-sha256.txt`.

This final run includes coordinator key-material identity, exact grant/origin/
generation/floor joins, one-use/escaped/substituted/withdrawn marker checks,
nonlearning audit attribution, cancellation-before-close join and contended
admission/close absolute deadlines with a deliberately absent timer wakeup.
The earlier joined run also passed but predates that last deadline hardening and
is not used to qualify the final source. Build-only integration failures from
before the origin store types landed remain excluded from passing evidence.

These results prove the named component checks and static compilation. They do
not prove live V3 release: current Engine.Release, socket and protected bootstrap
still select only the legacy release route. Explicit V3 resource authority,
strict wire-3/client parsing and packet budget, typed incident admission, actual
launcher/provisioning and two same-role measured workers on a disposable kernel
remain required. In particular, existing legacy outer pin locking cannot wrap the
new provider; V3 must retain its original socket pin directly through the new gate.
No checklist requirement is promoted solely on this component bundle.

### V3 engine and wire route progress (2026-11-16)

Added an explicit construction-time `ReplicaResourcePolicy` with bounded signer
and exact target/role-epoch/generation/deployment/confinement-floor/resource floors.
`NewWithReplicaPolicy` requires the concrete V3 NativeGate/provider. `ReleaseReplica`
verifies the signed V3 grant and sealed object, holds the original process pin
through the typed V3 gate, consumes `NativeGrantV3ID` through the existing durable
`AcceptFirst` journal, records a V3-shaped authorization receipt without legacy
workload identity, rechecks authority/cancellation around journal and decrypt,
clears plaintext, and calls the synchronous delivery callback once.

The Unix packet route now has an opt-in version-3 handshake, strict duplicate and
case-alias rejecting request parser, bounded 32 KiB V3 packet allowance, and
routes the same pinned peer/task-probe watch through `ReleaseReplica`. Version 1
routing remains independently parsed. V3 server construction requires the actual
provider's borrowed observer and shared task-probe pointer. Focused V3/provider
race tests and package compile currently pass (`go test -race -count=1
./pkg/secretrelease -run 'Test(Replica|NativeGrantV3)'`, 7.618s). This does not
exercise a full socket-driven secret release or bootstrap path.

Bootstrap inspection found current native release config and policy loader only
construct the legacy route. To activate V3, bootstrap must load a separate
explicit V3 resource policy, replica ledger trust, and origin-store trust; build
probe→confinement→replica ledger→origin store→provider; use the provider's exact
borrowed observer for gate/socket; and add a typed incident admission hook for
`ObservedReplicaProcess` + `NativeGrantV3`. Existing behavior admission accepts
only legacy `ObservedProcess` + `Grant`, so it cannot authorize V3 by conversion.
Shutdown must stop/join socket, gate/provider uses, origin and replica stores,
then confinement-owned observer/probe, retaining unclean markers after timeouts.
Source pointers: `pkg/secretrelease/bootstrap_policy.go`,
`cmd/xhelix/native_release_bootstrap.go`, `cmd/xhelix/native_release_wiring.go`,
and `cmd/xhelix/run.go`. No V3 daemon assembly, real socket release, or kernel
qualification is claimed yet; acceptance counts remain unchanged.

### Executable digest cache identity and completeness (2026-11-16)

Hardened `pkg/imagecache.Compute`: it now hashes only regular files within the
configured full-hash size limit, rejects oversized executables rather than
recording a prefix as SHA-256, observes context cancellation, and validates the
opened file and path still identify the same stable object after hashing. The
new cache schema keys results by path, device, inode, ctime, size and mtime, so
same-path replacement and in-place modification invalidate cached digests even
when mtime and size are preserved. The legacy metadata lookup now resolves only
the current file identity and verified v2 cache record; old path/mtime-only
records are not trusted as current executable identity. Retained v2 history is
also capped at 65,536 rows and pruned oldest-first; memory and disk eviction
affect only cache hit rate, never permission.

Race tests cover digest correctness, cache reuse, same-path/same-mtime content
replacement, oversized-file refusal and canceled context. `go test -race
-count=1 ./pkg/imagecache`, `go vet ./pkg/imagecache`, and scoped
`git diff --check` passed. This improves the hash primitive but does not complete
the checklist item for hashes on every relevant event, exact kernel-executed
file identity across all event types, or failure-to-hash learning exclusion.
The A12 item remains partial; acceptance counts do not change.

### Cross-object database extraction signal (2026-11-16)

Added a derived cross-object database volume signal grouped by the authenticated
workload profile and database, principal, verb and row-measurement kind. It
detects reads spread across multiple previously unseen objects when each
object's volume remains below its individual threshold, including across
completed request windows. The derived aggregate is detector-only: input events
cannot assert its internal scope and it never broadens a permission. Existing
clean-evidence and frozen-learning rules continue to govern expectation updates.

Regressions verify split-volume detection, tenant/module isolation, persisted
aggregate expectations across restart, and inability of an adapter event to
forge the aggregate scope. Race tests passed for `pkg/model`, `pkg/baseline`,
`pkg/pipeline`, and `cmd/xhelix`; matching vet and `git diff --check` passed.
Measurements remain adapter-reported lower bounds, not native database audit.
This signal does not establish object-level authorization, content/export
detection, or denial before effect. The nginx→PHP→database reference stack and
L02 real-stack qualification remain open; acceptance counts do not change.

### Capability claims and action effect receipts (2026-11-16)

Added a typed capability ledger for execution, network, files, database, secrets
and identity. It records observability, attribution, detection, pre-effect denial
and independent effect verification as separate claims, each with bounded
evidence references and validated states. Snapshot operations deep-copy nested
claim evidence.

Response results now include per-action effect receipts distinguishing deferred,
failed, backend-accepted-but-unverified, uncertain and independently verified
outcomes. Independent verification requires a matching action target and
verifier-supplied evidence. A backend's success return alone remains
unverified; no verifier is wired by default. Verifier read-back records also
bind the exact plan/action/target and must fall within that action's attempt-to-
verification time interval; stale and future evidence stays uncertain. This is
an in-process interface contract, not cryptographic attestation that the
verifier is independent. Race tests and vet passed for
`pkg/runtime` and `pkg/response`; `git diff --check` passed.

This is a typed reporting/control surface, not yet a ledger populated by every
live subsystem or an independent verifier for every enforcement backend. I01
and I03 remain partial; acceptance counts do not change.

### Replica V3 native-release daemon assembly (2026-11-16)

Added explicit all-or-none policy paths for the protected replica ledger,
replica trust, origin store, origin trust and signed-resource authority. V3
bootstrap verifies that the workload registry already holds the exact same
replica trust policy, opens the kernel task probe and measured confinement
before the replica/origin stores, constructs the native provider, then uses
that provider's borrowed peer observer for both NativeGate and the socket.
V3 cannot fall back through legacy Grant or legacy peer-observer identity. It
requires typed incident admission built from the provider-observed signed
binding. Legacy V1/V2 bootstrap remains on its prior path.

Shutdown now joins socket, gate, provider, origin store and replica ledger before
confinement and probe. It does not close the provider-borrowed observer
separately. Tests cover incomplete V3 path denial, missing typed incident bridge,
and teardown ordering/retry after an origin-store close error. The agent reports
focused race verification passed for `cmd/xhelix`, `pkg/secretrelease` and
`pkg/workloadidentity`; whitespace checks passed. The agent's `go vet` attempt
was inconclusive because the Go stdlib/build cache could not resolve standard
packages; a joined whole-tree vet/build remains required.

This assembles the V3 route but does not provision or migrate its signed trust,
origin and resource policies, run a real V3 secret-release transaction, or
qualify two same-role replicas on a disposable kernel. V3 activation therefore
requires separately provisioned authority and still has no live-effect claim.
G08 remains partial and acceptance counts do not change.

### Authenticated workload-scoped signed egress policies (2026-11-16)

Added schema-v2 egress policies that bind exact organization, tenant,
application, deployment digest, generation and role. Pipeline requests carry
the trusted workload context; caller tags cannot authorize scope. An unknown or
mismatched workload receives an explicit denial for a signed allow/enforce
policy, while an explicitly observe-only policy remains observe-only. Schema-v1
per-binary policies remain compatible.

Regressions cover identity-field mismatches, unauthenticated/unknown identity,
wildcard/incomplete scope rejection, v1 compatibility and different SNI on a
shared destination IP. Race tests, vet and whitespace checks passed for
`pkg/egresspolicy`, `pkg/pipeline` and `cmd/xhelixctl`.

SNI and DNS are observed connection metadata, not authenticated peer identity;
an attacker able to spoof an approved SNI can still satisfy that part of the
match. This does not prove that the current connection is denied before its
first network effect or that the configured backend readback succeeded. E06
remains partial; acceptance counts do not change.

### Joined verification after parallel implementation (2026-11-16)

After the executable-identity, database-volume, capability/effect and V3
bootstrap source changes were in place, the joined tree passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`.
`go vet ./...` and `git diff --check` passed. CGO-disabled builds succeeded for
the daemon, operator CLI and standalone verifier; `file` confirmed all three
outputs under `/tmp/xhelix-joined-build/` are statically linked x86-64 ELFs.

This is whole-tree source/build verification at package concurrency 2. It is
not default-concurrency load evidence, a release-artifact/provenance check, a
fresh disposable-kernel V3 transaction, or independent adversarial assessment.
L01 remains partial and the acceptance count does not change.

### Child-execution denial and maintenance-grant hardening (2026-11-16)

Hardened the fanotify exec decision path so missing/unresolvable executable
identity and `IntegrityEnforce` failures are non-overridable hard denials.
Signed maintenance grants can override only explicit path or scoped-policy
denials. When locked/sealed contracts are active, missing cgroup identity now
fails closed instead of falling through to an allow. The maintenance-chain
store clones grant/trust data, revalidates persisted signatures and expiry on
startup, serializes durable state with cache publication, and rejects duplicate
grant IDs so revoked grants cannot be replayed back into authority.

Race regressions cover mutated returned grants, duplicate/replayed IDs,
tampered persisted grants, missing cgroup with enforcing contracts, hard-denial
override attempts, and explicit scoped-policy maintenance exceptions. Race tests
and vet passed for `pkg/execguard`, `pkg/maintenancechain`,
`pkg/contractcompiler` and `cmd/xhelix`.

The role identity is kernel-observed PID-to-cgroup evidence. This does not
identify modules/scripts inside shared runtimes or prove real-kernel denial
effects. H03 remains partial; acceptance counts do not change.

### Parallel behavior-evaluation and baseline-admission improvements (2026-11-16)

The offline `tests/behaviorbench` harness now enforces total trace-byte and
sample-count budgets, caps and validates incident identifiers, scopes incident
latency keys to workload identity, and requires every scored test event to fall
inside an explicit exposure interval. This prevents out-of-window events or
reused incident IDs from distorting the false-alert denominator and latency
metrics. Synthetic fixtures verify these boundaries; they are not a production
accuracy or performance claim.

Pipeline baseline writes now use a typed final `LearningAdmission` value passed
through `ObserveWithAdmission`. The aggregator records the exclusion reason
while continuing to retain observations for detection and evidence; event tags
cannot grant learning authority, and signed-attribution/configured learning
gates remain independently enforced. The existing `learnable` metadata remains
separate because it also represents workflow provenance and lifecycle state.
Attribution rejection now leaves an explicit `attribution_reason` on the event
for diagnostics while the event remains available to detection.

Focused race tests passed for `pkg/baseline`, `pkg/pipeline` and
`tests/behaviorbench`. The joined command
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`
passed after the parallel changes. `go vet ./...`, `git diff --check` and
CGO-disabled static builds of the daemon, CLI and verifier also passed. L07
remains missing because synthetic replay is not sustained, independently
labelled comparative production evidence. Acceptance counts do not change.

### Baseline scorer replay adapter (2026-11-16)

Added a `behaviorbench.Detector` adapter around the production
`pkg/baseline.Scorer`, with a regression that loads a scoped baseline from the
real evidence store and exercises known-peer acceptance plus a novel-peer
alert after the configured two-window hysteresis. The adapter rejects duplicate
workload/hour observations so events cannot be mistaken for separate hourly
windows. Its scope is feature set-diff evaluation under legacy unauthenticated
subjects; it does not qualify the daemon pipeline, signed attribution, full
aggregation, kernel effects or production performance. L07 remains missing.

### Response, lifecycle, attribution-budget and integrated egress updates (2026-11-16)

Remote-IP response receipts now verify the same source IP that the ban backend
targets, including IPv6 and `src_ip` fallback; destination-only readback no
longer satisfies the verifier. This closes a target mismatch, not the larger
ownership-scoped rollback and independent backend-readback requirement.

The runtime-context receiver now caps concurrent sessions at 64, including
direct receiver use outside the sensor's own connection cap. Session slots are
released once on close and on failed entropy generation. This is one local
bound; total engine memory/CPU budgets remain incomplete.

Contract arming now snapshots the prior regular drop-in and mode, restores it
if later writes or daemon reload fail, removes newly created files on rollback,
and refuses symlink or non-regular managed paths. Tests use a fake systemd
runner, so they do not qualify live systemd, kernel, or end-to-end policy
activation.

A Linux integration regression drives an authenticated synthetic nginx workload
through the actual registry, pipeline, signed schema-v2 egress policy, legacy
baseline, and CEL rule engine. A new SNI on an IP the coarse baseline already
knows is denied and alerted while preserving workload attribution. No socket is
opened, so pre-effect kernel prevention is unverified. `L02` remains partial.

A native secret-release regression now allows tenant A's matching workload
grant and denies its attempt to present a valid tenant B grant before plaintext
delivery and accepted-release journaling. The test uses synthetic kernel
observations and does not qualify live BPF collection or socket transport.

The native ownership registry already enforces one owner per exact logical
resource. A regression now covers controller transfer, unrelated-resource
availability and persistence across reopen. Cross-subsystem ownership across
network, BPF, DB and XGenStack remains unresolved.

The baseline scorer microbenchmark completed one three-second run on Linux
amd64 / AMD Ryzen 5 3600: 212,106 calls, 15.55 microseconds/op, 7,486 B/op and
34 allocations/op. It measures one in-process known-peer score path and is not
a daemon, sensor, storage or enforcement budget. The full architecture goal and
partial acceptance items remain open; no completion count is promoted here.

### Frozen upward-drift reference for event-rate expectations (2026-11-16)

`RateDetector` now keeps an initial clean warmup reference separate from its
adaptive EWMA. It can identify a gradual upward trend even when each step stays
below the moving threshold. Once a window is scored as abnormal against either
reference, it does not enter the EWMA or percentile history. Incomplete windows
remain scoreable on their event count but cannot update any statistical
expectation. Regression tests cover gradual drift and this score-without-learn
boundary. D04 remains partial: downward drift, seasonality, persistence of the
frozen reference and a full change-point model are not implemented.

### Current joined verification and acceptance audit (2026-11-16)

The current joined source passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`,
`go vet ./...`, `git diff --check`, and CGO-disabled builds of `xhelix`,
`xhelixctl` and `xhelix-verify`; `file` confirmed all three are statically
linked x86-64 ELFs. The CSV audit parses to 96 rows: 42 complete, 48 partial,
5 missing and 1 unverified. No row was promoted solely for these component or
synthetic integration regressions. XGenStack cross-repository intent emission,
full nginx/PHP-FPM/database/secret qualification, kernel pre-effect effect
readback, cross-surface ownership, aggregate resource budgets and independent
adversarial evaluation remain open.

### Netfilter readiness readback hardening (2026-11-16)

`netban.Banner.EnsureNFT` no longer ignores every nftables setup error. It only
treats an explicit existing-object response as idempotent, then reads back both
typed timeout sets and the IPv4/IPv6 input drop rules before returning success.
Tests cover complete readback, duplicate objects, setup permission failure and
missing IPv6 rule. This verifies setup structure, not membership/readback for
each later ban, traffic-path effect, or rollback. E07 remains partial.

### Process-bound executable identity, authenticated causal handoff, and netban failures (2026-11-16)

Executable digests are now tied to boot ID, PID, process start time, cgroup ID,
and event time. Caller-provided digest tags are removed; events without a
verified generation binding remain detectable but cannot train executable
baselines. Authenticated runtime-adapter events use their signed source
identity and module-scoped execution record instead of pretending to carry a
kernel executable digest. Bindings are in-memory and expire after 24 hours, so
restart re-anchoring and legitimate cgroup migration remain limitations.

Runtime-context handoff now issues one-use, exact-scope tokens with five-minute
CLOCK_BOOTTIME expiry and rejects replay, expiry, and scope mismatch. The
pipeline consumes the authenticated causal-chain ID and records whether
context was inherited or missing. This does not yet propagate context through
queue retry/dead-letter infrastructure.

Netban now rejects invalid addresses, absent enforcement backends, and
safety-net vetoes as explicit outcomes. It records a ban only after backend
success, rolls back an XDP add if nftables add fails, preserves retry state if
rollback or unban fails, and retries expired removals. nftables add/delete uses
the injectable command runner with bounded command timeouts. Per-address
kernel readback, ownership leases, and verified traffic-path effect remain
open. The full race suite exposed and then fixed the synthetic nginx integration
fixture to establish a verified process-generation digest before asserting
baseline familiarity.

### Per-address nftables membership readback (2026-11-16)

`netban.Ban` now reads back the selected nftables set after an add (including an
idempotent duplicate) and confirms the exact parsed IP address is present
before publishing a successful local entry. Failed or missing readback triggers
an nft delete attempt; if cleanup fails, the result carries an explicit
uncertain-effect error and retains state for retry. Synthetic tests cover
exact-address matching, canonical IPv6 equivalence, successful membership
readback, duplicate verification, and uncertain cleanup. This does not verify
after-delete absence, XDP membership, the packet path, or shared ownership; E07
remains partial.

### Seasonal event-rate reference and exact netfilter ban verification (2026-11-16)

The rate detector now keeps a bounded 168-slot UTC hour-of-week EWMA for each
profile. After configured support, it scores upward and downward deviations
against the corresponding slot, including low-volume anomalies below the
ordinary event floor. Anomalous or incomplete windows do not update seasonal,
EWMA, percentile, or frozen-reference expectations. Tests cover a repeated
quiet-hour pattern followed by an abnormal rise, and verify the seasonal
expectation remains unchanged. This is UTC seasonality only; timezone and DST
semantics, persistence, long-horizon change points, and seasonal calibration
under unusual workload schedules remain open. D04 remains partial.

The netfilter ban path now reads the selected set and parses membership as an
IP value before reporting success, including after duplicate-add responses or
an add command error that may have arrived after kernel application. Missing
membership triggers cleanup; cleanup uncertainty is surfaced distinctly and
retained for retry. This still does not read back membership absence after
unban, confirm XDP set state or actual packet drops, or establish shared
ownership leases. E07 remains partial.

The behaviorbench holdout-app split now excludes all roles and versions of an
application from its own training set. Cross-role leakage is covered by a
regression. This improves split validity but does not supply L07's production
pipeline, real-effect, comparative or sustained-load measurements.

The file alert sink now uses bounded defaults even when configured with zero
rotation fields: 64 MiB active file, seven retained files, and maximum accepted
record size no greater than one file. Rotation failures stop delivery instead
of growing disk usage; negative/oversized limits are rejected and tests cover
recovery after rotation errors. This bounds one sink only; webhook queues,
other stores and whole-process resource budgets remain open under J01.

Rate-detector learning now rejects duplicate or reordered hourly windows per
profile and increments a stale-window counter. This prevents replayed hourly
samples from warming a model or repeatedly applying evidence. The accepted
last-hour watermark is part of each durable profile checkpoint; a restart
regression confirms both reordered and duplicate hours are rejected without
changing the model. A monotonic observed-window count and
stale/rejected/profile-drop/persistence health are exported as
`baseline:rate-windows` into daemon telemetry and the promotion health monitor.
The local checkpoint checksum is not an anti-rollback anchor: restoring an
older valid checkpoint can roll back the watermark. Diagnostic counters and
telemetry-health windows are process-local and restart from zero.

### Contract proposal approval binding (2026-11-16)

Before applying a reviewed application declaration, the daemon now validates its
JSON app binding against the proposal's app key, validates the declaration,
recompiles the proposed artifact, verifies its hash against the proposal's
reviewed target SHA, and checks the manager's post-apply compilation hash.
Decision records require a nonempty reviewer identity. Cross-app approval and
stale/mismatched target hashes have regression coverage. B09 remains partial:
there is no atomic transaction spanning proposal decision, registry mutation,
compiler state and activation; evidence coverage/incident gates and live
activation/crash recovery qualification remain open.

A source review confirmed that xhelix currently has separate signed workload
intent, authenticated runtime telemetry and native-control ownership/recovery
components, but no complete paired XGenStack bridge joining these protocols.
No unused wire envelope was added. K01/K02/K05 remain partial pending paired
protocol implementation, platform-wide floor coverage and an integrated staged
policy/readback/traffic-gate transaction.

The alert file sink now also accounts for bytes returned by partial/failed
writes and reopens a missing writer before later sends. A regression injects a
short write, checks that capacity accounting reflects it, then verifies writer
recovery. This is not an fsync/power-loss guarantee and does not cover aggregate
filesystem quota or coordination across multiple daemon instances.

### Joined verification after current implementation batch (2026-11-16)

The joined current source passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `git diff --check`, and CGO-disabled builds of `xhelix`, `xhelixctl`, and `xhelix-verify`; `file` confirmed each output is a statically linked x86-64 ELF. The audit remains 96 rows: 42 complete, 48 partial, 5 missing and 1 unverified (42/96 = 43.75%). The work in this batch improves partial rows only; it does not satisfy the end-to-end reference stack, XGenStack paired bridge, supported-kernel matrix, real packet-path proof, aggregate resource budget, independent comparative evaluation or adversarial assessment requirements.

Proposal approval and rejection now serialize through a provider mutex, closing
the in-process approve-vs-reject race where a rejected proposal could still
mutate the live registry after an earlier pending read. A concurrent regression
asserts exactly one decision wins and that persisted decision matches the live
registry declaration. This is process-local serialization only; crash atomicity
across the proposal store, appregistry and compiler/activation state remains
unresolved.

### Post-serialization joined verification (2026-11-16)

After adding in-process serialization for contract approve/reject, the full
current tree again passed
`XHELIX_DISPOSABLE_KERNEL=0 XHELIX_REQUIRE_FOREIGN_SDK=1 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `git diff --check`, and CGO-disabled builds of all three primary binaries; `file` confirmed static x86-64 ELFs. The 96-row audit remains 42 complete, 48 partial, 5 missing and 1 unverified. No live host enforcement, XGenStack code, service configuration or deployment was changed.

### Additional implementation batch — downward drift, network effect readback, PHP adapter, chain mirror (2026-11-16)

- Baseline rate analysis now scores material downward deviations against the frozen reference as well as unexpected increases. An anomalous window does not train the moving baseline or increment clean-history readiness. Regression coverage checks repeated zero windows. D04 remains partial: change-point detection, robust seasonal calibration, DST/local-time behavior and model persistence are not implemented.
- nftables removal now performs a separate set readback and reports success only when the exact address is absent. An uncertain delete/readback retains retry state. E07 remains partial because packet-path effects, XDP readback, shared firewall ownership and live backend qualification are absent.
- Added an explicit PHP 8.1+ signed runtime telemetry SDK and Go interop tests. PHP 8.3 syntax, canonical signature, and credential-bound packet session normal/violation cases passed in a disposable image with sockets and sodium. It does not instrument PHP-FPM/frameworks/drivers, attest module honesty, or provide supported FD_CLOEXEC control; Java is still absent. C09 remains partial.
- The daemon now wires the optional off-host chain mirror to newly finalized batches. It uses TLS 1.3 mTLS, validates exact receipts and emits degradation/gap alerts. The bounded retry queue is memory-only, old chain batches are not replayed, and there is no receiver implementation or independent remote durability proof. J07 remains partial.
- Updated the runtime adapter protocol and SDK evidence, audit rows C08/C09/J07, and CI prerequisites for PHP. Ubuntu's PHP CLI brings the common sockets extension and bundled sodium; CI explicitly checks both extensions before running required-mode PHP tests.

These changes do not by themselves change the 96-item completion count; all four acceptance rows remain partial. The joined verification for this batch is pending. No running service, host policy, or deployment was modified.

### Joined verification for the additional implementation batch (2026-11-16)

`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...` passed on the joined worktree, as did `go vet ./...`, CGO-disabled builds of `xhelix`, `xhelixctl` and `xhelix-verify`, static ELF inspection with `file`, and `git diff --check`. The local Go suite skipped PHP interop because PHP CLI is not installed on this host. Separately, the PHP contributor ran `XHELIX_REQUIRE_FOREIGN_SDK=1` PHP canonical-signature and credential-bound normal/violation packet tests under PHP 8.3 with sockets and sodium in a disposable container. The 96-row audit remains 42 complete, 48 partial, 5 missing and 1 unverified (43.75% complete); C09 and J07 remain partial. No production service, host configuration or deployment was changed.

### Bounded resource inventory, attribution-loss gating, receiver, and pipeline benchmark (2026-11-16)

Added `pkg/budget.Inventory`: a capped resource registry with atomic multi-resource reservations, high-water counters, rejection counts, and sticky accounting-fault health. `FileTaint` now caps configured entries at 8,192, caps a path at 4,096 bytes, charges a conservative per-entry byte estimate, and reports write attempts, evictions, rejected writes, and accounting health. The pipeline uses checked admission. When file-writer provenance is evicted or rejected, the triggering and later events are tagged with incomplete causal history, made nonlearnable, and removed from baseline-known suppression. `Pipeline.AttributionHealth()` exposes the component snapshot. Daemon telemetry now exports a cumulative `attribution:file-taint` loss counter and includes FileTaint stats in `telemetry.health`; loss therefore reaches the existing telemetry evidence/promotion gate. This is not a whole-process budget, and its byte estimates are not heap measurements.

Added the standalone `pkg/chainmirror/receiver` reference service package. It requires explicit mTLS-certificate-to-host and Ed25519-key pins, an explicit sequence/hash anchor, contiguous predecessor checks, exact idempotent retries, a single-writer store lock, bounded in-flight requests, record and disk caps, private safe storage paths, and fsync before returning a receipt. Startup rejects corrupt or incomplete journal data. A real `Pusher` to TLS receiver interoperability test exercises the client wire contract. The receiver is not configured, daemon-wired, or deployed; same-repository code and local storage do not establish independent administration, rollback-protected remote durability, backup integrity, or completeness. J07 remains partial.

Added `BenchmarkPipelineNetConnect` over the production `Pipeline.Handle` path with process-generation digest binding, egress-policy lookup, autobaseline admission, and CEL evaluation. One 3-second run on Linux amd64 / AMD Ryzen 5 3600 measured 201,560 synthetic events: 53,254 events/s, p50 12.675 us, p95 30.138 us, p99 112.215 us, 8,586 B/op, 66 allocs/op. Baseline-state accounting was 1,078 B against a 32 MiB configured component cap. This does not exercise kernel collection, signed workload registry, persistent sinks, DB/secrets, effect verification, daemon concurrency, real workload prevalence, false blocks, or sustained production load; L07 remains missing.

Updated the 96-row CSV evidence for durable rate-baseline state, the bounded resource components, the sender outbox plus standalone receiver, and the synthetic benchmark. Strict acceptance counts remain 42 complete, 48 partial, 5 missing, and 1 unverified (42/96 = 43.75%). No completion row was promoted from these component tests or synthetic measurements.

Verification on the joined local Go worktree passed: `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `git diff --check`, and CGO-disabled builds of `xhelix`, `xhelixctl`, and `xhelix-verify`; `file` confirmed all three outputs are statically linked x86-64 ELFs. Focused race tests also passed for `pkg/chainmirror/...`, `pkg/budget`, `pkg/source`, `pkg/pipeline`, and `tests/behaviorbench`; the pipeline benchmark completed. PHP CLI is not installed locally, so this run did not execute the optional PHP SDK tests. No service or container was started, changed, or deployed.

### Behavior-engine continuation batch — DB fast path, bounded alert dedup, enforcement readiness, effect binding (2026-11-16)

- Added an authenticated runtime database operation fast path for a rolling 15-minute early warning. It scores only warmed exact-profile/resource models, does not train hourly expectations, marks partial values as lower bounds, and uses exact event timestamps at the rolling cutoff. Rolling observations, replay identities, sequence state, alert cooldowns and verdict outbox updates are checkpointed and replayed from a bounded fsynced journal before exposure. Capacity loss and scoring failure gate learning/promotion. It remains detect/log only; adapter reports do not cover native database activity or prove the reported query semantics, so native audit/proxy integration and held-out workload validation remain open.
- Alert deduplication now caps at 8,192 clusters with one reserved capacity summary slot. Stale clusters are expired during new-key insertion; overflow is visible in API and telemetry health. Counters describe new-key observations and overflow observations, not deduplicated cardinality. Health remains degraded until reset after any overflow.
- Response effect verification now binds the receipt target inside the central verifier validation to the exact target computed by the executor. A wrong-target receipt regression is covered; no independent production effect verifier is wired.
- Capability discovery now distinguishes an `nft` binary from effective `CAP_NET_ADMIN`; network action plans require both subsystem readiness and effective capability. The former `BPF_OVERRIDE_RETURN` inference from the unrelated `bpf_stats_enabled` sysctl is removed; the helper is reported unavailable until a verifier-load probe exists.
- Added a canceled HTTP request regression: instrumented execution sends a terminal `canceled` report on bounded background context and excludes it from clean learning.

The frozen audit remains 96 rows: 42 complete, 48 partial, 5 missing and 1 unverified (43.75%). These changes improve partial rows only. Full joined `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, CGO-disabled builds of all three primary binaries, and static ELF inspection passed; focused post-edit race tests and vet passed for alertdedupe, response, runtime capability reporting, runtimeadapter and daemon. The missing held-out real-workload evaluation, eBPF enforcement backend, full instrumented application reference stack, independent production effect verifiers, whole-engine aggregate budgets and external adversarial/kernel qualification remain open. No service, host policy or deployment was changed.

### Scoped egress enforcement truthfulness (2026-11-16)

The egressguard path previously passed `LineageID` where its backend contract required a cgroup ID, while its nftables fallback ignored scope and installed host-wide IP denies. The pipeline now passes the observed cgroup ID separately from lineage; deny-cache entries include lineage, cgroup and destination; missing cgroup identity is rejected; and failed pushes are not cached, allowing retry. The unsafe host-wide nftables writer was removed, and that backend is observe/shadow-only. With the eBPF backend still unimplemented, enforce-mode selection degrades to observe and each deny attempt emits an explicit failure alert. Safety-net vetoes are distinct. A successful future backend submission is still marked unverified because no independent packet-path readback exists.

Regressions cover cgroup forwarding, missing-cgroup rejection, failed-push retry, cgroup-separated cache scope, refusing global nftables adds/removes, enforce-mode backend selection and pipeline failure visibility. The 96-row checklist remains 42 complete, 48 partial, 5 missing and 1 unverified (43.75%); E06/E07/L02 remain partial. Current full `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, focused egressguard/pipeline/integration race tests, current CGO-disabled static builds of all three primary binaries, and `git diff --check` passed. This makes the safety boundary more truthful but does not deliver pre-effect application-scoped network enforcement. No live nftables rules, host policy, service or deployment were changed.

### Scoped egress backend implementation — 2026-11-16

Implemented a typed exact endpoint path (`IP + protocol + port + observed cgroup ID`) from the pipeline into a dedicated cgroup-v2 eBPF backend. The standalone BPF ELF has bounded exact-match deny state and hooks for connect4/connect6 plus UDP sendmsg4/sendmsg6. The loader requires an explicit `hardening.egressguard.dedicated_cgroup_root`, refuses the cgroup2 mount root, resolves the observed cgroup ID only inside that subtree without following symlinks, bounds subtree scans and map/link state, uses monotonic TTLs, serializes updates and expiry cleanup, queries effective hooks before/after attachment, refuses preexisting hooks, and detaches links on daemon shutdown. Legacy nftables remains unable to enforce application scope; fallback stays fail-closed.

Local verification: `go test -race -count=1 -p 2 ./...` passed; `go vet ./...` passed; `make build` and `make static-check` passed with static primary binaries; `make ebpf` produced the BPF ELF; `python3 -m unittest scripts.release_test -v` passed 14 tests; focused ABI tests cover byte order and cgroup resolver symlink confinement. A subsequent `make vm-egressguard` run passed in a disposable Linux 6.8.0-147-generic VM: the production object passed verifier load, all four cgroup sock_addr hooks attached, exact IPv4 and IPv6 TCP connect and unconnected UDP sendmsg entries denied with EPERM, nonmatching TCP/UDP endpoints were allowed, and links closed before the guest PASS marker. IPv6 is now mandatory in the VM fixture rather than a silently skippable case. See `/tmp/xhelix-native-vm/preflight-tdaxukxz/{serial.log,result.json}` for hashes and metadata. This is one kernel and a fixture-level syscall result, not independent packet-path readback or production qualification. The rerun result recorded kernel SHA-256 `41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`, egressguard object SHA-256 `8864546c8401acc4e9ecaabfef3a3f0d82fcf4c4b9a2d65a993e0039bfba58ec`, and fixture SHA-256 `d3d6cd49da52ed6c6e744fd9abbb0dbeb5a7d0fd3d0432fc3138a5b3fc05e4ec`. IPv6 runtime cases, AF_PACKET/raw socket coverage, UDP paths beyond supported hooks, supported-kernel matrix and resolution of the privileged query/attach race remain open. E06/E07/L02 remain partial; the audit completion count does not change.

### Fail-closed budget arithmetic and delayed-event windows — 2026-11-16

`pkg/budget.Budget` now uses saturating `uint64` accumulation and exposes a sticky `AccountingFault` in results/snapshots; `AnyExceeded` treats an accounting fault as exceeded. Negative event timestamps fail closed before Unix-minute conversion. Delayed events within the retained 24-hour ring update their original bucket; they enter the rolling hour only when younger than 60 minutes and the day only while younger than 1,440 minutes. Older observations affect lifetime operation totals without regressing the latest window or `LastActivity`.

Regression coverage includes overflow, epoch minute zero, pre-epoch fractional timestamps, 59/60-minute boundaries, 24-hour retention, and advancing after delayed events. Focused race tests, vet and diff checks pass; commit `36d6131`. This prevents arithmetic undercount within each Budget but does not create a shared aggregate engine budget: J01 remains partial.


### Bounded hourly scorer state (2026-11-16)

The hourly scorer now caps retained profiles, feature entries, key sizes, hysteresis entries and fleet-rare state. Capacity overflow marks evidence incomplete and blocks learning/sealing instead of silently truncating. Historical baseline rebuild and approved-envelope load calculate limits before replacing live state; failure preserves the previous in-memory baseline. Deleting profiles and resetting on approval replacement reconcile retained-entry counters. Scorer stats and the daemon telemetry health API expose capacities and blocked state. Review/seal readiness now blocks on both scorer evidence-capacity loss and fleet-rare enrichment-capacity loss. Regression tests cover bounded admission, historical/approved load behavior and telemetry/readiness propagation. Focused `go test -race -count=1 ./pkg/baseline`, `go vet ./pkg/baseline`, full `go vet ./...`, and `git diff --check` passed. This bounds the scorer component, not all allocations/queues in the engine; J01 remains partial.

The acceptance CSV records these limits and the disposable egressguard VM evidence. Audit completion counts are unchanged. No host BPF attachment, service operation or deployment was performed.


### Bounded database packet semantics (2026-11-16)

The coarse MySQL/PostgreSQL/Redis parser now rejects payloads larger than the eBPF capture bound, verifies declared MySQL and PostgreSQL frame lengths, and requires one complete Redis inline/RESP request before classifying it. Redis AUTH password material is no longer copied into the object feature; SELECT/PING/FLUSH/SCAN and EVAL/EVALSHA avoid treating non-key arguments as objects. Regressions cover malformed/truncated frames, oversized data, concatenated commands and AUTH redaction. `go test -race -count=1 ./pkg/dbsemantic ./sensors/ebpf`, targeted vet and `git diff --check` passed. This remains a coarse leading-packet parser; encrypted traffic, native DB audit, prepared statements, full query normalization, multi-key completeness and behavior over existing connections remain open (F01/F06 partial).

### Egress kernel-state readback and verified mutation reporting (2026-11-16)

Scoped egressguard mutations now separate `Submitted` from readback status. The BPF backend independently looks up the exact deny-map key and expiry, queries effective cgroup hook program IDs, and only reports installed when the tuple, unexpired value, and all owned hook IDs match. Remove readback verifies key absence and either continued ownership while other denies remain or all hooks detached after the final deny. The pipeline emits `kernel_state_verified` only for complete installed-state evidence; malformed or unavailable readback fails closed. It also records that enforcement applies to subsequent matching connect/sendmsg calls. Because observation and policy push are asynchronous, this cannot retroactively block the first connect that generated the event or terminate an already-open socket. This is a point-in-time local kernel state observation, not durable attestation and not proof that every packet path stays governed after the query. The disposable Linux 6.8.0-147-generic VM passed exact IPv4/IPv6 TCP connect and unconnected UDP sendmsg deny/allow cases, install/remove readback, negative controls, and final link-detach readback. Artifact: `/tmp/xhelix-native-vm/preflight-4baiw4mp/{serial.log,result.json}`; kernel SHA-256 `41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`, object SHA-256 `8864546c8401acc4e9ecaabfef3a3f0d82fcf4c4b9a2d65a993e0039bfba58ec`, fixture SHA-256 `7a8f329898baeef2b06599318be21cc00d4f0f71ac69b05a2277266fa23b99c5`. Focused race tests/vet and the disposable VM passed. E06/E07/L02/L06 remain partial because raw-socket/other-path coverage, external independent effect verification, rollback-under-live-traffic, shared ownership and supported-kernel matrix are not established. No host attachment or running service change occurred.

### Durable process-to-executable identity across daemon restarts (2026-11-16)

Executable bindings are now persisted in a versioned, checksummed SQLite journal scoped to the current kernel boot. Startup validates the journal, enforces row/byte and per-process execution-generation caps, prunes records from prior boots transactionally, and restores valid bindings for still-identifiable process generations. New bindings are committed before they enter the in-memory attribution map; process exit removes durable bindings. A journal write/delete error clears attribution and poisons further lookups/admissions in that daemon instance so events cannot silently retain stale identity. Database paths are checked before SQLite opens them and held at mode 0600. The journal does not hash `/proc/PID/exe` at restore, avoiding an unsafe assumption that a current PID still represents the earlier exec.

The image hasher now hashes current bytes on every `Compute` call. A repeated in-place replacement regression demonstrated that device, inode, size, mtime and even ctime could remain unchanged while contents differed; this intentionally trades cache speed for digest freshness. The agent-reported validation passed `go test -race ./pkg/imagecache ./pkg/pipeline -count=1`, `go vet ./pkg/imagecache ./pkg/pipeline`, `git diff --check`, and 10 repeated runs of the replacement test. This only covers events routed through this cache and is not universal sensor identity. A fresh whole-tree verification is still required; A12 remains partial and no checklist completion count changes.

### Shared estimated-state budget for attribution caches (2026-11-16)

The daemon now creates one shared `budget.Inventory` and passes it to file-taint, the durable process-executable journal, and the chainmirror outbox. These retain their component-specific caps and also reserve estimated state from a shared 128 MiB ceiling. The process journal restores and reserves persisted row/byte totals at startup; insert/replace/delete adjustments are transactionally coordinated with SQLite and compensated if commit fails. The chainmirror outbox restores file bytes and record count, reserves before writes, compensates failed writes, and marks itself fail-closed if compensation fails. Shared aggregate cap registration accepts stricter existing limits but never widens them. Capacity rejection is distinguishable from accounting faults. File-taint health reflects shared inventory rejection; the daemon exposes a coherent resource snapshot/health in health and telemetry APIs; baseline event-learning and review/seal gates fail closed when shared resource health degrades.

Race tests and vet passed for `pkg/budget`, `pkg/source`, `pkg/imagecache`, and `pkg/chainmirror`, including aggregate-capacity rejection before durable admission, accounting restore, compensation, and process-exit release. This is explicitly not a whole-engine budget: scorer/model, sensor queues, alert sinks, runtime contexts, and other caches are not yet charged to the shared inventory; byte values remain estimates rather than measured RSS. J01 remains partial. A fresh joined whole-tree run is pending.

### Follow-up enforcement and protocol bounds (2026-11-16)

The cgroup egress BPF hooks now check exact endpoint deny entries across the current cgroup and its ancestors. A disposable Linux 6.8 VM regression moved the process to a nested child under a protected cgroup and verified IPv4/IPv6 TCP and unconnected UDP denies plus nonmatching allows; QEMU exited successfully. The scan is capped at 64 ancestors and fails closed for deeper hierarchies; other socket paths and kernel compatibility remain open, so E06/E07/L02/L06 remain partial. Artifact: `/tmp/xhelix-native-vm/preflight-dt66m6rp/`; egressguard object SHA-256 `6d12d7e1f4595b63403b7d29f2cfefb04dffd2910fb066715c4bce0f2d1eaebb`.

The dedicated XGenStack incident socket now rejects inbound length-prefixed frames above 4 KiB before allocating or reading the declared body; ordinary local API servers retain the 16 MiB default. Prefix-only oversize regressions, local API race tests, and isolated bridge race tests passed. The snapshot bridge remains read-only and lacks a paired XGenStack client; persisted cross-restart anti-rollback/freshness must be enforced by that consumer. K01/K03 remain incomplete.

### Durable short-window database behavior alerts (2026-11-16)

The runtime database operation fast path now journals every accepted report ID and exact-timestamp counter contribution in a bounded append-only sidecar, fsyncing each record before making it available for scoring. Restart validates checksums and replay IDs, then rebuilds the rolling `[event time − 15 minutes, event time]` window without relying on three coarse 5-minute buckets. The alert/checkpoint transaction persists its dedup marker before journal compaction. Legacy checkpoint versions 1 and 2 migrate to version 3 and wait for one complete fresh 15-minute window before fast verdicts. The journal is capped at 8 MiB/65,536 replay IDs/262,144 contributions with 16 KiB maximum records; malformed or truncated state fails initialization closed.

Race tests passed for `pkg/baseline`; vet passed there, and the daemon package test passed. This closes the previous restart reset/cutoff ambiguity for authenticated adapter reports. It remains detect/log only, does not observe native DB activity, and per-operation fsync latency plus duplicate alerts across adjacent rolling-window suppression periods remain open. F04/F05 stay component-level requirements; no checklist completion count changes.

### AppArmor activation and disarm recovery journal (2026-11-16)

The contract armer's existing durable transaction journal now includes AppArmor profile preimages (bytes and mode) alongside systemd drop-ins. It records mutation intent before loading a profile, restores old profile content and reloads it during recovery, and journals disarm/unload transactions. Unsafe paths, malformed journals, parser failures, ambiguous removals, or failed restore/unload keep the journal and block later mutations. Tests inject parser operations and cover load failure restoration, interrupted recovery, unload failure, missing artifacts, unsafe paths, and daemon-reload failure. `go test -race ./pkg/contractarm ./cmd/xhelix` and focused vet passed; tests did not invoke the host parser or mutate live policy.

This is component-level recovery, not full activation assurance. `RestartAndVerify` auto-rollback and `DisarmUnits` orphan cleanup still mutate outside the journal, kernel-loaded prior profile state is not sampled independently, and no real AppArmor kernel/parser recovery drill was performed. B09/L05 remain partial.

### Joined continuation verification (2026-11-16)

The current joined tree passed `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `make build`, `make static-check` (all 13 binaries were verified static), and `git diff --check`. The 96-row audit remains 42 complete, 48 partial, 5 missing, and 1 unverified (43.75% strict completion); no row was promoted. The ancestor-cgroup egress fixture passed separately in a disposable Linux 6.8 VM. Default-concurrency/load qualification, supported-kernel/distro matrix, AppArmor live kernel recovery, production workload effect verification, paired XGenStack client, whole-engine budget coverage, held-out real-workload evaluation, and independent adversarial assessment remain open. No host policy, service, or deployment was changed.

### Process-generation attribution, shared scorer budgets, DB alert cooldown, and contract-arm recovery (2026-11-16)

- Process graph state is keyed by trusted boot ID, PID, and process start time. A reused PID retires only the old generation, delayed stale exits cannot remove the new process, and event attribution uses exact process generation plus cgroup. Parent edges and causal inheritance require matching observed boot, plausible chronology, cgroup, and known matching PID namespace. Unknown namespace omits the edge and inheritance. Authenticated deployment scope remains bound to explicitly signed direct process references and is never inherited by a child. The sensors do not currently report PID namespace IDs or parent start-generation identity, so some ancestry is intentionally unavailable; this is not complete cross-process request/module causality.
- Scorer profile/features/digests, hysteresis state, fleet-rare state, and rate-detector histories reserve estimated bytes from the daemon's shared engine inventory. Restoration, replacement, eviction, and admission are accounted. Shared budget exhaustion blocks scorer learning/admission, freezes rate-model learning, or fails rate-state restore closed. `RateDetector` reserves 16 KiB per profile plus key bytes to cover its bounded 1,024-sample history. Proposal/approval/incident/authorization metadata, many sensor queues/maps/caches/runtime contexts, durable checkpoint disk bytes, temporary rebuild allocations, and Go map/runtime overhead remain outside the inventory; it is an estimated-state budget, not a measured RSS or CPU/I/O ceiling.
- Database rolling alert suppression now uses a persisted elapsed 15-minute cooldown anchor rather than aligned buckets, preventing overlapping-window duplicate alerts immediately across bucket boundaries while allowing a later alert if the anomaly persists. A focused race regression covers the boundary and cooldown expiry.
- `Disarm`, `DisarmUnits` orphan cleanup, and `RestartAndVerify` auto-rollback now use recoverable journals for systemd drop-ins and AppArmor profile preimages. Fake-only tests cover interrupted cleanup, restoration on daemon reload/restart failure, unload failure, re-arm blocking, and preserving profiles referenced by other unit files and unit drop-ins. Reference checks scan configured standard systemd unit roots with bounded file/entry budgets; transient D-Bus units, alternate systemd roots not configured, and parser-level effective-unit resolution remain unqualified. No real systemd/AppArmor parser or kernel loaded-state recovery was exercised.

Verification on the joined tree passed `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `make build`, `make static-check` (13 static binaries), and `git diff --check`. The 96-row acceptance audit remains 42 complete, 48 partial, 5 missing, and 1 unverified; D06/J01/L05 remain partial. No service, host policy, or deployment was changed. No changes were pushed.

### Egress packet-path extension and aggregate alert/incident inventory (2026-11-16)

The exact-tuple egress guard now attaches a fifth `cgroup_skb/egress` hook in addition to connect and UDP sendmsg hooks. It checks TCP/UDP destination IP, protocol and port against the scoped deny map, covering packets on already-connected/inherited sockets and raw IPv4/IPv6 UDP in the disposable fixture. The Linux 6.8.0-147-generic VM exited 0 with `guest_verdict=PASS`; the fixture makes inherited-TCP denial fatal, verifies raw IPv4/IPv6 UDP deny and allow controls, descendant scope and all-five-hook install/remove readback. The object SHA-256 is `e5a959f0997703c80b0aee8fe388ee926b5613777c1e8e701a5ac526da9f67d1`. This is one VM/kernel and exact IP/protocol/port matching: it does not inspect QUIC semantics, cover arbitrary L4 protocols, prevent a first event before a policy is installed, or establish a supported-kernel matrix.

The daemon initializes one `budget.Inventory` before the alert path and passes that same inventory into foundation state. Alert Bus main/per-sink queues, the retained alert ring, dedupe clusters and bounded overflow summary, and incident restriction state reserve estimated memory/count capacity and reconcile it on release, replacement, restore or write failure. Capacity/accounting failures are exposed as degraded state or fail the relevant admission closed. Alert payload admission performs a bounded preflight before copying, reserves the shared budget, then snapshots tags, raw JSON, process ancestry and evidence IDs; oversized or unsupported custom raw marshalers are rejected without invoking them. A regression mutates caller-owned nested raw data after enqueue and verifies exact large-integer evidence is unchanged. These additions improve aggregate accounting but do not cover every sensor queue/map/cache, proposal/approval/authorization state or disk bytes; amounts are conservative estimates rather than measured RSS, and the inventory does not cap aggregate CPU/I/O.

Focused verification passed: alert race tests; daemon package tests; alert/daemon vet; egressguard race tests and vet; BPF compilation; packaging tests; disposable egress VM; and `git diff --check`. This batch is recorded against partial criteria only; no acceptance row is promoted. Commits: `8e5d1e4` and `fae5780`. No service, host policy or deployment was changed.

### Joined-tree verification after packet-path and inventory changes (2026-11-16)

After correcting a test fixture to expect five egress hook IDs, the complete `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...` suite passed. `go vet ./...`, `make build`, `make static-check` (13 statically linked release binaries), `make ebpf`, and all 14 `scripts.release_test` cases passed. The VM egress artifact from the same implementation passed separately as recorded above. The frozen acceptance counts remain 42 complete, 48 partial, 5 missing and 1 unverified (43.75% strict completion); no status was promoted. Default concurrency and sustained load, supported-kernel/distro qualification, main sensor-object runtime loading, all sensor/resource inventory coverage, and end-to-end XGenStack incident consumption remain open. No host policy, daemon or deployment was changed.

### XGenStack incident-consumer and Guardian restart gate (2026-11-16)

In the XGenStack worktree, added a v2 snapshot consumer with strict duplicate-key/schema/hash/freshness/target checks, a durable root-owned revision cursor, persisted active restrictions, and serialized permits held through a guarded effect. A read-only adversarial review confirmed the method, length-prefixed envelope, canonical snapshot hash, and machine target match the XHelix producer. The review also found that XHelix intentionally accepts only a dedicated non-root peer while `xgs-agent.service` runs as root. The bridge now has an opt-in fetch path that launches the same root-owned XGS binary with a configured non-root UID/GID for the socket read; root retains the durable state. An explicit root-owned service-unit-to-application-scope file is required; unit names and slugs are not guessed. Guardian's managed systemd restart path acquires and holds a permit through `systemctl restart`, and bridge initialization failure blocks that path when enabled.

Regression evidence: `cd /home/xgenstack.com/backend && go test -race -count=1 ./agent/xhelixincident ./agent/guardian`, `go vet ./agent/xhelixincident ./agent/guardian ./cmd/agent`, `go test -vet=off -run '^$' ./cmd/agent`, and scoped `git diff --check` passed. This is component and compile evidence only: no live XHelix socket interoperability, credential/UID install qualification, real service restart/readback, or XGenStack full-suite run was performed. The XGS changes remain uncommitted in a heavily dirty worktree and were not deployed. Other XGenStack lifecycle paths, Docker `Restart=` behavior, cross-restart independent rollback anchoring, host/workload containment, and one-owner enforcement across the platform remain open. The audit CSV changes K03 from missing to partial; counts are now 42 complete, 49 partial, 4 missing, 1 unverified (43.75% strict completion). No host policy, service, or deployment was changed.

### Measured runtime workflow support at signed sealing (2026-11-16)

The baseline review now reports successful authenticated runtime execution counts and clean-window counts per exact profile ID. `SealReviewed` and `SealAuthorized` require each selected profile ID to have at least three successful executions across two clean hourly windows when authenticated identity is required. Pending, failed, rejected, or legacy markerless windows contribute no coverage. The selector is the canonical `ProfileKey`, so application, tenant, version, role, module, workflow and binary identity remain bound rather than pooling same-named routes across versions. Counts enter the candidate hash and signed approval receipt; unsigned `SealApproved` is refused for authenticated workloads. Approval load validates counts against retained event/window evidence.

Race verification passed for `./pkg/baseline`, `./cmd/xhelix`, and `./cmd/xhelixctl`; targeted vet and `git diff --check` passed. Regressions cover a wrong workflow label, one-window/low-count support, rejected windows, exact profile scope, signed seal, and restart restoration. B08 remains partial: the operator can omit critical workflows without an independent required-workflow catalog; signed adapter labels are not independent proof that all business flows ran; startup/reload/migration/outage coverage is not established; and successful observations made after sealing are not yet replayed into measured coverage after daemon restart. The acceptance totals remain 42 complete, 49 partial, 4 missing, and 1 unverified (43.75% strict completion). No service or deployment was changed.

### Preventing omission of already-observed workflow profiles (2026-11-16)

Authenticated signed sealing now requires the authorization to enumerate every
workflow profile already present in the candidate review. This prevents an
operator from selecting only the best-covered observed route while leaving a
second observed route outside the signed coverage claim. Profile identifiers
remain exact `ProfileKey` values; unknown selectors still fail their measured
support check. A race regression builds two independently supported routes and
proves that signing only one is rejected while signing both succeeds.

`go test -race -count=1 ./pkg/baseline ./cmd/xhelix ./cmd/xhelixctl`, targeted
`go vet` for the same packages, and `git diff --check` passed. B08 remains
partial: an observed-profile set cannot prove that unobserved critical business
workflows exist, and adapter labels are still self-reported. Startup, reload,
migration, outage, and rare-workflow completeness plus post-seal coverage replay
remain open. No acceptance row was promoted and no service or deployment was
changed.

### Restart-safe post-seal workflow measurements (2026-11-16)

The scorer now rebuilds clean post-seal workflow measurements from retained
window history on startup. Replay begins strictly after the signed approval
hour, requires the same subject/evidence/negative-intelligence/incident gates
as live learning, deduplicates to one measurement per exact profile and hour,
and uses the greatest completed-execution count when duplicate records exist.
Replay only updates review evidence counters; the approved permission sets and
their signed hash remain unchanged. Live scoring uses the same hourly
deduplication. A 32,768 profile-hour cap charges the shared estimated-memory
inventory; read, overflow, or capacity failures set promotion blockers.

The regression seals a signed profile, scores two novel post-seal windows,
restarts, verifies the reconstructed count, proves duplicate history rows do
not inflate it, confirms repeated reload is idempotent, and checks the active
permission set and approval hash are unchanged. The full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...` suite and
`go vet ./...` passed. B08 remains partial: replay is bounded by configured
`LookbackDays`, so older post-seal windows may be conservatively undercounted;
there is not yet a lifetime coverage journal or a separately signed required
workflow catalog, and business-flow completeness remains unproven. No
acceptance row was promoted; no service or deployment was changed.

### Runtime-adapter state charged to the shared inventory (2026-11-16)

`runtimecontext.NewReceiverWithInventory` now registers a finite runtime-entry
ceiling and charges estimated shared bytes/counts for sessions, active
execution contexts, retained attempt/result identities, and one-use handoff
tokens. Admission reserves before storing state; session close, execution end,
stale-context expiry, and handoff consume/expiry release their reservations.
Reservation failures reject new state; operation-report failure remains
observable but marks that execution nonlearnable. The runtime-adapter sensor is
wired to the same daemon inventory used by alerts, scoring, and foundation
state, so capacity rejection also degrades shared resource health and blocks
promotion through the existing external-health gate.

Race regressions verify accounting and release on execution end/session close,
rejected begin leaves no state or reservation, and handoff consume releases its
entry. `go test -race -count=1 ./pkg/runtimecontext
./sensors/runtimeadapter ./cmd/xhelix` passed. J01 remains partial: these are
conservative estimates, not RSS measurements, and multiple other sensor and
approval stores remain outside the shared inventory. No acceptance row was
promoted; no service or deployment was changed.


### Runtime-adapter sensor state joins shared inventory (2026-11-16)

The runtime-adapter sensor now charges accepted Unix connections, per-connection authenticated signer records, and retained signer last-seen entries to the daemon's shared `budget.Inventory`. Each admission reserves estimated bytes and entry counts before retaining map state; connection teardown releases connection/authentication charges, and sensor Stop releases retained signer history. Budget rejection closes the peer, increments rejection/loss health counters, and leaves no reservation behind. The existing receiver inventory continues to account runtime sessions, execution contexts, operation identities and handoff tokens.

Race tests passed for `./sensors/runtimeadapter`, including successful state charge/release and failed authenticated-state admission cleanup. This closes the runtime-adapter sensor map gap only; J01 remains partial because other sensor maps/queues, approval metadata, disk bytes, aggregate CPU/I/O, and measured RSS coverage remain incomplete.


### Bound LSM audit input and surface dropped records (2026-11-16)

The AppArmor/SELinux audit tailer no longer uses unbounded `ReadString` on log input. It retains at most a 64 KiB record plus its fixed 4 KiB reader buffer, drains an oversized record through the newline to retain framing, and increments `Health.DropCount` with a reason when a record is dropped. Unterminated trailing records retain the prior behavior and are discarded. Regression tests cover oversized-line resynchronization, unterminated input and health reporting. Focused race tests and vet pass. This bounds only the LSM audit input path; J01 remains partial and other sensor queues, maps, caches, disk usage and aggregate CPU/I/O budgets remain open.


### Bound Suricata EVE input and surface rejected records (2026-11-16)

The Suricata EVE tailer now uses a 4 KiB reader and retains at most a 256 KiB record. Partial records are preserved across EOF polls while the file grows. Oversized records are drained through the newline, counted as decode drops, and followed by normal processing of the next record; health reports these in `DropDecode` and total `DropCount`. Race regressions verify partial-line continuation, bounded oversized handling, stream resynchronization, and the health accounting equation. Focused netids race tests pass. This bounds only LSM audit and Suricata EVE inputs; J01 remains partial because many engine queues/maps/caches and aggregate resource costs remain unaccounted.


### Enforce process-graph capacity and reject cyclic ancestry (2026-11-16)

`pkg/proctree.Graph` now performs capacity eviction before admitting a new process and rejects admission if safe leaf eviction cannot make room, so the live node count cannot exceed its configured cap. Eviction and rejected-admission counters, current size and capacity are exposed via `Graph.Stats()` and the daemon telemetry-health response; the pipeline tags rejected spawn observations. Parent updates remove stale reverse edges, discard caller-supplied child maps, and reject a parent relation that would create a cycle, marking that process lineage uncertain so inherited source attribution is unavailable. Regression coverage verifies capacity under repeated spawns, cyclic-parent rejection, and fail-closed admission if no leaf is evictable. D06/J01 remain partial: the node cap is count-based rather than measured-byte accounting, other graph/event identifiers and sensor state remain outside the shared inventory, and cross-sensor provenance is not fully qualified.


### Charge bounded process-graph state to shared inventory (2026-11-16)

The daemon now constructs the process graph with the shared `budget.Inventory`. Initialization registers a `proctree.nodes` ceiling and charges 128 KiB for graph structures; each retained node reserves one entry and a conservative 20 KiB estimate. Node text, argv count/bytes, boot ID and authenticated workload-context strings are bounded; oversized argv is omitted while preserving the process node and increments a visible truncation counter. Argv, causal sets and workload contexts are copied on admission, and ancestor queries copy argv on output. The estimate includes allowance for node fields, map indexes, child edges and bounded causal/workload data; it is an accounting estimate, not measured RSS. Admission fails closed when either the graph count or shared byte budget is exhausted. PID retirement, process exit and leaf eviction release reservations before deleting graph state; accounting failures retain state and increment a surfaced fault counter. Bootstrap reports only actually admitted processes.

Race regressions verify shared-byte rejection, caller/output mutation isolation, exit/eviction release, hard count bounds, cycle rejection, and fail-closed behavior when graph invariants prevent safe eviction. `go test -race` passed for proctree, pipeline and daemon packages. J01 and D06 remain partial: other engine state remains outside the shared inventory, budget bytes are estimates, and cross-sensor process-generation/provenance qualification remains incomplete.

### Bound PAM identity bridge clients and records (2026-11-16)

The PAM Unix stream bridge now accepts at most 64 simultaneous clients, retains
at most 4 KiB per line with a fixed 1 KiB reader, drains oversized records to
newline before resuming, and discards incomplete records at EOF. Rejected
connections and oversized records increment the sensor's `DropCount` and set a
health reason. Race regressions verify record resynchronization, partial-record
rejection, and overload health reporting. `go test -race -count=1
./sensors/identity`, `go vet ./sensors/identity`, and `git diff --check` pass.
This closes the PAM bridge's unbounded connection/line retention path only;
other sensor state, shared inventory integration, and whole-engine CPU/I/O/RSS
qualification remain open, so J01 remains partial.


### Bound and repair SSH authentication log tailing (2026-11-16)

The SSH/auth tailer now retains at most 64 KiB per log record with a fixed 4 KiB
reader, drains oversized lines through newline, and reports oversized input or
event-channel overflow in sensor health. It preserves partial records across EOF
polls and resets the buffered reader after EOF, so later appends to the same log
file are consumed. Race regressions verify oversized-line resynchronization and
that an auth record appended after the initial EOF is emitted. The identity and
daemon packages pass race tests, `go vet`, and `git diff --check`. This repairs
only the SSH log source; whole-engine inventory and aggregate resource limits
remain incomplete (J01 partial).


### Bound kernel log records and restore append polling (2026-11-16)

Added `pkg/boundedline` to retain bounded partial records across EOF polls and
drain oversized records to newline without retaining their contents. The SSH
auth-log and dmesg tailers now use a 4 KiB reader and a 64 KiB record limit,
reset `bufio.Reader` after EOF so later appends are observed, and surface
oversized records and event-channel drops via sensor health. Regression coverage
proves oversized-record resynchronization and append-after-EOF delivery for both
tailers. `go test -race -count=1 ./pkg/boundedline ./sensors/identity
./sensors/memory ./cmd/xhelix`, targeted `go vet`, and `git diff --check` pass.
This bounds these text sources only; J01 remains partial because other queues,
state stores, disk usage, RSS, and aggregate CPU/I/O remain unaccounted.


### Surface procmem and FIM event loss (2026-11-16)

The periodic procmem sensor now increments `Health.DropCount` when its
nonblocking event send cannot admit a finding. The Linux FIM watcher counts
inotify `IN_Q_OVERFLOW`, malformed/truncated records, watch-admission failures,
and nonblocking event-channel drops; the FIM sensor includes those counts in
its health response. Race regressions verify procmem queue loss and FIM kernel
queue/channel loss. `go test -race -count=1 ./sensors/procmem ./sensors/fim
./cmd/xhelix`, targeted `go vet`, and `git diff --check` pass. J02's existing
health/loss gate now receives these additional source counters; J01 remains
partial because inventory coverage, measured RSS, and aggregate CPU/I/O limits
are still incomplete.

### Bound and account the daemon DNS dedupe cache (2026-11-16)

The DNS collector's retained dedupe map now has a 32,768-entry cap and is
charged to the shared engine inventory at 512 estimated bytes plus one entry
per item. The daemon exposes occupancy and skipped dedupe admissions in
`telemetry.health`. Invalid oversized domain metadata bypasses cache storage,
and cache saturation preserves downstream DNS observations. Expired entries
release byte and entry charges atomically; accounting failure retains entries
and fails closed. Regression tests cover hard capacity, shared-byte rejection,
observation forwarding, and inventory release. Repository-wide race tests
(`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`), focused `go
vet`, `make build`, `make static-check` (all 13 binaries static), and `git
diff --check` pass. J01 remains partial: this accounts for one
more daemon-wired cache, but remaining sensor and approval state, durable disk
bytes, measured RSS, aggregate CPU/I/O, and combined load limits remain open.

### Bound and budget DNS exfiltration detector state (2026-11-16)

The daemon-wired DNS exfiltration detector now reserves shared inventory for at
most 1,024 active registered domains, 256 compact preallocated samples per
domain, and 1,024 verdict-debounce records. Sample records retain only time,
label length, entropy, and TXT classification, not attacker-controlled domain
strings. Rolling windows preserve the latest bounded samples; invalid names
longer than 255 bytes are rejected and counted. The daemon now calls `Sweep`
every 30 seconds; expiration releases domain/sample-slot and verdict
reservations atomically, retaining state if accounting fails. Domain admission
and malformed-name counts feed telemetry-loss monitoring, and telemetry.health
shows occupancy and verdict-cache rejection. A full verdict cache still returns
the detection while skipping only debounce state. The inventory constructor
rejects a configured minimum query threshold above the fixed sample capacity.
Focused regressions cover capacity, latest-sample retention, invalid input,
verdict delivery at capacity, budget rejection, and sweep release.

`go vet ./...`, `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`,
`make build`, `make static-check` (all 13 binaries static), and `git diff --check`
pass. J01 remains partial: other approval/sensor state, durable disk-byte
accounting, measured RSS, aggregate CPU/I/O, and combined worst-case load remain
unqualified.

### Bound and budget beacon detector state (2026-11-16)

The daemon-wired beacon detector now caps retained state at 8,192 keyed tracks
and 8,192 verdict-debounce records. Each track preallocates a bounded gap ring
(up to 256 samples), retains cloned destination/command strings with strict
length limits, and reserves conservative bytes plus gap slots in the shared
engine inventory. Verdict state is separately charged. Idle track/verdict
sweeping now runs in the daemon and releases reservations atomically; an
accounting error retains state. Detection still returns when only the verdict
debounce cache is full. The inventory constructor rejects invalid sample,
threshold, jitter, span, and TTL settings. Capacity rejection and malformed
destinations feed telemetry-loss monitoring; occupancy and command truncation
are exposed through `telemetry.health`.

Race regressions cover track and gap capacities, latest-sample retention,
verdict behavior at capacity, malformed metadata, invalid configuration,
shared-budget rejection, and exact release after sweep. `go vet ./...`,
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `make build`,
`make static-check` (all 13 binaries static), and `git diff --check` pass. J01
remains partial because other engine state, durable disk-byte accounting,
measured RSS, aggregate CPU/I/O, and combined-load qualification remain open.

### Bound and budget egress observer state (2026-11-16)

The daemon-wired egress observer now caps retained lineage state at 1,024
lineages, destination details at 128 per lineage and 131,072 globally, and
forensic samples at 64 fixed slots per lineage. Input IPs and metadata are
validated and cloned before retention; SNI and AppID fields have explicit
limits. Lineage, destination, sample-slot, and estimated-byte reservations
charge the shared engine inventory. The daemon sweeps expired lineage state
and releases reservations atomically; accounting failures retain state. The
telemetry health endpoint exposes occupancy and rejected/malformed/truncated
admissions, and telemetry-loss monitoring includes these counters. Snapshot
samples are deep copies so callers cannot mutate retained evidence.

Focused egressmon and daemon tests, repository `go vet ./...`,
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `make build`,
`make static-check` (all 13 binaries static), and `git diff --check` pass. J01
remains partial: estimated bytes are not measured RSS/map overhead; remaining
approval/sensor state, durable disk-byte accounting, aggregate CPU/I/O, and
combined worst-case load remain unqualified.

### Add redacted normalized SQL fingerprints (2026-11-16)

The bounded eBPF database-query decoder now emits a `db_query_fingerprint`
for complete supported MySQL COM_QUERY and PostgreSQL simple-query frames.
The `sql1:` SHA-256 fingerprint is computed from canonical tokens after
string, numeric, and bind values are replaced. SQL keyword case and whitespace
are normalized while identifier case remains significant. Malformed/unclosed
literals, backslash-escape ambiguity, line/nested comments, extra statements,
executable MySQL comments, and optimizer hints omit the fingerprint. The event retains coarse engine/verb/object semantics;
packet evidence does not claim principal identity or complete database audit.

Race tests cover equivalent queries with different literal values and
whitespace, string/dollar-quoted/hex literal redaction, case-sensitive
identifiers, malformed literals, semantics-bearing comments, and event-level
absence of plaintext values or a fabricated principal. `go vet ./...`,
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `make build`,
and `make static-check` (all 13 binaries static) pass. F01 remains partial:
principal/schema truth, encrypted or binary/prepared traffic, complete
multipacket semantics, and provider audit remain unimplemented or unqualified.

### Route authenticated query shapes into database behavior statistics (2026-11-16)

The signed `statement_shape` field already present in the runtime protocol is
now populated automatically by Go `Reporter.Query`, `Exec`, and `Prepare`.
The bounded SQL normalizer emits only a 64-character SHA-256 digest; raw SQL
and bound arguments remain local. Prepared-statement attempt/result pairing
continues to bind the shape exactly. The receiver exposes the shape and a
versioned `db_query_fingerprint` on authenticated events. Model projection
uses it as a separate statistical dimension for bounded database usage and
volume profiles, while `RuntimeFeature` and approved-permission identity
remain unchanged. Cross-object/cross-query aggregate volume tracks explicitly
drop the shape so extraction spread across statement shapes still aggregates.

Regression tests prove signed event propagation, exact attempt/result shape
pairing, shape-specific statistical identity without permission-key changes,
high-cardinality loss signaling, and retained cross-query aggregate behavior.
Focused race/vet checks and repository-wide `go vet ./...`,
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `make build`,
and `make static-check` (all 13 binaries static) passed. F01 remains partial: the metadata is still adapter assertion rather than native
DB audit, and broad language/driver instrumentation, schema authorization,
prepared/encrypted traffic, and authoritative principal attribution are open.

### Make TLS uprobe coverage gaps block admission (2026-11-16)

The Linux eBPF backend now records missing `SSL_read` entry/return programs,
no supported libssl discovery, and per-library open/attach failures as skipped
coverage. This feeds the existing baseline-seal health gate, which rejects
kernel telemetry when skipped programs exist. Sensor health retains the
specific coverage reason alongside reader and kernel-loss-accounting failures
instead of overwriting one with another. This is status accounting and a
promotion blocker; it does not add TLS support or prove that every TLS library
or encrypted protocol is observable.

`go test -race ./sensors/ebpf`, `go vet ./sensors/ebpf`, the full
`XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`,
`make build`, `make static-check` (all 13 binaries static), and
`git diff --check` pass. Runtime attachment qualification across supported
kernels and TLS implementations remains open; L01 and the applicable TLS
coverage acceptance rows remain partial.

### Bound secret-lineage state and surface attribution loss (2026-11-16)

The in-memory secret-taint store now caps retained lineages at 16,384, accepts
only enumerated secret classes, keeps history at 16 records per lineage, and
limits history detail to 256 bytes. TTL uses local receipt time rather than
event-provided timestamps. Saturation records admission loss and makes
otherwise untracked lineages report `tracking_overflow` until the configured
maximum taint lifetime expires. A secret touch with no usable lineage is
explicitly tagged `tracking_overflow` and excluded from learning without
globally tainting unrelated lineages. Any uncertain lineage is marked
nonlearnable; the verifier gives this state an explicit uncertainty score.

Daemon telemetry exposes secret-taint admission attempts, drops, occupancy and
capacity. The existing baseline-seal gate rejects recorded admission loss.
These changes bound and expose state loss; they do not independently prevent
network effects for an uncertain lineage. Taint remains in-memory only, custom
secret discovery and provider truth are incomplete, and a clean recording
window/reset workflow remains open.

Focused race tests cover saturation, uncertainty duration, missing identity,
invalid class rejection, pipeline learning exclusion, verifier scoring, and
health-counter reporting. `go test -race ./pkg/secrettaint ./pkg/pipeline ./pkg/verify ./cmd/xhelix`, targeted `go vet`, and `git diff --check` pass.
J01 and G01 remain partial.

### Count workflow executions at their terminal hour (2026-11-17)

Authenticated runtime coverage schema v2 separates clean completion evidence
for each hour touched by an execution from successful execution ends that
actually occurred in that hour. A multi-hour execution can still qualify its
touched windows as clean for learning, but contributes one execution to the
workflow support threshold, at its end hour, rather than one per touched hour.
Pre-seal and post-seal workflow support now consume the end count. Legacy v1
windows remain available for comparison against an existing baseline, but are
score-only: their weaker lifecycle evidence cannot train any normal candidate
feature or support counter, nor seed one during historical rebuild. Review readiness now includes the same minimum workflow
support gate enforced at seal time, so an under-supported candidate is visibly
blocked before signing. Invalid v2 end counts are not admitted.

Pre-seal history replay now deduplicates support by exact profile and UTC hour,
keeping the greatest successful-end count for that hour. It is capped at
32,768 profile-hour entries and fails baseline reload closed if that limit is
exceeded. Post-seal replay retains the same per-hour deduplication behavior.

Race regressions exercise a single execution spanning three hourly windows and
verify it contributes one execution in one window, duplicated pre-seal history
rows, weak-support review readiness, and runtime end-count validation.
`go test -race ./pkg/baseline` passes.
B08 remains partial: there is no independent complete signed catalog for
unobserved critical workflows; adapter workflow labels remain assertions;
startup/reload/migration/outage/rare-workflow completeness is unproven.
Previously sealed approvals are not retroactively requalified by this schema
change.

### Keep legacy runtime coverage score-only (2026-11-17)

V1 runtime adapter windows can still be compared against an existing baseline
and surface novel syscalls. They no longer train candidate feature sets,
support counters, workflow support, or historical baseline rebuilds. The
scorer distinguishes validity for comparison from eligibility to change
expectations; incomplete or malformed evidence remains separately marked.
Regression coverage exercises live novelty without baseline mutation and
historical replay that excludes v1 windows from admission support. Existing
database-volume fixtures now use v2 evidence where they intend to qualify for
learning. `go test -race ./pkg/baseline -count=1` passes. This does not
retroactively requalify sealed approvals.

### Enforce post-seal replay cap before profile allocation (2026-11-17)

Post-seal workflow replay now checks its shared profile-hour budget before
allocating a new profile map. Once the 32,768-entry cap is full, new profiles
are rejected without leaving empty map state; updates to an already admitted
profile/hour remain allowed. Capacity exhaustion still makes replay fail closed.

The regression fills a small injected cap, verifies duplicate hour reconciliation
at capacity, and confirms overflow profiles allocate no retained entries.
`go test -race ./pkg/baseline`, `go vet ./pkg/baseline`, and `git diff --check`
pass. B08 remains partial for missing independent workflow catalog, unverified
adapter labels, and unproven business-flow completeness.

### Bind secret-taint identity to process generation and seal admission (2026-11-17)

Secret-taint lookups now use the same generation-checked process-tree source
anchor for secret-touch and egress events when available. Event-local fallback
identity is cgroup or a hash derived from kernel-observed boot ID, PID, process
start time, and PID namespace; raw PID alone is no longer accepted. A verified
leader exit forgets only its generation key. The pipeline does not synthesize
process-tree source attribution from PID-only observations.

The behavior seal API now requires a secret-taint admission barrier. Production
sealing holds that barrier across the telemetry-loss health check and scorer
commit, preventing concurrent secret touches or parent inheritance from
changing the admission-loss state in that interval. Missing barriers fail
closed. Regression coverage exercises parent-source/effect identity matching,
PID reuse separation and exit cleanup, store barrier serialization, and loss
blocking review/seal.

Post-change focused race checks for `pkg/secrettaint`, `pkg/pipeline`,
`pkg/proctree`, and `cmd/xhelix` pass. The repository-wide race suite completed
successfully, but it started before the final attribution edits. Current-tree
`go vet ./...`, `make build` (13 static binaries), and `git diff --check` pass.
The process key is a 63-bit digest namespace, not a collision-free identity;
explicit source anchors and cgroup IDs still depend on trustworthy upstream
provenance. Taint remains memory-only, and this change does not establish
complete event coverage, prevent all effects for uncertain lineage, or qualify
production sealing under every concurrent daemon path. J01 and G01 remain
partial.


### Keep service recovery intent through verified unarmed restart (2026-11-17)

`RestartAndVerify` now writes a canonical mode-0600 v4 journal describing the
desired unarmed application/unit/profile state before removing policy. Recovery
removes the app-owned drop-in and unshared generated AppArmor profile, reloads
systemd, runs `reset-failed` and unconstrained `restart`, and requires one
coherent active-state/generation readback before it clears the intent. The
pre-restart generation is journaled before the effect; after interruption, an
active changed generation is recognized and does not trigger a duplicate
restart. Each recovered unit is checkpointed in the journal. Existing v3
journals are migrated during recovery: completed units remain completed, while
unfinished units receive the stronger generation checkpoint before another
restart. Startup `Recover` and later mutation paths resume this phase;
failed recovery keeps the journal and blocks a new `Arm`. `Restart` also checks
for pending recovery before issuing a restart.

Fake-runner regressions cover daemon-reload failure, restart failure, retry
through `Recover`, refusal to write a new policy while recovery remains
blocked, v3 journal migration, and simulated restart success followed by a
failed recovered checkpoint; retry observes the new activation and avoids a
second restart. A changed but now inactive activation is not accepted as
recovered. B09/L05 remain partial: no real systemd/AppArmor loaded-state or
restart qualification was performed. All managed AppArmor removal paths use
a bounded exact-name kernel-state reader, fail closed if readback is
unavailable, skip an already-completed unload, and verify absence before
deleting an existing profile file. The v4 service-recovery path retains its
intent when the file is missing but the profile remains loaded. Ordinary
`Disarm` and `DisarmUnits` use the same verified unload helper; cleanup with an
absent policy file and ambiguous loaded state fails closed. Regressions cover
interrupted-unload recovery, readback failure, unload that remains loaded, and
the missing-file/still-loaded case. The systemd generation reader prefers
`InvocationID` and falls back to `ActiveEnterTimestampMonotonic`; neither path
has been qualified on a real supported systemd version. Repository-wide
verification on this tree passed: `XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 -p 2 ./...`, `go vet ./...`, `make build` (13 static binaries),
`make static-check`, and `git diff --check`. The recovery intent is locally
durable; it is not independently anchored or a complete cross-surface rollback
transaction.

## Transactionally persisted approval receipts

Newly sealed profiles use approved checkpoint schema v2 and include a versioned
approval receipt in the same atomic, fsynced file replacement as the approved
permissions. The receipt binds the candidate hash, profile revision and
predecessor, actor, reason, approval time, reviewed workflows, and (for signed
approvals) a digest of the authorization signature. Its own domain-separated
SHA-256 is validated on load, alongside the outer profile hash and candidate
binding. The behavior review/seal response exposes the stored receipt, and the
best-effort alert includes its receipt hash. A missed alert therefore does not
erase the local approval record.

Schema v1 approvals remain readable for compatibility and do not gain a
retroactive receipt. The local receipt is integrity checked but is not a
signature, independent rollback anchor, or remote audit acknowledgment. A
writer able to replace the local checkpoint can recompute its unkeyed hashes;
remote anchoring, a durable retryable outbox, and an independently protected
monotonic revision floor remain open. Focused package race tests and the API
receipt regression pass; this does not close the architecture's B10 audit
acceptance requirement.

## Independently signed required-workflow catalog

Added a versioned Ed25519 workflow catalog whose trust keys are configured
separately from profile approvers. Entries bind the exact canonical profile ID
to its binary and authenticated subject, including application, tenant,
workload version, phase, role, module, workflow and workload generation. Review
is blocked when any catalog entry is unobserved or under-supported, or when an
observed workflow profile is omitted or differs in scope. The catalog digest
and revision are included in the candidate hash, authorization-bound approved
profile, and persisted approval receipt. Revisions must extend the previously
approved catalog hash; rollback and same-revision replacement are rejected.
Production daemon wiring requires `/etc/xhelix/behavior/workflow-catalog.json`
and a separate `/etc/xhelix/behavior/catalog-keys.d/*.pub` trust root. Missing,
invalid, writable, symlinked, oversized or untrusted catalogs keep behavior
review/seal blocked while the daemon reports the reason. Catalog signing keys
with the same signer ID or key bytes as a profile approval key are rejected.

Operator tooling now provides `xhelixctl behavior catalog-profile-id` to derive
the canonical ID from a binary and exact subject JSON, and
`xhelixctl behavior catalog-sign` to sign a catalog template offline. The
catalog signer must represent an authority that can independently assert the
application's required workflow inventory; observed workflows alone cannot
prove this inventory is complete. Exact profile scoping includes workload
generation, so generation changes require a catalog revision and renewed
coverage. No catalog, private key or host configuration was provisioned by
this implementation.

Provisioning outline: generate the catalog signing keypair into an offline
operator directory with `xhelixctl brp keygen --out-dir <offline-dir>
--signer <catalog-signer>`, then provision only its public key as
`/etc/xhelix/behavior/catalog-keys.d/<catalog-signer>.pub`. Keep this private
key and signer distinct from the profile approval keys. Build the catalog JSON
from required entries; `xhelixctl behavior catalog-profile-id --input
<identity.json>` computes an entry ID from its `binary` and exact authenticated
`subject`. Sign the template with
`xhelixctl behavior catalog-sign --input <catalog-template.json> --key
<offline-dir>/<catalog-signer>.key --signer <catalog-signer>`, then install the
result as root-owned mode 0600 at
`/etc/xhelix/behavior/workflow-catalog.json`. The daemon loads these artifacts
at startup; catalog rotation currently requires a daemon restart.

Regressions cover signature and scope tampering, untrusted signatures,
missing expected profiles, complete catalog admission, distinct signer trust,
profile/catalog digest binding, restart persistence, revision conflict and
valid successor revisions, CLI signing and canonical profile-ID generation,
plus root-owned no-follow file loading. The joined tree passed
`go test -race -count=1 -p 2 ./...`, `go vet ./...`, `make build` (13 static
binaries), and `git diff --check`. The valid-successor regression was added
after the full-suite run and passed a focused baseline race run. This closes the
code path for an independently specified required workflow set, but not the
trustworthiness/completeness of a real application's catalog, independent
catalog signer operation, or live production coverage qualification.

## Bind declared egress policy into signed contract identity

The contract compiler's content hash previously excluded
`EgressDefaultDeny`, the declared CIDR/FQDN allowlists, and `EgressLive`. That
allowed those enforcement settings to change without changing the signed
`ArtifactSHA`. The hash now includes all four policy dimensions whenever a
service opts into deny-by-default egress, with order-independent sorted sets.
Default-off services retain the legacy hash so existing signatures are not
invalidated by empty egress fields. Regression coverage proves changes to the
mode, CIDR set, FQDN set, and live-refresh bit change the artifact hash, while
set reordering does not.

Race tests pass for contractcompiler, contractsign, and the daemon; targeted vet
and `git diff --check` pass. This binds the declared egress policy to signed
contract identity. The runtime-resolved IP snapshot, live DNS transitions,
effective systemd/cgroup policy readback, first-effect prevention and one-owner
coordination remain separate acceptance gaps; no egress policy was installed
or changed on a host.

## Retryable and rollback-aware live egress refresh

The FQDN refresh loop previously cached a new allow-set before its batched
`systemctl daemon-reload` succeeded. A failed reload could leave the disk policy
changed while suppressing retries. Refresh state now advances only after
`Commit` succeeds. The live applier stages updates/removals, validates systemd
unit names and CIDR syntax, writes each drop-in through fsynced temp-file
replacement, reloads once, and restores prior file contents/modes plus reloads
the prior configuration when a write or reload fails. Failed desired changes
remain staged for retry. Existing dynamic allowlists are detected after daemon
restart so an empty DNS result can revoke stale permissions instead of being
mistaken for a cold start. `Forget` now participates in the batch commit.

Race regressions cover failed-commit retry, prior-file restoration, rollback
reload failure reporting, staged retry, invalid unit/CIDR rejection,
restart-time stale allowlist removal, journal recovery after an interrupted
batch, corrupt-journal fail-closed behavior and existing batching/grace
behavior. The applier durably records bounded preimages before changing
drop-ins, restores them and reloads systemd during startup recovery, and blocks
new updates if recovery cannot be validated or completed. The journal and its
directory are checked for owner, mode, size, format and path safety. Focused
race tests, vet and `git diff --check` are run for the affected packages.
A successful `daemon-reload` is not independent readback of effective kernel
filters, nor proof of active-connection behavior or first-effect prevention.
No live egress setting was changed.

## Durable secret taint by observed process generation

Secret-taint state is now persisted in a bounded SQLite journal under the
daemon state directory. Rows contain only kernel-observed boot ID, PID, exact
`start_boottime`, cgroup ID, optional PID namespace ID, taint state, secret
class labels, boottime, and a SHA-256 integrity checksum; secret paths, request
content, and secret values are excluded. The journal uses SQLite full
synchronous commits, a single-writer connection, daemon-owned mode-0600 file
and non-group/world-writable parent checks, schema/version validation, a
16,384-row cap, and a 16 MiB retained-row cap. In-memory lineage-to-generation
associations have a separate cap of four times the configured row count (at
most 65,536); saturation is visible overflow and blocks learning. Failure to
open or validate the journal stops foundation startup rather than falling back
to clean in-memory state.

Startup loads only current-boot records. A taint row is reattached only when an
event carries matching kernel-observed boot/PID/start-time identity and a
nonzero cgroup ID. The unknown-generation fence advances immediately before
event dispatch starts, after configured sensors have started. A pre-boundary
generation without an exact row, a missing/untrusted generation, persistence
failure, or store-capacity loss is tagged `tracking_overflow` and excluded from
learning. Old-boot rows are removed because those process generations cannot
survive reboot. A cgroup change for the same boot/PID/start-time identity is
recorded as uncertainty; an exact process exit clears all cgroup bindings for
that process lifetime. Taint/lineage relationships use a set of process
generations per shared source anchor, so one process exit preserves sibling
generations. Lineage-wide promotions persist to each currently bound generation.

TTL expiry does not turn a still-live process clean: its durable generation
record becomes a sticky `tracking_overflow` tombstone, cleared only by an exact
observed process-generation exit. The event path lazily matches exact persisted
records rather than claiming a complete startup process inventory. This is
deliberately conservative: older long-lived processes without prior exact
taint rows remain uncertain until they exit, and missing kernel/cgroup identity
cannot be rebound. The journal is local integrity-checked state, not remote
attestation against compromise of the daemon's state owner. It does not add
module/request attribution or new enforcement actions.

The egress guard now maps `tracking_overflow` to `verify` before profile-based
destination allowance, while existing hard policy floors and explicit signed
policy actions retain precedence. This surfaces uncertain secret-taint state
on external outbound attempts without claiming pre-effect denial; promoted
`outbound_restricted` and `containment_required` states remain hard deny
decisions. A focused regression verifies a destination otherwise declared for
the application is not silently treated as fully normal when taint tracking is
uncertain.

Regression coverage includes exact-generation restore, restriction promotion
across a second restart, PID/start-time and boot mismatch, missing identity,
shared-anchor child inheritance and parent-exit isolation, sticky TTL
uncertainty across restart, cgroup-move uncertainty, association-capacity
saturation, corrupt-journal rejection, and unsafe file mode rejection.
`go test -race ./pkg/secrettaint ./pkg/pipeline ./cmd/xhelix -count=1`,
`go vet ./pkg/secrettaint ./pkg/pipeline ./cmd/xhelix`, and `git diff --check`
pass. No host policy or running service was changed.

The shipped `tainted_secret_egress` correlation rule previously compared the
pipeline's `secret_taint` tag to the boolean string `true`, but the producer
emits canonical states such as `secret_touched`; the rule could not match the
real event shape. Its first step now matches the explicit tainted states, and
an end-to-end regression loads the shipped lateral-movement YAML and confirms
that a same-cgroup secret-touch followed by outbound connect fires the rule.
`go test -race ./pkg/correlator -count=1`, `go vet ./pkg/correlator`, and
`git diff --check` pass. This restores detection/alerting for that sequence
only; it does not prove the outbound connection is blocked. The following
pipeline change adds a separate promotion and deny-decision path for
profile-confirmed undeclared peers.

The live pipeline now closes that promotion gap for one bounded signal: when
the egress guard verifies that a `secret_touched` lineage is leaving its
declared role peer envelope, the pipeline promotes the taint to
`outbound_restricted`, stamps the transition, and re-runs the guard so the
observed attempt receives a deny decision and subsequent matching attempts
can be scoped by the configured enforcement backend. Other `verify` outcomes
remain uncertainty and do not trigger promotion. A pipeline regression checks
the stored promotion, event tags, deny decision and shadow alert. This remains
post-observation: the asynchronous sensor cannot retroactively prevent the
first connect, and no live kernel enforcement was exercised by the unit test.
The negative regression confirms missing scoped-authorization evidence stays
at `verify` without taint promotion. The following checks pass:
`go test -race ./pkg/correlator ./pkg/pipeline ./pkg/egressguard -count=1`,
`go vet ./pkg/correlator ./pkg/pipeline ./pkg/egressguard`, and
`git diff --check`.
After both changes, repository-wide `go test -race -count=1 -p 2 ./...` and
`go vet ./...` also pass.

### Native replica process attribution enters behavior analysis (2026-11-17)

The general pipeline now resolves process-only workload scope for native
replica lifetimes after the legacy manifest registry reports the process as
unbound. Resolution requires the exact current trusted kernel event, fresh
PID/UID/cgroup/start-time observation, joined registry and replica-ledger
state, and valid generation, lifetime, lease, role-lease and migration
authority. A typed `NativeReplicaIdentity` retains those proof anchors
separately from legacy manifest hashes; deserialized JSON or tags cannot
recreate the internal authenticated/observed bits. The proof expires from the
event's boot-time observation after 30 seconds. Non-replica PIDs are rejected
using the bounded immutable ownership projection before the full ledger join,
and the context-aware lock/borrow wait budget is 50 ms. Custody validation and
filesystem calls are not hard real-time bounded.

Baseline subject identity now distinguishes native replica intent from legacy
signed manifests while grouping same-application sibling lifetimes together;
binding IDs remain in the per-event proof rather than widening profile
cardinality. Process-tree retention and event snapshots deep-copy the nested
proof. Kernel events do not receive request, job or module labels from tags.
An authenticated runtime context on this path remains explicitly
nonlearnable until a separate versioned runtime-to-replica join is built.

Regressions cover exact registry/ledger/kernel binding, forged request/module
and replica tags, per-sibling baseline identity, proof tampering/mismatch,
serialization authority loss, unsupported runtime context, and nested proof
copy isolation. The following checks pass:
`go test -race ./pkg/model ./pkg/proctree ./pkg/workloadidentity ./pkg/baseline ./pkg/pipeline -count=1`, matching `go vet` for those packages, and `git diff --check`. This verifies unit-level process attribution;
native replica runtime request/job attribution, full pipeline behavior against
a running native replica, performance under event load, and production/kernel
qualification remain open. No acceptance row is promoted and no service or
deployment was changed.

### Replica runtime report V2 joins (2026-11-17)

Added a separately signed runtime report V2 codec and explicit SDK protocol
selection. V2 has a distinct domain and no application/tenant/role scope field;
the receiver derives that scope from the current protected replica registry
and ledger, then checks the reported binding, epoch, generation, process birth,
cgroup, and source grant. V1 encoding/signature bytes remain unchanged. Strict
V2 decoding rejects caller-supplied workload scope, ambiguous JSON, foreign
versions and invalid bounds. Handoff target scope is accepted only on a signed
`handoff` stage; an opaque one-use token is accepted only on `begin`. The
receiver translates these fields into the existing grant-checked handoff path
after validating the source against current native replica identity. V2 never
falls back to V1. The V2 Unix-packet client test covers exact target/token
serialization and token acknowledgement. A Linux integration-style receiver
test now builds a protected native replica ledger, registers two distinct
process bindings, accepts source and target V2 reports through fresh registry
joins, verifies inherited causal context, and rejects replay of the one-use
token. Its kernel-observation records are synthetic test inputs; it does not
exercise live eBPF collection or prove runtime module integrity.

The receiver now routes V2 reports through a 50 ms context budget and joins each
report to a fresh (30 second maximum age), unambiguous kernel-observed native
replica lifetime and its current lease/role/migration state. Its immutable
session binding includes the selected replica, generation, ledger instance and
migration identity; mutable lease renewal does not by itself rebind the
session. Accepted reports carry an in-memory receipt that JSON/tags cannot
restore. The pipeline revalidates that receipt against current registry and
ledger state before learning. Model fidelity remains `adapter_reported` for
request/job/module/operation details: this authenticates the reporting source
and process join, not module integrity or independent proof that an operation
executed.

The daemon requires a ready mirror/outbox before behavior promotion. The seal
API preflights the exact reviewed candidate, writes a
`behavior.approval.prepare` event to the local signed chain, admits its exact
manifest to the durable outbox, and waits for a matching remote sequence/hash
receipt with no gap before sealing the profile with that receipt. The seal
rechecks candidate, telemetry health and admission gates after the network
wait. A failed anchor leaves the profile unsealed. A new integration regression
exercises the real local chain, signed durable outbox, mTLS pusher, HTTPS receipt,
and exact durable acknowledgment before returning the approval anchor.

`chainmirror.Pusher.WaitForReceipt(sequence, hash)` uses race-safe
notifications and a bounded 4096-entry in-memory recent receipt cache. A daemon
crash while waiting aborts that API request; a retry emits another prepare
event. After successful sealing the remote anchor is included in the durable
approved profile. Local checkpoint rollback is not prevented by the receipt
alone, and this repository's integration test does not establish independent
administration, backup durability or completeness of a deployed mirror. B10's
activation-order requirement is implemented; independent remote custody and
anti-rollback assurance remain open.

Focused regression coverage checks strict V2 codecs and independent V1 wire
compatibility, V2 client serialization with grant-scoped handoff, V2 receiver
dispatch refusing a legacy-only identity, native-ledger cross-process V2
handoff and replay rejection, model receipt/lifetime binding,
process-report-to-kernel-observation joins, current-registry revalidation before
learning, and exact remote receipt waits. `go test -race ./pkg/model
./pkg/workloadidentity ./pkg/runtimecontext ./pkg/pipeline ./pkg/chainmirror
-count=1`, matching `go vet` for those five packages, and `git diff --check`
pass. This is package/unit evidence; the native fixture uses synthetic kernel
observations. Live supported-kernel testing, transport/pipeline load
measurements, and independent runtime module attestation remain open. No
service, host policy or deployment was changed.

### Behavior approval waits for exact remote chain receipt (2026-11-17)

Behavior-profile sealing now requires an exact off-host chain-mirror receipt in
the production scorer configuration. Before activation, the API validates the
candidate, appends and finalizes a `behavior.approval.prepare` audit event, and
waits up to two minutes for the pusher to accept the exact finalized sequence
and tail hash. It rejects missing/unready mirrors, warning gaps, dropped
outbox items, mismatched receipts and continuity degradation. The resulting
receipt identity is stored in the signed approval receipt hash. The seal path
rechecks candidate, workflow and current scorer readiness after the remote
wait; failure leaves the currently approved profile active. Older local
profiles without this new anchor remain loadable for compatibility, but new
seals cannot be created through the legacy unanchored methods when the
requirement is enabled.

`chain.AddAndFinalize` returns the exact batch while holding the chain lock,
avoiding an event-to-batch race with concurrent producers. Unit tests cover
concurrent batch identity, receipt wait/failure, no activation after mirror
failure, and persistence/reload/tampering of the anchor. The following checks
pass: `go test ./pkg/baseline ./pkg/chain ./pkg/chainmirror ./cmd/xhelix
-count=1` and `go test -race ./pkg/baseline ./pkg/chain ./pkg/chainmirror
./cmd/xhelix -count=1`; `go vet ./...`, CGO-disabled primary builds, and
`git diff --check` also pass.

This is a two-step prepare/commit protocol: a crash after remote prepare and
before local profile persistence can leave an orphaned prepare record. The
remote receipt proves that the exact prepare event was accepted; it does not
prove that the subsequent local approval write completed, nor does it provide
restart recovery of the pusher's recent-receipt cache. Therefore B10 remains
partial. External mirror behavior, receiver-side independent custody and
restart/reconciliation testing remain open. No service, host policy or
deployment was changed.

### Pre-armed exact-tuple egress default deny (2026-11-17)

The optional eBPF policy now supports a generation-tagged exact-tuple allowlist
for an explicitly reserved dedicated cgroup. A caller can install it only
while the cgroup subtree is empty. The loader publishes CLOSED policy state,
attaches and checks all five hooks, stages and reads back each allow tuple, and
then atomically switches the policy generation to ACTIVE. Under an active
policy, every applicable cgroup ancestor must authorize the tuple; reactive
deny rows remain authoritative. Missing, closed, malformed, mismatched or
unparseable policy state fails closed within the attached supported hooks.
Removal requires the subtree to be empty and publishes CLOSED before removing
allow rows and hook state. Unsupported backends return an enforcement error,
not a successful no-op.

The disposable VM arms the policy on an empty cgroup before moving the fixture
process into a nested descendant. On Linux 6.8.0-147-generic, exact approved
IPv4/IPv6 TCP and UDP tuples reach listeners; nonallowlisted IPv4/IPv6 TCP and
UDP tuples, plus raw IPv4/IPv6 UDP destinations, do not. Raw UDP allow controls
still pass. The fixture also runs the existing reactive-deny, established
inherited-socket and cleanup/readback regressions. `make vm-egressguard`
passed. Artifact `/tmp/xhelix-native-vm/preflight-6zznvag8/result.json` records
kernel SHA-256
`41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`, egress
object SHA-256
`b496bbb029557d82ab3bdf54cd84bc7109e5f8bc4c3570abaeaf2fb05c6e312a`, and
fixture SHA-256
`ab65cdb41989c16f10d474e9e42ed16281205278e0a4233ab5172ef36bc5000e`.

This improves pre-effect protection for exact TCP/UDP tuples only. It does
not inspect TLS hostnames, distinguish services sharing an IP and port, cover
arbitrary protocols or prove that a live XGenStack deployment uses this
interface. Policy hook custody is not pinned across daemon crash/restart, and
the API relies on an external workload lifecycle owner to keep the cgroup
reserved and stop the workload before policy removal. The backend refuses an
orderly close while policies remain, but that does not replace durable
independent hook custody. No default-deny policy was installed on the host, and
no running service or deployment was modified. E06, E07, L02 and L06 remain
partial.

### Signed egress policy to exact kernel tuple compiler (2026-11-17)

Added a compiler that verifies the Ed25519 signature and exact workload scope
before translating a `deny_default` policy to the eBPF backend's exact IP,
protocol and port allowlist. Allowed rules must specify one host IP, port(s),
and TCP/UDP protocol(s). Deny rules are applied to that finite tuple set.
DNS/SNI, geography, ASN, broad allow CIDRs, implicit ports/protocols, UID or
cgroup selectors, unsupported protocols and over-limit expansions are
rejected rather than silently weakened. Empty allowlists remain valid and
mean no permitted TCP/UDP tuples.

The policy store now verifies signatures on `Save`, returns deep copies from
public getters/listing, and copies its public key. The hot-path evaluator uses
an immutable internal snapshot to avoid deep-copy allocations per network
event. Regression tests cover valid IPv4/IPv6 compilation, deny precedence,
scope/signature tampering, rejected broad/semantic rules, empty deny-all
policy, and caller mutation isolation. `go test -race ./pkg/egresspolicy
./pkg/pipeline ./cmd/xhelix -count=1`, matching focused `go vet`, and
`git diff --check` pass.

The compiler is not yet wired to a signed workload reservation and cgroup
admission transaction. A trusted caller must still prove that the selected
empty dedicated cgroup belongs to the exact signed application generation;
the policy hook/map state also remains nonpersistent across daemon crashes.
This closes a policy translation gap, not the XGenStack deployment integration
or durable enforcement lifecycle. No live policy or service was changed.

### Invalid signed egress policy fails closed in the evaluator (2026-11-17)

The egress-policy store now retains invalid-file state for malformed, tampered,
misnamed, unreadable or unexpectedly missing policy artifacts. A matching
binary receives an explicit deny verdict instead of falling through to the
engine's default observe mode. A verified reinstall clears the invalid state;
the documented explicit policy-delete operation still returns to default
mode. Tests cover corruption on first load, tampering after a valid load,
out-of-band deletion after load, recovery by verified reinstall and deliberate
deletion. Race tests passed for egresspolicy, pipeline and daemon; focused vet
and `git diff --check` passed.

### Durable egress policy inventory (2026-11-17)

The egress policy store now keeps a checksummed inventory beside the policy
directory. It records each policy filename and exact file digest, is replaced
atomically with file and directory synchronization, and survives deletion of
the policy directory itself. A missing, changed, malformed or unreadable
previously inventoried policy fails closed after restart. Corrupt or
unavailable inventory blocks all egress policy evaluations instead of
collapsing to the observe default. A verified `Save` replaces the recorded
digest; the explicit `Delete` API removes the inventory entry so deliberate
policy retirement remains distinguishable from disappearance. Policy files
are also now written with atomic replacement and synchronization.

Race regressions cover restart after a policy file disappears, deletion of the
whole policy directory while stopped, inventory corruption, a different but
validly signed out-of-band replacement, verified reinstall, and explicit
deletion across restart. A cross-process lock serializes reload/save/delete
transactions, including CLI rescans against daemon updates. Policy bytes are
hashed and parsed from the same opened no-follow file descriptor, preventing a
replacement race between the inventory check and signature verification.
Lock-file failure and uncertain policy writes/deletes clear cached allow
policies; deletion syncs the policy directory before committing the inventory
change. Repairing only one of multiple missing policies does not clear a
global inventory hold; a verified save reloads all inventory entries before
restoring evaluation. The store also owns its verification-key bytes and
snapshots caller-supplied signed policies before verifying and persisting
them.
`go test -race ./pkg/egresspolicy ./pkg/pipeline
./cmd/xhelix -count=1`, focused `go vet`, and `git diff --check` pass.

This inventory is checksummed local filesystem state. It is not signed by an
independent authority, protected against restoration of an older complete
filesystem snapshot, or reconciled with a remote policy controller. It also
does not connect the policy compiler to XGenStack's actual application launch
transaction, bind a policy to a reserved cgroup before first execution, or
preserve BPF hook/map custody through daemon failure. E06 and E07 remain
partial. No live policy, service or deployment was changed.

### Score retained evidence from incomplete windows (2026-11-17)

The scorer previously returned immediately for every `Window.Incomplete`,
which hid retained novelty whenever aggregation hit a key/cardinality limit.
It now compares retained endpoints, children, file writes and syscalls against
an existing profile, marks any returned finding incomplete and frozen, and
leaves baseline features and support counters untouched. Incomplete evidence
still blocks candidate review/promotion globally. A window without an existing
reference remains reference-unavailable and cannot seed one. Regression
coverage confirms a novel syscall remains visible without baseline mutation
and that review remains blocked. Focused race tests, the complete baseline
race package, `go vet ./pkg/baseline`, and `git diff --check` pass. This
improves visibility for retained positive evidence; it cannot recover features
dropped before scoring.

### Detect first-seen database query shapes (2026-11-17)

Added a query-shape reference inventory separate from row/byte expectations and
approved database permissions. Clean, source-admitted windows may add a
normalized fingerprint to the bounded detector reference set; frozen or
incomplete windows cannot teach it. A later first-seen shape is reported only
when the same exact workload profile and database/resource identity already
has a shape reference, avoiding cross-module or cross-tenant borrowing. The
detect-only verdict contains the SHA-256 fingerprint, not SQL text or values,
and travels through the existing durable alert outbox and scoped learning
restriction path. Stable per-profile/resource/shape dedupe avoids repeating an
alert on every hour; dedupe state and references are checksummed and persisted.
The checkpoint advances to schema v4 and migrates v1-v3 state, deriving
references from retained shape-specific tracks where available. Reference and
alert-dedupe cardinality share the configured profile cap, and byte-budget or
capacity failure blocks the detector rather than silently evicting history.

Race regressions cover low-volume new-shape novelty, known-shape behavior,
profile scoping, missing fingerprint handling, unchanged volume expectations,
durable restart/outbox dedupe, alert delivery and learning restriction, and
capacity failure. F01 remains partial: query-shape observations are not
independently audited by the database provider; the reference set is a
statistical detector state, not a reviewed SQL permission contract; SDK and
provider coverage remain incomplete. No database or running service was
modified.

### Recoverable native launch admission across identity and confinement stores (2026-11-17)

Replaced the unsafe identity-first launch admission sequence with a durable
pending transaction. The signed workload intent is persisted outside active
registry entries and process-owner indexes; process attribution and secret
release cannot consume it. The confinement provider then persists the exact
signed binding with a deterministic transaction ID derived from both signed
artifacts. It reads the exact record back before the registry atomically moves
the pending intent into active entries/owners. The provider gates paired
bindings on the registry's lock-free committed-transaction index. Exact
binding replays are idempotent across stale expected revisions, and registry
startup reconstructs the commit index from active entries. A retry after a
crash can complete prepare, binding persistence/readback, or registry commit
without activating partial identity.

The checkpoint validator now accepts pending-only state and validates pending
and committed transaction metadata. Tests cover hidden pending identity across
restart, non-attribution before commit, successful post-restart promotion,
registry prepare failure before write and after a committed write reports an
error, provider visibility gating, exact binding replay, and the normal target
package suite. The recoverable transaction is fail-closed when either store
reports an ambiguous durability error; commit-stage and provider-write failure
injection across the full cross-store restart matrix remains open. A binding
orphan can remain in append-only provider history. A separately signed
retirement now withdraws it and restores binding-state publication, although
the retained record still consumes capacity until explicit archive/provisioning.
An identity already activated by the generic identity API can also be paired
with its exact native binding through a hidden pending transaction; its prior
active identity remains unchanged until the paired commit. No deployment or
running service was changed.

### Pre-arm signed workload egress policy before native process launch (2026-11-17)

Native launch now requires the exact signed default-deny egress policy to be
compiled against the installed role floor and executable digest, then installed
in the dedicated empty cgroup before the helper process starts. The policy
digest is part of the signed workload manifest. A backend receipt binds the
policy, role floor, cgroup generation, allow tuple count, and observed hook
program IDs; admission checks that receipt alongside workload identity and
confinement. Exact retries read back the active maps and hooks. Release occurs
only after the process is stopped and the cgroup is verified empty, and uses
the exact receipt/generation.

The complete `go test -race -count=1 ./...`, `go vet ./...`, static CGO-free
daemon build, and `git diff --check` pass. This is in-process pre-arm and
readback protection only: eBPF maps/hooks and the daemon's receipt registry are
not pinned or reconstructed after a daemon crash/restart, and no disposable
kernel test has proven packet-path denial or restart custody. Missing or
uncertain state must therefore not be described as crash-safe enforcement.
Egress admission maturity remains partial; no deployment or running service
was changed.

### Same-boot eBPF egress custody and startup reconciliation (2026-11-17)

Enforcement now requires bpffs and a private root-owned runtime lock. Its maps
are pinned under a kernel-boot-ID namespace; all five per-cgroup hook links are
pinned under deterministic cgroup/hook names. Deny expiries are stored as
same-boot monotonic deadlines and reconstructed from the pinned map. On daemon
startup, the enforcing backend reopens compatible maps and links, validates
bounded map state, re-resolves each cgroup under the configured dedicated
root, and compares effective hook program IDs with the pinned link owners
before startup proceeds. Unknown, incomplete or mismatched pins fail closed
and are preserved. The signed policy install can resume a matching CLOSED
generation after interruption, and an exact ACTIVE policy retry verifies its
allow tuples and live hooks. Orderly daemon close releases file descriptors
while leaving active pins in place. The Debian systemd/AppArmor templates now
allow the required scoped bpffs access and use the existing private runtime
directory for the inter-daemon lock.

Verification passed: full `go test -race -count=1 -p 2 ./...`, `go vet ./...`,
`make static-check` (all 13 binaries static), and `make vm-egressguard
CLANG=clang`. The disposable KVM guest used kernel
`6.8.0-147-generic`, no network or host disk/share, and unprivileged QEMU with
no capabilities. A child process installed the production ELF policy and
exited without calling `Close`; the parent reopened the pinned maps/hooks,
reconciled them, and received the same active generation. The guest then
verified first-effect TCP/UDP denial, exact allowed IPv4/IPv6 tuples, raw UDP,
an established inherited TCP socket, descendant cgroup scope, readbacks and
cleanup. The runner recorded `GUEST_VERDICT=PASS` and
`XHELIX_VM_EGRESSGUARD_RESULT=PASS`.

This proves same-boot process-exit custody and packet behavior on that one
guest kernel; it does not prove behavior across host reboot, every supported
kernel/distro, or the installed systemd/AppArmor service. A matching CLOSED
generation is resumable when all five hook pins and staged map state are
present; earlier or partial activation states fail closed for operator
recovery. Receipt and workload-process lifecycle metadata remain memory-only,
and interrupted retirement with partially removed pins can require operator
recovery. E06, E07, L02 and L06 remain partial. No host service, host policy or
deployment was changed.

### Durable native egress admission receipts (2026-11-17)

Native workload egress receipts and their signed workload scope are now stored
in a bounded, versioned, checksummed checkpoint under the configured xhelix
state directory. The loader rejects symlinks, unexpected ownership, unsafe
permissions, non-regular or multiply linked files, oversized data, unknown
fields, trailing data, invalid scopes/bindings, duplicate cgroups and checksum
mismatch. Updates use a private temporary file, file sync, atomic replacement
and directory sync. Entries are boot-ID scoped; a valid previous-boot ledger
is discarded because its cgroup IDs and kernel policy generation are stale.
The `Releasing` state is persisted before kernel removal and `Retired` after
successful removal, so a daemon restart can retry an interrupted retirement.
Admission and manifest/process binding changes are also persisted before the
workload identity transaction is made visible.

Checkpoint loading now also requires byte-for-byte canonical JSON from the
writer, rejecting duplicate keys and alternate encodings that Go's standard
decoder would otherwise accept. Race regression coverage verifies duplicate
key rejection alongside checksum corruption and cross-boot reset.

An exact release retry after completed policy removal now tolerates newly
loaded BPF program IDs when the policy row, allow tuples, deny entries, local
state and effective hooks are all absent. If deny entries or hooks remain,
remaining deny hooks must still match the receipt; orphaned hooks without deny
entries are rejected. Focused checks passed:
`go test ./cmd/xhelix ./pkg/egressguard -count=1`, matching `go vet`, and
`git diff --check`. Regressions cover ledger reopen after binding, checksum
tampering and stale-boot reset.

After these changes, the full repository race suite passed:
`go test -race -count=1 -p 2 ./...`.

The expanded disposable-VM test exposed a separate post-restart readback bug:
reactive deny verification compared pinned effective hooks to newly loaded
programs instead of the per-cgroup pinned-link owners. Install/remove
readbacks now use the exact cgroup-owned link program IDs. The updated guest
test passed with `GUEST_VERDICT=PASS` and
`XHELIX_VM_EGRESSGUARD_RESULT=PASS` on kernel `6.8.0-147-generic`; it verified
receipt release retry after backend reopen, reactive deny installation and
readback after reopen, first-effect TCP/UDP policy behavior, established
inherited TCP, raw UDP, IPv6, descendant cgroup scope, and exact removal
readback. The guest ran with no network, host disk/share, or QEMU capabilities.
Artifact: `/tmp/xhelix-native-vm/preflight-lrwxkjxw/`; kernel SHA-256
`41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`,
fixture SHA-256
`a91debdb3ac3dbe63a9dd279fa1fef6520e253dbc619a31a2176c02b49bbc687`, and
egressguard object SHA-256
`b496bbb029557d82ab3bdf54cd84bc7109e5f8bc4c3570abaeaf2fb05c6e312a`.

Release fault injection now covers kernel-removal failure and checkpoint
failure after successful kernel removal. Reopening the runtime from the
persisted `Releasing` state retries removal and commits `Retired`. The
race-enabled targeted daemon test, `go vet ./cmd/xhelix`, and
`git diff --check` pass. This reconstructs the runtime and API server in a
test process; it is not an actual daemon kill or a native API-ledger BPF VM
test.

The checkpoint checksum detects accidental corruption; it is not an
independent signature or rollback-resistant root of trust. The record is
protected by local filesystem ownership/mode and kernel receipt readback, but
a privileged attacker able to rewrite both xhelix state and kernel state can
forge a consistent local snapshot. Actual daemon death at each native receipt
write/removal boundary has not been exercised, and the VM fixture tests the
backend receipt lifecycle rather than the daemon's native API ledger. Host
reboot, distro/kernel matrix and
packaged service verification remain open. E06, E07, L02 and L06 remain
partial; no live host service or deployment was changed.
