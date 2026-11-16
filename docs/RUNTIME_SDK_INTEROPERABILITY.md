# Runtime SDK architecture and interoperability evidence

Milestone: 2026-11-16 working-tree implementation. This document distinguishes
implemented clients, local interoperability evidence and unfinished production
qualification. It does not certify deployment, security strength or full
architecture completion. The normative wire schema remains
[`pkg/runtimecontext/schema.go`](../pkg/runtimecontext/schema.go), with lifecycle
and platform behavior in `client.go`, `receiver.go` and `platform_linux.go`.
See [the runtime protocol](RUNTIME_ADAPTER_PROTOCOL.md) and each SDK README for API
and deployment details.

## Components and trust boundary

| Component | Implemented scope | Remaining boundary |
| --- | --- | --- |
| Go runtime instrumentation | Explicit reporting and HTTP/database/secret helpers; sticky execution invalidation and bounded enqueue-to-ACK timeout | Reported semantics do not prove native module causality |
| Python SDK | Linux packet client, signed exact-integer frames, explicit job/request/operation/end handles, best-effort context managers and secret wrapper | No complete framework/driver instrumentation; installed `cryptography` required |
| Node SDK | Linux packet client through local N-API addon on a worker thread, explicit async handles, secret/database helpers and HTTP completion metadata | Compiler/Node headers needed; no complete HTTP/Express or database-driver instrumenter |
| PHP SDK | PHP 8.1+ synchronous Linux packet client using ext-sockets and ext-sodium; explicit handles, metadata-only secret/database operation pairs, bounded failure behavior | No supported FD_CLOEXEC API; no automatic PHP-FPM/framework/driver instrumentation; managed-runtime key zeroization is unproven |
| Java | No supplied SDK in this milestone | Required adapter remains missing |
| Go cross-language harness | Canonical signatures and real credential-bound packet sessions against the runtime receiver | Synthetic registry observations; no real eBPF collection, deployed daemon or kernel enforcement proof |

A source key proves which authorized runtime source signed the report. The
receiver independently checks live packet PID/UID, session/sequence and signed
workload binding before qualifying context. Resulting fidelity remains
`adapter_reported`. An application process holding its key can omit or fabricate
reports. These SDKs do not attest native module execution, enforce database/secret
permissions, retrieve secrets, establish absence of unreported behavior, or make
in-process instrumentation an independent security boundary.

Deployment must provision source policy, signing keys, expected daemon UID, protected
socket directories and an independently observed process/workload binding. Process
birth, generation and cgroup are supplied trusted metadata; neither SDK invents
host identity from request headers or converts arbitrary container PID coordinates.
Generic container/PID-namespace coverage is not established. Native Go daemon
binaries retain their CGO-free build; the Node application-side addon is separate.

## Transport, canonicalization and lifecycle

Python and Node use actual Linux `AF_UNIX/SOCK_SEQPACKET`, enable `SO_PASSCRED` before
connect, validate challenge and every acknowledgement's kernel credentials, and
pin the daemon identity. Missing/duplicate credentials, passed descriptors,
truncation and oversized packets are rejected; received descriptors are closed.
Packet JSON is bounded to 64 KiB and rejects duplicate fields and excessive
nesting. Neither substitutes a Unix stream or helper process for packet credentials.

Ed25519 signatures reproduce Go field order, omitted zero fields, HTML and
U+2028/U+2029 escaping, and domain `xhelix.runtime.report.v1` followed by NUL.
Python integers preserve all uint64 values; booleans/floats are rejected for these
fields. Node requires `BigInt` for uint64 fields and parses fixture JSON without
rounding values through `Number`. Consistent 32-byte seeds or 64-byte Go private
keys are supported. Managed-runtime memory/key copies cannot be promised erased.

Applications carry explicit execution handles across work; no ambient request
global can silently merge concurrent jobs. Attempt/result operation IDs must stay
paired with matching logical resource metadata and result-measurement kind.
Telemetry has no raw SQL, parameter, secret-value or response-body field. Callers
must ensure even logical metadata does not encode sensitive values. Unknown zero
and measured zero remain distinct. HTTP completion describes handler/writer
observations rather than client receipt or application business success.

Unknown/rejected/missing acknowledgement is uncertain delivery: a transmitted
packet might already have been accepted, but its context must not be replayed on
a new session. Python drops the connection, invalidates handles, and requires an
explicit new begin; it rechecks invalidation after ACK before returning local success.
An already accepted packet cannot be recalled by that recheck. Its core methods
raise, while supplied best-effort wrappers
preserve application results/exceptions. A forked Python child rejects inherited
reporters before acquiring inherited locks. Node permanently fails its reporter on
protocol, metadata, tracking/queue capacity, enqueue or report-deadline failure;
it rejects all pending work and subsequent readiness, clears timers and terminates
the worker. Catching a telemetry failure cannot produce a later clean success end.
A new Node reporter is explicit. Conservative failure can discard concurrent work
sharing either connection.

Python's configured 0.01–30 second timeout includes lock admission and packet I/O.
Node's 1–10,000 ms timeout includes readiness, queueing and result delivery; its
worker checks the monotonic deadline before sending and caps native I/O to the
remaining budget. A shared abort flag stops queued sends after terminal failure.
An already in-flight packet cannot be recalled. Main-loop timer scheduling and
native-call termination are bounded by their stated execution constraints, not a
claim of availability when application scheduling stalls. Neither client provides
a sustained-overhead qualification. Keepalives are explicit; expiry or missing end
is incomplete evidence rather than implicit clean learning.

## Current local evidence

The root integrator reported terminal exit 0 for these current-source checks:

| Check | Evidence | What it establishes |
| --- | --- | --- |
| Python regressions | 16 tests; `/tmp/xhelix-python-sdk-postack-final.log` | Canonical/bounds/credential/lifecycle cases, fork rejection and application-result preservation |
| Node regressions | 23 tests; `/tmp/xhelix-node-sdk-joined-final.log` | Canonical/native transport and failure/queue-deadline regressions |
| Strict foreign SDK interop, race-enabled | `/tmp/xhelix-sdk-strict-prepipeline.log` | Both foreign runtimes required; real packet credentials, deterministic Go-compatible signatures and receiver semantics |

These `/tmp` logs are local session evidence, not durable release artifacts or a
claim that another machine can retrieve them. PHP 8.3 syntax checks and required-mode
canonical signature plus credential-bound normal/violation packet tests passed in a
disposable container with sockets and sodium enabled (see [PHP SDK README](../sdk/php/README.md)). Reproduction commands:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python -p 'test_*.py' -v
node sdk/node/scripts/build.js
node --test sdk/node/test/*.test.js
XHELIX_REQUIRE_FOREIGN_SDK=1 XHELIX_DISPOSABLE_KERNEL=0 go test -race -count=1 ./tests/runtimeinterop
```

`tests/runtimeinterop/interop_linux_test.go` launches real Python/Node child
processes, supplies reviewed test bindings for the actual child PID, and verifies
signatures including MaxUint64, generation above 2^53, omission and escaping.
Packet sessions send begin, secret attempt/result and end. The receiver rejects
wrong live credentials and replay, preserves authenticated generation/scope and
reported fidelity, and identifies the logical `db/admin`/`dump` deviation from
allowed `db/reader`/`query`. Violation operations and their completion receive
learning exclusions. A subsequent joined test consumes these actual receiver
events in the real pipeline, aggregator and persistent incident scorer. Both
languages prove normal completed execution without alerts, two detect/log alerts
for the unauthorized secret attempt/result, one coalesced incident retaining both
report hashes, excluded observation windows, and a learning restriction surviving
scorer restart and version changes while remaining tenant-scoped. Its strict race
run passed (`/tmp/xhelix-runtime-sdk-pipeline-interop-race.log`). Native identity
observations remain synthetic; no deployed sensor, native denial or action effect
is proven. The joined full repository race suite passed with package concurrency two and
foreign SDKs required (`/tmp/xhelix-runtime-sdk-final-race.log`). The Python-only
post-ACK follow-up additionally passed all 16 Python regressions and fresh strict
race interoperability (`/tmp/xhelix-runtime-sdk-postack-final-race.log`).
`go vet ./...` passed, and all three CGO-disabled binaries built statically
(`/tmp/xhelix-runtime-sdk-final-{vet,static}.log`). These checks do not establish
sustained load, default-load timing, live kernel qualification or remote CI.

Both fixture executables read bounded JSON from stdin. `mode:sign` returns one
signed frame; `mode:session` performs the four-report packet exchange. Optional
`violation:true` changes logical resource metadata without fetching a real secret.
Keys are fixture-only inputs, not command-line arguments or a production key loader.

`.github/workflows/ci.yml` now configures a `runtime-sdks` job with Python/Node
prerequisites, SDK tests and `XHELIX_REQUIRE_FOREIGN_SDK=1` interoperability. Missing
foreign SDK prerequisites must fail that test command rather than silently skip.
Python `pyproject.toml` now supplies install metadata; CI also runs
`pip install ./sdk/python` and an installed-import check from outside the source
directory. The local environment lacks pip/ensurepip/wheel, so wheel/install
validation has not run locally. A source distribution did build successfully via
`setuptools.build_meta.build_sdist`, and archive inspection confirmed the module
and package metadata (`/tmp/xhelix-python-sdk-sdist.log`). This does not establish
wheel installation. The YAML was parsed locally; no remote CI run or
repository branch-protection setting has been verified. Configuring a job alone does not prove a required merge
status or supported production stack.

## Progress and remaining work

Frozen audit C09 moves missing → partial. Counts are 42 complete, 47 partial,
6 missing and 1 unverified across the unchanged 96 requirements: complete remains
42/96 = 43.75%. This arithmetic measures checklist completion, not deployed
protection, comparative security strength or engineering effort.

Remaining work includes Java, complete supported framework/driver hooks,
independent native provenance and operation coverage, protected key/source custody,
deployed daemon coverage and action-effect proof, production deployment integration,
supported kernel/container matrix, sustained calibration/load measurements and
independent adversarial qualification. Reported metadata cannot substitute for
these requirements.

The separate local history-custody improvement now pins validated individual
baseline/proposal read descriptors under checked directory traversal, checks file
type/owner/mode/link/size and bounds reads even if files grow. This supersedes the
earlier directory-only limitation for those reader call sites. It does not pin
all writers, freeze already-open writable inodes, provide multi-file snapshot
isolation, attest mount/source provenance or establish independent rollback/root
compromise resistance. These gaps retain their existing partial classifications.
