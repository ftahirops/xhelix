# PHP runtime telemetry SDK

This is an explicit, synchronous reporting adapter for Linux PHP 8.1+ with
`ext-sockets` and `ext-sodium`. It speaks the existing Xhelix version-1
`SOCK_SEQPACKET` runtime protocol. It does not install itself into PHP-FPM,
intercept database drivers, detect every module, enforce permissions, or prove
that a caller reported every operation. A compromised process holding the key
can lie or omit reports.

Provision workload identity and a separate signer grant first. The configured
host PID, boot ID, generation, cgroup and role must already match the daemon's
signed workload binding. The process PID is checked against `getmypid()`;
birth time and cgroup ID remain trusted deployment configuration supplied by
the operator. Do not accept those values from request parameters, headers or
application-controlled environment without a protected launcher.

```php
<?php
require '/opt/xhelix-php/src/Runtime.php';

use XHelix\Runtime\Reporter;

$reporter = new Reporter([
    'socket' => '/run/xhelix-runtime/events.sock',
    'node_id' => $trustedNode,
    'boot_id' => $trustedBoot,
    'scope' => ['organization'=>'org','tenant'=>'tenant-a','application'=>'shop','role'=>'web'],
    'generation' => '7', // exact uint64; large values use decimal strings
    'process' => ['pid'=>getmypid(),'process_start_boot_ns'=>$trustedStartNS,'cgroup_id'=>$trustedCgroup],
    'signer' => 'shop-php',
    'seed' => $rawEd25519Seed, // 32 bytes, or consistent Go key (64 bytes)
    'expected_daemon_uid' => 0,
]);
try {
    $reporter->run('request', 'GET /orders', 'orders', function ($execution) use ($reporter, $query) {
        if ($execution !== null) {
            $reporter->observeSecret($execution,
                ['id'=>'orders/db-reader','purpose'=>'query','provider'=>'broker'],
                fn() => $this->secretProvider->fetch('orders/db-reader'));
        }
        return $query();
    });
} finally {
    $reporter->close();
}
```

`begin()` returns an explicit `Execution`. Pass it to `operation()`,
`keepAlive()`, `handoff()` and `end()`. `beginWithHandoff()` consumes the
opaque one-use token from a previous authorized execution. Handoff target
scope must exactly match the source signer's configured allowed targets. A
token is short-lived and cannot be replayed. Queue redelivery needs a new
authorized handoff; this SDK does not add message IDs, retry counts or broker
instrumentation.

Secret and database operations are metadata only. Do not put secret values,
SQL, parameters, raw URLs, headers or row contents in identifiers. Database
attempt/result operations require a random 128-bit pair ID and exact matching
resource identity. Row/byte values require explicit known flags; PHP callers
must pass uint64 values over `PHP_INT_MAX` as canonical decimal strings. The
SDK rejects floats and noncanonical integer strings.

## Failure behavior and bounds

- Reports are serialized by a nonblocking per-reporter lock. The socket timeout
  is one bounded enqueue-to-ack budget (default 2 seconds, maximum 10 seconds).
- Each received challenge/ack must have exactly one Linux `SCM_CREDENTIALS`
  record from the configured daemon UID and the same daemon PID. Passed file
  descriptors, missing/duplicate credentials, duplicate JSON keys, invalid
  UTF-8, unknown top-level fields, floating/negative JSON numbers, nesting over
  32, more than 4,096 JSON values, and packets over 64 KiB are rejected.
- One reporter supports at most 1,024 active executions and 1,024 tracked
  operation IDs total, capped at 128 IDs per execution. IDs are retained through
  terminal results until end to reject reuse.
- An uncertain send/ack, validation failure during reporting, or daemon mismatch
  permanently fails that reporter, closes the connection, and invalidates its
  active handles. It never retries/replays an execution on a new challenge.
- `run()` and `observeSecret()` preserve the application's result and thrown
  exception when telemetry fails. They are best effort and cannot guarantee
  full operation coverage. Check `errors()` and independently gate learning on
  daemon-side attribution/coverage/health evidence.
- The SDK reads `/proc/uptime` at centisecond precision to approximate Linux
  boot-time nanoseconds. This gives an event-time scale for freshness and
  ordering; it is lower fidelity than `CLOCK_BOOTTIME` and is not a kernel
  observation. The daemon remains authoritative for process credentials and
  signed workload identity.
- PHP strings and libsodium/OpenSSL internal key copies cannot be proven
  zeroized. `close()` clears the stored key and closes the socket, but key
  provisioning and memory custody remain operator responsibilities.
- PHP ext-sockets does not expose atomic `SOCK_CLOEXEC` creation or a supported
  `fcntl(FD_CLOEXEC)` API. The runtime socket may be inherited by a child
  process created through PHP; applications that spawn subprocesses must
  account for this OS/runtime limitation.

The development host has no PHP CLI. Validation ran in disposable
`xhelix-php-sdk:test`, built from `php:8.3-cli` (base image digest
`sha256:628102249d93494233b54490b785f12db9cd60f4dc89416dfca15973f2125f10`)
with the bundled `sockets` extension compiled in; `sodium` is present in the
base image. The container was network-isolated and removed after each command.
The canonical signature fixtures and credential-bound packet sessions passed
in this image. For the packet test, the disposable container shares the host
PID namespace so Linux `SCM_CREDENTIALS` PID comparisons match across the test
boundary; the socket test directory is mounted from the repository. To
reproduce in an equivalent image, expose the PHP CLI as `php` on the Go test
process's `PATH` and run:

```sh
php -m | grep -E '^(sockets|sodium)$'
php -l sdk/php/src/Runtime.php
php -l sdk/php/fixture.php
go test -count=1 -v ./tests/runtimeinterop -run '^TestPHPForeignRuntimeCanonicalSignatures$'
go test -count=1 -v ./tests/runtimeinterop -run '^TestPHPForeignRuntimeCredentialBoundPacketSession$'
```

For PHP-FPM, run those checks in the same PHP image/extensions used by the
application. Successful SDK tests do not qualify automatic framework/driver
coverage, PHP-FPM multi-worker attribution, database effect prevention,
supported-kernel enforcement, or the complete nginx/PHP-FPM/database stack.
