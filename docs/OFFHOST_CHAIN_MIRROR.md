# Off-host forensics chain mirror client

The optional `chain.mirror` client sends a version-2 commitment after each new
local chain batch has been written. It uses TLS 1.3 with a configured client
certificate and validates a bounded receipt that exactly matches the sequence
and local chain tail hash. The client verifies locally that the supplied
Ed25519 public key matches `host_key_id` and that the signature verifies over
the existing chain-v1 message `PrevHash || BodyHash`.

Example configuration (replace every identity and path with operator-managed
values):

```yaml
chain:
  enabled: true
  mirror:
    url: https://mirror.example.internal/v1/append
    host_id: node-a
    client_cert: /etc/xhelix/mirror-client.crt
    client_key: /etc/xhelix/mirror-client.key
    ca_bundle: /etc/xhelix/mirror-ca.pem
    timeout: 5s
    max_queue: 1024
    max_in_flight: 8
    max_outbox_entries: 4096 # default
    max_outbox_bytes: 67108864 # 64 MiB default; hard maximum 256 MiB
```

The client writes pending manifests to a signed, bounded outbox under
`<chain.dir>/mirror-outbox` before network submission. A process restart loads
and replays those records, and reconciles them against locally retained,
signature-checked chain batches. This also covers a crash after local
finalization and before the outbox write. Outbox capacity is controlled by
`chain.mirror.max_outbox_entries` (default 4096) and
`chain.mirror.max_outbox_bytes` (default 64 MiB). Tampering, unsafe directory
permissions, sequence conflicts, full capacity, and mismatched receipts raise
alarms. A sequence gap caused by local chain rotation, or a remote
`WarningGap`, remains a sticky degraded state and causes shutdown health to
remain degraded.
`max_queue` is retained for callers that use the pusher without a disk outbox;
the daemon's retry storage is governed by the outbox bounds above.

The daemon enables the outbox only when the resolved chain directory is inside
the configured `agent.state_dir`. The outbox itself must be owned by the daemon
effective UID, private, non-symlinked, and below path components with trusted
owners and no writable non-sticky directories.

The outbox records a matching receipt before cleaning up the pending item. If
the receiver stores a manifest but the process crashes before recording that
receipt, restart may POST the same sequence/hash again. The receiver must treat
an identical duplicate idempotently. The signed local checkpoint records the
contiguous range for which this client observed receipts; it is not independent
proof of remote persistence. If a batch is rotated out before it is acknowledged
and was never put in the durable outbox, the client reports a permanent gap.

The manifest includes batch ID, one-based sequence, event count, timestamps,
previous tail, body hash, local chain tail, key ID, signature, and public key.
The external receiver must map each configured `host_id` to an independently
pinned public key, reject unexpected key changes, enforce monotonic sequence
and predecessor continuity, durably persist the signed commitment before
returning its receipt, accept identical duplicates idempotently, and alarm on gaps. It cannot recompute the local
`HashHex` from this manifest alone because the event body is not transmitted;
the local tail value is an asserted chain commitment. This repository does not
ship or operate a mirror receiver, and daemon wiring does not prove remote
durability, independent administration, or audit completeness.

The chain-v1 on-disk format and signed message remain unchanged. The mirror
manifest uses a separate protocol version 2.
