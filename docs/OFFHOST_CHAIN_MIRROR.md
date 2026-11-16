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

## Optional standalone receiver package

`pkg/chainmirror/receiver` provides a reference receiver implementation. It is
separate from the Xhelix daemon and must run under an independently managed
account, host, certificate authority, and storage/backup policy to provide a
useful second trust domain. The package itself does not create that separation
or deploy a service.

At startup, provision an explicit pin for each host containing its logical
host ID, SHA-256 fingerprint of its mTLS client certificate, pinned Ed25519
public key, and the expected starting sequence and chain hash. For a new chain,
the anchor is sequence `0` with a 32-byte zero hash. To begin mirroring an
existing chain, provision the exact sequence and tail hash that the independent
operator verified out of band. The receiver rejects an unknown certificate,
host-header mismatch, key change, invalid host signature, non-contiguous
sequence, predecessor mismatch, and conflicting retry. A valid exact retry is
answered with the original receipt.

Each accepted manifest is appended to a per-host journal, flushed with `fsync`
before its receipt is returned. Restart replays and verifies the entire journal;
corruption or an incomplete final record fails closed. The private store is
single-writer locked. Default global storage is capped at 1 GiB and can be
configured up to 10 GiB; a global 262,144-record cap and 32 in-flight append
requests bound memory independently of disk usage. Request bodies are capped at
64 KiB. Root ancestors are checked for symlinks and unsafe writable components.
`/healthz` exposes degraded state and aggregate byte/host counts without
disclosing key material. The receiver rejects gaps instead of acknowledging
them with a warning. At a configured byte or record ceiling it rejects new
manifests and retains existing evidence; an operator must provision larger
capacity or a separately verified retention/anchor migration.

This remains a software reference receiver, not proof of an independently
administered service or immutable storage. The manifest does not carry event
bodies, so the receiver cannot recompute the host's chain hash. An administrator
who controls the receiver process, signing pins, and journal can still rewrite
its own records. Production use requires independent key custody, hardened
remote storage with rollback protection, monitored backups, authenticated
deployment, and a separate verifier that periodically reconciles remote
commitments against host-side signed batches. No receiving service has been
started or deployed by this repository change.
