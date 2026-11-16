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
```

The client queues retries in memory with a configured cap. Overflow and invalid
or mismatched receipts raise an alert and increment a dropped count. Shutdown
fences new pushes, joins admitted requests, tries each queued item once, and
reports failure if it cannot confirm all admitted manifests. A process crash
loses queued retries; local chain batches remain on disk, but the current client
does not replay old retained batches after restart and does not resume from a
remote cursor. Enabling mirroring after chain history already exists also sends
only newly finalized batches. A remote `WarningGap` is alerted and causes
shutdown health to remain degraded. These cases can leave permanent remote
sequence gaps. Configure external monitoring for the mirror-health alert and
reconcile local/remote sequence gaps.

The manifest includes batch ID, one-based sequence, event count, timestamps,
previous tail, body hash, local chain tail, key ID, signature, and public key.
The external receiver must map each configured `host_id` to an independently
pinned public key, reject unexpected key changes, enforce monotonic sequence
and predecessor continuity, durably persist the signed commitment before
returning its receipt, and alarm on gaps. It cannot recompute the local
`HashHex` from this manifest alone because the event body is not transmitted;
the local tail value is an asserted chain commitment. This repository does not
ship or operate a mirror receiver, and daemon wiring does not prove remote
durability, independent administration, or audit completeness.

The chain-v1 on-disk format and signed message remain unchanged. The mirror
manifest uses a separate protocol version 2.
