# Tetragon Adoption Trace Policy Library

The built-in packs are embedded in `pkg/tracepolicy/packs/` and validated with
the finite hook/argument registry before `xhelixctl trace-policy packs` displays
them. Every built-in pack starts in `monitor` mode.

| Pack | Use case | Required hooks | Known limit | Benign control |
|---|---|---|---|---|
| `process-execution` | Process image and exit baseline | sched exec, sched exit | PID/image may be incomplete without kernel telemetry | Run a short-lived command and restart an approved service |
| `sensitive-file-access` | Selected file-open auditing | syscall openat | Entry is not proof of successful open or read | Read a benign fixture and an unrelated temp file |
| `capability-changes` | Capability-set operation audit | syscall capset | Attempt does not prove the new effective set | Inspect capabilities and exercise an authorized test transition |
| `module-bpf-changes` | Module and BPF syscall review | init_module, finit_module, bpf | x86 symbol names and kernel support vary | Inventory with bpftool; test module loading only in disposable VM |
| `network-activity` | Outbound TCP connect observation | tcp_connect | Does not cover all UDP or application payloads; NAT affects attribution | Connect to a local test listener |
| `privilege-escalation` | Ptrace, mount, and capability operation context | ptrace, do_mount, capset | Attempts are not success verdicts; symbols/layouts vary | Inspect an owned test process; mount only in disposable namespace |

Each pack declares limits and benign controls in YAML and passes schema, hook,
argument, event-budget, and metadata validation. Enforcement mode requires a
signed Ed25519 promotion proof through `tracepolicy.PromotePack` and
`tracepolicy.VerifyPromotion`; built-ins do not ship promoted. The daemon
persists verified packs atomically in `/var/lib/xhelix/trace-policies.json` and
exposes install, enable, disable, mode, delete, reload, list, and status over the
local API. `xhelixctl trace-policy install-builtin process-execution` installs a
reviewed built-in pack. Custom packs can be explicitly promoted and installed
with `xhelixctl trace-policy promote pack.yaml --operator NAME --key operator.key`.
The daemon verifies promotions against `/etc/xhelix/policies/operator.pub`.

Desired mode and enablement are persisted; `trace-policy status` reports each
hook as unattached until the generic dynamic attachment backend is implemented.
No trace pack is claimed to be observing or enforcing yet. Backend attachment,
hook capability negotiation, attach-time uprobe file identity checks, and
rollback remain TET-04 and TET-06 work.
