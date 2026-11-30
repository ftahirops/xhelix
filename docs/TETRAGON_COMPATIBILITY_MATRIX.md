# eBPF Runtime Compatibility Matrix

Status: artifact and loader contract qualified; broader runtime compatibility remains pending.  
Date: 2026-11-24.  
This document distinguishes hard runtime prerequisites from optional coverage and release-build scope. A source-level prerequisite is not a claim that every listed combination has passed a kernel test.

## Platform and artifact boundaries

| Dimension | Current boundary | Evidence / operator effect | Qualification |
|---|---|---|---|
| Operating system | Linux runtime only | Project runtime contract and Linux-specific sensor backends | Declared; cross-platform runtime unsupported |
| Release architecture | Linux amd64 for `scripts/release.py` release/package actions | Release script rejects other GOOS/GOARCH pairs | Build-enforced |
| Runtime kernel floor | Linux kernel >= 5.15 per project contract | Required for the declared eBPF feature profile | Per-distro/kernel matrix not yet qualified |
| BTF | Required by eBPF preflight for CO-RE object loading | Missing `/sys/kernel/btf/vmlinux` prevents eBPF startup | Source-enforced; matrix pending |
| Sensor object | Fresh `xhelix-progs.o` required for full telemetry | Loader searches configured path, `/usr/lib/xhelix`, `/var/lib/xhelix`, then repository development path | Required map/program ABI validated before collection load; fresh build and extracted Debian package bytes matched on 2026-11-24 |
| Limited telemetry package | Omits BPF objects | Release manifest records unavailable kernel telemetry and enforcement | Explicit package mode |

## Hook and enforcement boundaries

| Capability | Required host support | Degradation behavior | Current evidence |
|---|---|---|---|
| Process lifecycle | `sched_process_exec` and `sched_process_exit` tracepoints; ring-buffer map | Required ELF sections and map ABI fail validation if missing; attach failure fails to establish healthy sensor | Required ELF ABI unit tests and freshly built object ABI test pass; runtime behavior remains kernel-matrix dependent |
| Other tracepoints | Kernel tracepoint exists and agent has permission to attach | Per-hook skipped state and reason | Loader status is exposed through `telemetry.health` |
| Kprobes / kretprobes | Kernel symbol exists, attach permission, compatible BTF/type reads where used | Individual hook skipped; health reports reason | Symbol presence varies by kernel; no exhaustive matrix yet |
| SSL uprobes | Supported libssl-class library and discoverable `SSL_read` symbol | Missing target or attachment reports skipped TLS coverage | Runtime discovery code; library/distro matrix pending |
| BPF-LSM | `bpf` present in active `/sys/kernel/security/lsm`; readable securityfs; kernel BPF-LSM support | Default mode is off; load/enforce requests refuse if LSM is unavailable | Load-only integration tests are opt-in; active enforcement not qualified here |
| Exec deny | Valid `xhelix-lsm.o`; `bprm_check_security` hook | In enforce mode, attach error aborts BPF-LSM activation | Kernel acceptance must verify allowed and denied exec in disposable VM |
| Socket-connect deny | `socket_connect` hook plus destination map for each address family | Exec enforcement can remain active if socket hook attach fails; each family map is reported independently | IPv4/IPv6 object compiles; live deny behavior not yet qualified |
| fentry/fexit, USDT, generic user probes | No general user-configurable hook API currently implemented | Not supported as generic tracing-policy features | Queued as TET-04 |

## Runtime modes

| Mode | Loaded | Attached | Enforcement claim |
|---|---:|---:|---|
| `off` | No | No | None |
| `load` / `load-only` | Yes, after successful load | No | None; preview only |
| `enforce` | Yes | Each hook independently | Only hooks with attached status are active |

## Qualification gaps

The next qualification pass must record exact kernel build, distro, architecture, BTF source, active LSM chain, capabilities, and per-hook state. Required fixtures include a supported 5.15 kernel and newer supported LTS kernels, enabled and disabled BPF-LSM, missing BTF, missing symbols, inaccessible tracepoints, absent SSL libraries, and IPv4/IPv6 deny outcomes. No pass should infer one hook family's success from another family's status.

## TET-01 artifact/package qualification

On 2026-11-24, `scripts/release.py deb --mode full` built a fresh Debian package
into `/tmp/xhelix-adoption-deb`, extracted it, and validated its 65-file payload
manifest. The four BPF ELF files in `/usr/lib/xhelix/` matched `make ebpf`
outputs byte for byte: `xhelix-progs.o` SHA256
`2800f31469d413152184ea40bb09779a6960b752c169be2d1ef14842b60d4153`,
`xhelix-lsm.o` `3c23835fe1b28ad650d3031873a42b4551bf90f70ea85274fd0f96f1a08c5020`,
`xhelix-taskprobe.o` `c92300c91870733ec237e1b81bb5124c3342acd274637b4326c9dee6b8697c1c`,
and `xhelix-egressguard.o`
`b496bbb029557d82ab3bdf54cd84bc7109e5f8bc4c3570abaeaf2fb05c6e312a`.
`go test ./sensors/ebpf -run 'TestValidate(ObjectABI|BuiltObjectABIWhenAvailable)'`
passed against the fresh `dist/bpf/xhelix-progs.o`. This proves the build and
packaged artifact paths agree for these artifacts; it does not qualify the full
kernel/distro matrix listed above.

## TET-02 disposable-kernel qualification

On 2026-11-24, the bounded KVM fixture passed on Ubuntu kernel `6.8.0-147-generic`
(Kernel SHA256 `41ba36d860aa0b0cd995f4ca8856d80249b244577e704929b55be13fbd1ebd2f`)
with fresh `xhelix-lsm.o` SHA256
`3c23835fe1b28ad650d3031873a42b4551bf90f70ea85274fd0f96f1a08c5020`.
The actual loader reported exec and socket-connect load/attach independently. The
fixture verified allowed/denied exec, allowed/denied IPv4 and IPv6 connects,
per-hook allow/deny counters, and link-close rollback. A second guest with
BPF-LSM omitted from the active chain verified explicit load refusal. Result
metadata and serial logs are retained at
`/tmp/xhelix-native-vm/preflight-15zthgfc/` and
`/tmp/xhelix-native-vm/preflight-dil92zqd/`; both QEMU exits were 0, both guest
verdicts PASS, and neither run hit a resource stop.

These fixtures qualify one Ubuntu 6.8 amd64 kernel only. Attach-failure injection,
5.15 and other LTS releases, missing BTF, missing tracepoint/kprobe symbols, and
UDP teardown symbol availability remain open matrix rows.
