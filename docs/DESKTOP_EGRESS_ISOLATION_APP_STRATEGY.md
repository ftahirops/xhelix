# Desktop Egress Isolation App Strategy

Date: 2026-06-03

## Verdict

Yes, xhelix can be used as the foundation for a separate Linux desktop
egress isolation app. The right product shape is not "turn the current
server EDR daemon into Portmaster." The right shape is a separate desktop
network-control product that reuses xhelix libraries, sensors, local API,
policy engines, and enforcement backends.

This is feasible, but it is not easy. A useful MVP is realistic. A polished,
safe, default-deny, user-friendly desktop product is a substantial engineering
project.

The honest security boundary is:

- On a fresh, uncompromised Linux install, with a hardened daemon and locked
  policies, the app can strongly prevent ordinary userland malware, unwanted
  background tools, remote-control utilities, and unexpected outbound traffic
  from silently talking out.
- If the kernel, boot chain, root account, or the controller itself is already
  compromised, no host firewall can promise 100% protection. A root-level
  attacker can tamper with nftables, BPF, DNS, certificates, service files, or
  the controller unless the platform is additionally protected by Secure Boot,
  measured boot, service hardening, and tamper controls.

## Product Goal

Build a standalone Linux desktop app for privacy and security users:

- show every outbound connection in a smooth dashboard
- attribute traffic to process, binary, user, parent process, package, session,
  DNS name, SNI, certificate, ASN, country, and destination class
- separate user-initiated traffic from background/application-generated traffic
- learn normal egress over time
- propose safe allow policies
- support "default deny, allow only important" lockdown
- auto-recognize high-confidence OS/vendor traffic, such as Ubuntu package
  updates, while explaining why the traffic was trusted
- block or prompt on unknown, suspicious, high-volume, or policy-violating
  outbound connections
- keep a forensic audit trail for every decision

This should be a separate app with its own name, packaging, desktop UX, and
policy model. xhelix remains the security sensor and intelligence foundation.

## Current Repo Assets

The repository already contains important pieces.

### Network observation

`sensors/ebpf/progs/all.bpf.c` emits `net_connect` events from
`sys_enter_connect` and `tcp_connect`, including PID, UID, cgroup ID,
destination IP, and destination port.

Relevant code:

- `sensors/ebpf/progs/all.bpf.c`
- `sensors/ebpf/decoder.go`
- `pkg/connstate/connstate.go`
- `sensors/dpi/`
- `sensors/dnsresolver/`

### Decision and enforcement

`pkg/egressguard` already has an allow / verify / deny decision surface. It
uses policy context, trust-zone context, app role, DNS/SNI, destination, and
secret-taint state.

`cmd/xhelix/enforce_wiring.go` already wires an NFQUEUE path that can queue
outbound TCP SYN packets and return ACCEPT or DROP after a verdict.

Relevant code:

- `pkg/egressguard/`
- `pkg/egresspolicy/`
- `pkg/enforce/nfqueue/`
- `cmd/xhelix/enforce_wiring.go`
- `pkg/verdict/`
- `pkg/trustzone/`

### Per-binary signed policies

`pkg/egresspolicy` already supports signed per-binary policies:

- `observe`
- `allow_any`
- `deny_default`
- `tor_only`

Rules can match destination CIDR, destination class, country, ASN, port,
protocol, SNI, and DNS name.

This is close to the desired "learn, approve, lock" model.

Relevant code:

- `pkg/egresspolicy/policy.go`
- `pkg/egresspolicy/engine.go`
- `pkg/egresspolicy/store.go`
- `pkg/egresspolicy/workflow.go`

### Learning and policy proposal

`pkg/egresspolicy/workflow.go` can propose allow rules from observed ledger
flows. This is the correct foundation for:

1. observe for several days
2. generate suggested policy
3. review and sign policy
4. move app to `deny_default`

Relevant code:

- `pkg/egressledger/`
- `pkg/egressmon/`
- `pkg/flowstats/`
- `pkg/bandwidthbaseline/`
- `pkg/egresspolicy/workflow.go`

### Dashboard and local user app

`cmd/mynetgate` already exists as a user-mode HTTP adapter that talks to the
xhelix daemon over the local Unix socket. It is currently a visualization and
control sibling, not a full standalone isolation product.

Relevant code:

- `cmd/mynetgate/`
- `apps/ui/static/`
- `ui/web/static/egress/`
- `pkg/localapi/`

## Major Gaps

### 1. Per-process enforcement is not complete enough

The current nftables destination-set backend is too coarse for desktop use
because it can block a destination globally rather than only for one app or
one process lineage.

NFQUEUE can make packet decisions, but at SYN time it may only know:

- destination IP
- destination port
- protocol

It may not yet know:

- DNS name
- SNI
- certificate identity
- browser tab / website origin
- user intent

For a real desktop product, the enforcement path must be redesigned around a
fast verdict cache plus delayed enrichment:

- immediate allow for cached trusted flows
- immediate deny for cached denied flows
- prompt/hold/drop/retry for unknown flows depending on mode
- post-connect enrichment for DNS/SNI/cert/ASN/vendor
- policy update after user or automatic decision

### 2. Browser-origin attribution is hard

Browsers make many connections for one page load: first-party domains,
third-party scripts, CDNs, trackers, ads, telemetry, OCSP, WebRTC, updates,
and prefetches. The OS only sees browser process traffic unless the product
adds browser extension telemetry.

For "user opened google.com but traffic went to evilsite.com", reliable
origin attribution needs a browser extension that reports:

- tab ID
- top-level URL
- frame URL
- referrer
- navigation chain
- initiator
- request URL
- browser PID or native messaging session ID

Without that extension, the daemon can still classify network behavior, but it
cannot always prove which web page caused which outbound connection.

### 3. Encrypted transports reduce visibility

DoH, DoT, QUIC, and ECH can hide DNS names and SNI from host-level observers.
Mitigations:

- provide a local DNS resolver mode
- detect and optionally block unapproved DoH/DoT providers
- classify by IP, ASN, certificate where available, CDN class, package owner,
  process identity, and historical behavior
- avoid claiming full visibility into encrypted browser traffic

### 4. Safe blocking requires careful UX

Blocking too early can break desktops. Prompting too much trains users to click
"allow" blindly.

The app needs strong mode separation:

- observe
- learn/prompt
- locked/default-deny
- emergency bypass

## Recommended Architecture

Create a new desktop egress product inside the repo.

Suggested binaries:

- `cmd/xegressd`: privileged root daemon
- `cmd/xegress`: user-facing local app or web adapter
- optional `apps/browser-extension`: browser-origin telemetry

Suggested package layout:

- `pkg/desktopegress/`: product orchestration
- `pkg/egressprompt/`: pending decision queue and user response handling
- `pkg/egressintent/`: user intent, foreground session, browser-origin hints
- `pkg/vendorverify/`: vendor/domain/ASN/certificate/package verification
- `pkg/egressprofiles/`: built-in desktop app and OS policy packs
- `pkg/egresslock/`: lockdown state, emergency bypass, tamper checks

High-level flow:

```text
process starts / connect attempted
        |
        v
kernel hook: eBPF / NFQUEUE / nftables
        |
        v
xegressd enriches:
  process, binary hash, package owner, parent tree, uid, cgroup,
  DNS/SNI/cert/ASN/country, vendor class, browser-origin if available
        |
        v
policy engine:
  signed per-binary policy + built-in vendor profile + trust score
        |
        v
verdict:
  allow | allow-once | prompt | verify | deny | quarantine/suspend
        |
        v
dashboard + forensic ledger + signed audit event
```

## Product Modes

### Observe

Default first-run mode. Records everything, blocks nothing.

Use this to build a baseline:

- per-binary destinations
- per-binary byte volumes
- usual countries and ASNs
- usual domains and SNI names
- update-service behavior
- browser behavior
- package manager behavior

### Learn / Prompt

Unknown traffic is surfaced to the user, but only when the decision matters.

Prompt examples:

- new binary attempts first outbound connection
- known binary contacts a first-seen destination class
- background process contacts a raw IP
- process attempts outbound after touching secrets
- large upload exceeds baseline
- destination has bad reputation or new-domain risk

### Locked

Default deny. Only signed allow policies and high-confidence built-in policies
pass. Unknowns are denied or prompted depending on user setting.

This is the mode for users who want "deny all, allow only important."

### Emergency Bypass

A local physical-user action must be able to temporarily relax enforcement if
the user locks themselves out. This should be audited, visible, and time
limited.

## Built-In Intelligence

The app should ship with built-in policy packs for common OS and desktop
traffic. These should be transparent and explainable, not invisible magic.

Examples:

- Ubuntu apt and unattended-upgrades
- Snap
- Flatpak
- systemd-resolved
- NetworkManager
- Firefox
- Chromium/Chrome
- Tor Browser
- SSH
- common VPN clients

### Ubuntu apt example

An automatic allow should require a chain of evidence:

- binary is `/usr/bin/apt`, `/usr/bin/apt-get`, `/usr/lib/apt/...`, or the
  expected updater process
- binary hash belongs to an installed Debian package
- package owner is from the distro package database
- parent process is expected: terminal, updater UI, systemd timer, or dpkg
  workflow
- destination DNS/SNI matches Ubuntu or configured mirror profile
- certificate validates and name matches the requested host
- ASN/CDN/vendor classification is consistent with Ubuntu mirror behavior
- connection timing occurs inside a package-manager window
- traffic shape matches repository fetch behavior

If the app auto-allows it, it should still show:

- why it was allowed
- which policy matched
- destination domain/IP/ASN/cert
- whether this was a first-seen mirror

## Dashboard Requirements

The desktop UI should prioritize fast understanding over raw packet lists.

Required views:

- live app list with current connections
- per-app bandwidth graph
- per-destination graph
- app-to-domain Sankey view
- country / ASN / vendor breakdown
- blocked and prompted events
- "why allowed" explanation
- "why denied" explanation
- policy learning page
- lockdown status
- remote-control/backdoor suspicion page
- process investigation page with parent tree and recent activity

Bandwidth charts should break down by:

- app
- binary hash
- domain
- destination class
- ASN
- country
- protocol
- verdict
- foreground vs background

## Security and Tamper Resistance

For meaningful protection on a clean host:

- run `xegressd` as root with a hardened systemd service
- lock policy directory ownership and permissions
- sign policies with an operator/user key
- protect service units and binary paths
- use AppArmor profile for the daemon
- use Secure Boot / measured boot guidance where possible
- expose only a local Unix socket with peer credential checks
- separate root enforcement daemon from unprivileged UI
- audit every policy change and every bypass
- keep an emergency recovery path that is explicit and visible

## What Cannot Be Promised

Do not market this as absolute protection.

The product cannot guarantee:

- protection after root or kernel compromise
- perfect user-intent inference
- full website-origin attribution without browser extension support
- visibility into all encrypted DNS/SNI futures
- knowing HTTPS request bodies without MITM, which should not be shipped
- zero false positives in default-deny mode

The correct promise is:

"On a clean Linux desktop, this app gives the user strong, explainable,
kernel-backed control over which local apps can talk outbound, with learning,
policy signing, rich attribution, and security-focused anomaly detection."

## Roadmap

### Phase 0: Scope split

- Keep xhelix as EDR/security foundation.
- Create `xegressd` and `xegress` as separate product binaries.
- Reuse existing packages rather than duplicating detection code.

### Phase 1: Minimal enforceable desktop firewall

- enforce per-binary `deny_default` policies
- use NFQUEUE for outbound TCP SYN decisions
- support observe / soft / hard modes
- expose local API for decisions and status
- show basic UI: apps, destinations, allowed, denied

### Phase 2: Learning workflow

- record per-binary flows through `egressledger`
- propose policies from observed traffic
- sign and install policies
- add one-click "lock this app"
- add emergency bypass

### Phase 3: Built-in policy packs

- Ubuntu apt
- Snap / Flatpak
- DNS resolver
- browsers
- SSH
- VPN clients
- common desktop services

### Phase 4: Intelligence layer

- vendor verification
- ASN and certificate validation
- package-owner validation
- destination class scoring
- first-seen domain/IP/ASN scoring
- reputation providers
- update-window recognition

### Phase 5: Browser-origin telemetry

- browser extension
- native messaging bridge
- tab/request attribution
- website-origin vs app-origin split
- tracker/ad/security breakdown

### Phase 6: Product-grade dashboard

- smooth charts
- Sankey flows
- per-app timeline
- country/ASN/vendor breakdowns
- policy explainers
- alert investigation
- guided lockdown wizard

### Phase 7: Hardening and packaging

- Debian package
- systemd hardening
- AppArmor profile
- policy signing UX
- tamper detection
- install/uninstall safety
- upgrade safety

## Engineering Difficulty

Rough assessment:

- MVP observe + UI: moderate
- per-binary default-deny enforcement: hard but feasible
- good learning and policy proposal: moderate to hard
- reliable browser-origin attribution: hard
- low-noise automatic vendor allow: hard
- polished end-user UX: hard
- strong tamper resistance: hard

The foundation here is strong enough to start. The important design decision is
to build a dedicated desktop egress product on top of xhelix internals, not to
overload the current xhelix daemon with desktop-product responsibilities.
