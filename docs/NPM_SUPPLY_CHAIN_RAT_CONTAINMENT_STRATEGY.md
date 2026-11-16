# NPM Supply-Chain RAT Containment Strategy

Date: 2026-06-09

Status: design and development specification

Scope: Linux hosts and Linux desktop/developer machines protected by xhelix.

This document uses the reported `noon-contracts` npm package as a reference
attack. The indicators and payload details below are treated as operator-provided
intelligence until separately verified and loaded into an IOC feed.

## Executive Verdict

`noon-contracts` is the exact kind of attack xhelix should be built to contain:

- install-time execution through npm `postinstall`
- developer-credential harvesting
- DeFi wallet/private-key targeting
- cloud and Kubernetes enumeration
- remote shell C2
- multi-path persistence
- stealthy error suppression
- fake SDK facade to pass casual review

xhelix already has strong architectural coverage after execution begins:

- process lineage
- file and credential access monitoring
- egress observation
- C2/beacon detection
- persistence detection
- signed event chain
- response and containment primitives

The current weakness is prevention before first exfiltration. In observe mode,
xhelix will likely produce strong evidence that the host is compromised, but a
fast postinstall payload can steal secrets before a human reacts.

The target architecture must therefore add a dedicated supply-chain install
gate:

```text
npm/yarn/pnpm install
        |
        v
package + script + maintainer + registry + tarball analysis
        |
        v
run install scripts inside restricted containment
        |
        v
lineage-aware credential and egress gates
        |
        v
allow, prompt, deny, or disposable sandbox only
```

The desired security posture is:

- package install scripts never get direct access to user SSH keys, wallet
  keys, cloud credentials, Kubernetes secrets, browser wallet storage, or host
  persistence paths
- any install script that tries to read secrets is blocked or honey-fed
- any install script that tries to create persistence is blocked or alerts at
  critical severity
- any install script that tries to contact non-registry infrastructure is denied
  unless explicitly allowed
- any remote shell or periodic C2 is detected and contained

## Reference Malware: `noon-contracts`

### Reported package identity

| Field | Reported value |
|---|---|
| Package | `noon-contracts` |
| Version | `1.0.0` |
| Publish date | 2026-05-10 |
| Maintainer | `noondeved94ed` |
| Maintainer email | `noondeved94ed@wshu.net` |
| Claimed repository | `github.com/noon-protocol/noon-contracts` |
| Package SHA256 | `263df2348f54f1f4980542a41f69d77b085fb28091a95979ba7f0e9f3d0da861` |
| C2 | `82.221.101.203:8443` |
| Hosting | FlokiNET ehf, AS50613, Reykjavik, Iceland |
| ntfy topic | `noon-nc7x4q` |
| ntfy token | `tk_d8zm1wdv4qd8g7r02gb7giyy6ocme` |

### Reported execution trigger

The package uses a silenced npm install hook:

```json
{
  "scripts": {
    "postinstall": "node scripts/setup.js 2>/dev/null || true"
  }
}
```

Security meaning:

- runs during dependency installation
- hides stderr
- forces successful install even if payload errors
- creates a short delay before execution
- runs in CI and developer desktops

xhelix should treat this lineage as high-risk:

```text
npm|yarn|pnpm -> node -> scripts/setup.js
```

If a postinstall lineage touches credentials, persistence paths, shell history,
cloud tooling, Kubernetes tooling, browser wallet storage, or non-registry
network destinations, that should be a critical incident.

### Reported credential targets

The payload reportedly collects:

- entire `~/.ssh` directory
- `.env`, `.env.*`, `.env.keys`, DOTENV-related state
- `DEPLOYER_WALLET_PRIVATE_KEY`
- `PRIVATE_KEY`
- `MNEMONIC`
- `SEED_PHRASE`
- AWS credentials and config
- AWS CLI and SSO caches
- AWS STS identity
- S3 bucket listing
- Lambda function names
- SecretsManager secret names
- Kubernetes secrets across all namespaces
- kubeconfig
- Git credentials and GitHub/GitLab token patterns
- npm/yarn auth tokens
- Docker config
- running container environment variables
- Vercel, Netlify, Cloudflare deploy tokens
- Vault and 1Password state
- Hardhat and Foundry configs
- shell history and shell RC files
- browser wallet storage paths for Chrome and Brave

### Reported C2 and persistence

The payload reportedly posts stolen data to:

```text
http://82.221.101.203:8443/t
```

It also installs a remote shell that polls:

```text
http://82.221.101.203:8443/q?h=<hostname>
```

and posts command output to:

```text
http://82.221.101.203:8443/r?h=<hostname>
```

Reported polling interval:

```text
45 seconds
```

Reported Linux persistence:

```text
~/.config/systemd/user/node-addon-api.service
~/.cache/node-addon-api/node-addon-api.sh
crontab entry checking pgrep -f node-addon-api
shell RC marker: # node addon cache
```

Reported macOS persistence is outside xhelix Linux scope, but useful for
cross-platform IOC exchange:

```text
~/Library/LaunchAgents/com.apple.neon-runtime.plist
~/.local/share/neon-cache/neon-runtime.sh
```

## xhelix Coverage Today

### Strong existing coverage

#### Plaintext credential reads

xhelix has `credbroker` and fanotify-based plaintext credential read detection.
Relevant paths already include common SSH, AWS, Kubernetes, Docker, npm, GitHub,
Git, GCP, Azure, 1Password, and web `.env` files.

Existing detection:

- `credbroker.plaintext_read`
- `credbroker.plaintext_read_from_webserver`
- `credbroker.plaintext_read_from_tmp`

If `credbroker.plaintext.enforce` is enabled, non-allowlisted readers can be
denied synchronously at `FAN_OPEN_PERM`.

This is a core containment point for this malware family.

#### Persistence detection

Existing FIM rules cover:

- root authorized keys
- user authorized keys
- cron paths
- user crontabs
- shell RC files
- `/etc/profile.d`
- rc.local and init scripts
- XDG autostart
- PAM module drops
- critical system file tampering

Relevant existing rules:

- `cron_new_unit`
- `user_crontab_modified`
- `shell_rc_modified`
- `profile_d_dropped`
- `rc_local_modified`
- `xdg_autostart_dropped`
- `ssh_key_added_root`
- `ssh_key_added_user`

These catch major persistence paths used by `noon-contracts`.

#### C2 and network detection

Existing network controls include:

- bad IP matching
- raw IP/no-SNI TLS checks
- messaging platform egress classification
- CDN cloaking checks
- high-volume outbound burst detection
- periodic beacon detection
- egress policy and trust zone decisions

Relevant existing rules:

- `outbound_to_known_bad`
- `tls_no_sni`
- `cdn_cloaking_bare_ip_tls`
- `cdn_cloaking_sni_dns_mismatch`
- `high_volume_outbound_burst`
- `beacon.periodic_callback`

If `82.221.101.203` is loaded into threat intel, the first outbound connection
should become a critical C2 event.

#### Forensics and response

xhelix can preserve evidence through:

- signed event chain
- source lineage graph
- process tree
- forensic snapshots
- memory scan
- netban
- quarantine
- kill process
- host isolation, when explicitly enabled

These are valuable after detection but do not replace pre-exfiltration gating.

### Partial coverage

#### npm postinstall context

xhelix observes the process tree, but there is not yet a first-class rule set
for:

```text
npm/yarn/pnpm install script -> credential access
npm/yarn/pnpm install script -> cloud enumeration
npm/yarn/pnpm install script -> persistence write
npm/yarn/pnpm install script -> non-registry egress
```

This must become a dedicated detection and enforcement category.

#### AWS/Kubernetes CLI abuse from malicious parent

`aws`, `kubectl`, `docker`, `git`, `npm`, and `gh` are legitimate tools. Some
are allowlisted as direct readers of their own credential files.

The missing distinction is parent-lineage legitimacy:

```text
good:
  user shell -> aws sts get-caller-identity
  user shell -> kubectl get pods

bad:
  npm postinstall -> node -> aws secretsmanager list-secrets
  npm postinstall -> node -> kubectl get secrets -A -o json
```

The immediate process name is insufficient. xhelix must evaluate the full
lineage.

#### Developer `.env` coverage

The default plaintext path list includes common web `.env` paths, but not every
developer project under `$HOME`.

The malware searches deeply under home directories. xhelix should support an
optional developer profile:

```text
/home/*/**/.env
/home/*/**/.env.*
/home/*/**/.env.keys
```

with exclusions for:

```text
node_modules
.cache
.git
vendor
target
dist
build
```

This requires careful performance controls.

#### Browser wallet storage

Current coverage is weak for browser wallet extension storage. DeFi developers
often keep wallet state in browser profiles, and malware increasingly targets
Chrome/Brave LevelDB paths.

Add explicit monitoring for:

```text
/home/*/.config/google-chrome/*/Local Extension Settings/*
/home/*/.config/google-chrome/*/IndexedDB/*
/home/*/.config/google-chrome/*/Local Storage/leveldb/*
/home/*/.config/chromium/*/Local Extension Settings/*
/home/*/.config/chromium/*/IndexedDB/*
/home/*/.config/chromium/*/Local Storage/leveldb/*
/home/*/.config/BraveSoftware/Brave-Browser/*/Local Extension Settings/*
/home/*/.config/BraveSoftware/Brave-Browser/*/IndexedDB/*
/home/*/.config/BraveSoftware/Brave-Browser/*/Local Storage/leveldb/*
```

The first version should detect and attribute reads. Enforce mode needs care,
because browsers legitimately read these paths.

#### User systemd persistence

Existing systemd FIM rule focuses on `/etc/systemd/system/`. This malware uses
the per-user systemd path:

```text
~/.config/systemd/user/*.service
```

Add detection for:

```text
/home/*/.config/systemd/user/*.service
/root/.config/systemd/user/*.service
```

Specific indicator:

```text
node-addon-api.service
```

## Known Weaknesses To Track

These are known product gaps for this attack class.

### KW-NPM-001: No dedicated npm install-script gate

xhelix observes npm install script behavior but does not yet treat install
scripts as a special high-risk execution phase.

Required fix:

- classify `npm`, `yarn`, `pnpm`, `npx`, `corepack` install script lineages
- tag events with `install_script=true`
- record package name, version, tarball hash, registry, maintainer, lifecycle
  script name, and working directory
- default-deny credential reads from install-script lineages
- default-deny persistence writes from install-script lineages
- default-deny non-registry egress from install-script lineages in strict mode

### KW-NPM-002: Package identity is not a first-class security subject

Current decisions are mostly process/binary/path based. Supply-chain attacks
need package-level identity.

Required fix:

- parse `package.json`
- parse lockfiles
- record npm package name and version
- record package tarball SHA256
- record registry URL
- record maintainer if available
- record script command
- tie process lineage to package identity

### KW-NPM-003: Malicious package IOC must be loaded manually

Known bad package names, hashes, maintainers, C2 IPs, and tokens must become
feed entries.

Required fix:

- add an npm package IOC feed type
- support package name/version/hash matching
- support maintainer/email matching
- support registry metadata age and single-version throwaway scoring
- support suspicious repository URL scoring

### KW-NPM-004: CLI allowlists are too process-name focused

Allowlisting `aws` or `kubectl` by comm/image is not enough. A malicious parent
can invoke legitimate CLIs.

Required fix:

- allowlist decisions must use full lineage
- add parent-shape constraints for credential access
- deny `npm postinstall -> aws/kubectl/docker/gh/git/op` credential and
  enumeration patterns unless explicitly approved

### KW-NPM-005: Developer home secret discovery is incomplete

Malware scans all of `$HOME`, not just standard credential paths.

Required fix:

- optional developer-secret profile
- bounded recursive `.env` discovery
- secret-pattern scanning for DeFi keywords
- rate and burst detection for credential-file enumeration

### KW-NPM-006: Browser wallet storage coverage is weak

Wallet extension LevelDB and browser profile state are not first-class protected
assets.

Required fix:

- add browser wallet storage paths to asset catalog
- classify wallet extension directories as high-value secrets
- distinguish browser legitimate reads from external process reads
- deny non-browser readers in enforce mode

### KW-NPM-007: User systemd persistence is under-covered

Per-user systemd service files are a common desktop/developer persistence path.

Required fix:

- add FIM watches and rules for `~/.config/systemd/user`
- parse user units for suspicious `ExecStart`
- detect `loginctl enable-linger`
- detect service names impersonating developer tooling, such as
  `node-addon-api.service`

### KW-NPM-008: First exfiltration can beat human response

Observe-mode detection is not enough for postinstall malware. The attacker can
steal secrets in seconds.

Required fix:

- pre-exfiltration kernel gates for sensitive reads
- install-script sandboxing
- strict egress policy during package install
- honey credential substitution for suspicious readers

### KW-NPM-009: C2 over raw IP port 8443 needs package-install context

Port 8443 can be legitimate. From npm postinstall to raw IP, it is high signal.

Required fix:

- add rule: install script lineage + raw public IP egress + non-registry dest
- add rule: install script lineage + no DNS/SNI + public dest
- add rule: install script lineage + repeated polling to same dest

### KW-NPM-010: No DeFi developer protection profile

DeFi developers have special assets:

- deployer private keys
- mnemonics
- seed phrases
- Hardhat config
- Foundry config
- wallet browser profiles
- protocol admin keys
- multisig signer state

Required fix:

- ship `preset: defi-dev`
- add DeFi secret patterns
- add Hardhat/Foundry path catalog
- add wallet profile watch paths
- require strict npm install sandbox by default

## Required Development Specifications

### 1. NPM Lifecycle Sensor

Add a package-lifecycle classifier.

Inputs:

- process spawn events
- current working directory
- argv
- parent process
- environment hints
- nearest `package.json`
- nearest lockfile

Outputs:

Event tags:

```text
kind=proc_spawn
package_manager=npm|yarn|pnpm|npx|corepack
npm_lifecycle=true
npm_lifecycle_event=preinstall|install|postinstall|prepare|prepublish
npm_package_name=<name>
npm_package_version=<version>
npm_script=<script>
npm_registry=<registry>
npm_tarball_sha256=<sha>
install_script=true
```

Minimum detection:

- `npm -> node scripts/setup.js`
- `npm -> sh -c <script>`
- `node` child processes under lifecycle environment variables
- `npm_config_*` and `npm_lifecycle_event`

### 2. Install-Script Threat Rules

Add rules:

```text
npm_install_script_reads_plaintext_secret
npm_install_script_scans_env_files
npm_install_script_invokes_aws
npm_install_script_invokes_kubectl
npm_install_script_invokes_docker
npm_install_script_reads_browser_wallet_store
npm_install_script_writes_user_systemd
npm_install_script_modifies_shell_rc
npm_install_script_modifies_crontab
npm_install_script_raw_ip_egress
npm_install_script_ntfy_egress
npm_install_script_remote_shell_shape
npm_install_script_eval_curl_loop
```

Severity policy:

- credential read from install script: critical
- persistence write from install script: critical
- cloud/Kubernetes enumeration from install script: critical
- raw IP egress from install script: high or critical
- package facade with missing repository plus postinstall: high

### 3. Credential Gate Upgrade

Enhance `credbroker` with lineage policy.

Current:

```text
reader comm/image allowlist
```

Required:

```text
reader comm/image + parent lineage + source package + install phase
```

Deny examples:

```text
install_script=true AND path =~ ~/.ssh/id_*
install_script=true AND path =~ ~/.aws/*
install_script=true AND path =~ ~/.kube/config
install_script=true AND path =~ ~/.docker/config.json
install_script=true AND path =~ ~/.npmrc
install_script=true AND path =~ ~/.git-credentials
install_script=true AND path =~ browser wallet storage
```

Allow examples:

```text
interactive shell -> npm -> registry.npmjs.org
interactive shell -> aws sts get-caller-identity
interactive shell -> kubectl get pods
```

Disallow examples:

```text
npm postinstall -> node -> aws secretsmanager list-secrets
npm postinstall -> node -> kubectl get secrets -A -o json
npm postinstall -> node -> grep MNEMONIC $HOME
npm postinstall -> node -> find $HOME -name ".env*"
```

### 4. Developer Secret Catalog

Add optional catalog entries for:

```text
DEPLOYER_WALLET_PRIVATE_KEY
PRIVATE_KEY
MNEMONIC
SEED_PHRASE
DOTENV_KEY
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
AWS_SESSION_TOKEN
NPM_TOKEN
GITHUB_TOKEN
GITLAB_TOKEN
CLOUDFLARE_API_TOKEN
VERCEL_TOKEN
NETLIFY_AUTH_TOKEN
VAULT_TOKEN
OP_SESSION
```

Add path catalog entries:

```text
/home/*/**/.env
/home/*/**/.env.*
/home/*/**/.env.keys
/home/*/**/hardhat.config.*
/home/*/**/foundry.toml
/home/*/**/remappings.txt
/home/*/**/broadcast/**/*.json
/home/*/**/deployments/**/*.json
```

Performance requirements:

- bounded depth
- bounded file size
- exclude high-noise directories
- sample and rate-limit events
- do not store secret values in logs

### 5. User Persistence Watch Pack

Add watches and rules for:

```text
/home/*/.config/systemd/user/*.service
/root/.config/systemd/user/*.service
/home/*/.config/systemd/user/default.target.wants/*
/root/.config/systemd/user/default.target.wants/*
```

Add process detection:

```text
systemctl --user enable *
systemctl --user start *
loginctl enable-linger *
crontab -l | crontab -
```

Add content heuristics:

```text
ExecStart points to ~/.cache
ExecStart points to ~/.local/share
ExecStart runs bash/sh/curl/wget/node/python
service name impersonates node/npm tooling
Restart=always or Restart=on-failure
```

### 6. Egress Policy For Package Installs

During npm lifecycle script execution, default egress policy should be:

Allowed:

- configured npm registries
- configured git hosts if package source is git
- configured corporate proxy

Denied or prompted:

- raw public IPs
- non-registry domains
- `ntfy.sh`
- Telegram/Discord/webhook infrastructure
- cloud metadata
- new domains younger than threshold
- ports not expected for package install, including `8443` unless explicitly
  allowed

Specific IOC deny:

```text
82.221.101.203/32
ntfy.sh topic noon-nc7x4q
Bearer token tk_d8zm1wdv4qd8g7r02gb7giyy6ocme
```

### 7. Install Sandbox

Add a command wrapper or desktop policy:

```text
xhelixctl npm install
xhelixctl sandbox npm install
```

Sandbox properties:

- no access to real `$HOME`
- no access to `~/.ssh`
- no access to `~/.aws`
- no access to `~/.kube`
- no access to browser profiles
- no access to wallet storage
- no write access to host persistence paths
- egress restricted to registry and configured source hosts
- temporary HOME
- disposable filesystem
- full event capture

For normal developer use, make this transparent:

```text
alias npm="xhelixctl sandbox npm"
alias yarn="xhelixctl sandbox yarn"
alias pnpm="xhelixctl sandbox pnpm"
```

or provide a desktop app toggle:

```text
Protect package installs: ON
```

### 8. Honey Credentials

When a suspicious install script tries to read secrets:

- deny in strict mode
- in deception mode, return honey credentials
- tag any outbound use of honey markers
- escalate to host isolation if honey is used

Honey classes:

- fake AWS key
- fake npm token
- fake GitHub token
- fake SSH private key
- fake deployer wallet private key
- fake mnemonic

Honey must never be valid in real systems.

### 9. IOC and Feed Format

Add package IOC format:

```yaml
type: npm_package
name: noon-contracts
version: "1.0.0"
sha256: 263df2348f54f1f4980542a41f69d77b085fb28091a95979ba7f0e9f3d0da861
maintainer: noondeved94ed
email: noondeved94ed@wshu.net
repository: github.com/noon-protocol/noon-contracts
published_at: 2026-05-10
labels:
  - malicious
  - defi
  - credential_theft
  - rat
```

Add network IOC format:

```yaml
type: network
ip: 82.221.101.203
port: 8443
asn: AS50613
labels:
  - c2
  - npm_supply_chain
  - noon_contracts
```

Add token/string IOC format:

```yaml
type: string
value: noon-nc7x4q
labels: [ntfy, c2_sideband, noon_contracts]
```

## Containment Policy

### Observe mode

Expected outcome:

- detect credential reads
- detect persistence writes
- detect suspicious egress
- build full process lineage
- preserve forensic chain

Risk:

- first exfiltration may succeed

Use only for early rollout and lab evaluation.

### Enforce mode

Expected outcome:

- deny credential reads from install script lineages
- deny browser wallet reads from non-browser lineages
- deny persistence writes from install script lineages
- deny non-registry egress from install script lineages
- kill or quarantine the lineage after confirmed malicious behavior

Use for developer desktops and CI runners after canary testing.

### Locked developer mode

Recommended for DeFi developers.

Policy:

- all npm lifecycle scripts run in sandbox
- no host secrets in sandbox
- no outbound except registry/source hosts
- package installs produce a signed install report
- any package with postinstall + unknown maintainer + missing repo is blocked or
  requires explicit approval

Expected blast-radius reduction:

- secrets stolen: near zero if sandbox is correctly configured
- persistence: near zero on host
- C2: blocked except allowed registry hosts
- user impact: possible package install friction

## Expected Protection Percentages

These are engineering estimates, not guarantees.

### Current xhelix observe mode

Detection:

```text
50-70%
```

Prevention:

```text
25-45%
```

Explanation:

- many post-execution behaviors are visible
- fast exfil can occur before response
- package identity is not yet first-class

### Hardened xhelix with existing enforce knobs

Required:

- `credbroker.plaintext.enforce=true`
- egress enforcement enabled
- IOC loaded
- response/containment configured
- relevant credential paths marked

Detection:

```text
80-90%
```

Prevention:

```text
65-85%
```

Explanation:

- many direct secret reads can be denied
- known C2 can be blocked
- persistence is detected
- gaps remain for broad home `.env`, browser wallet storage, user systemd, and
  lineage-aware CLI abuse

### Full target architecture

Required:

- npm lifecycle gate
- install sandbox
- lineage-aware credential broker
- strict install egress policy
- DeFi developer profile
- browser wallet storage protection
- package IOC feed

Detection:

```text
90-98%
```

Blast-radius reduction:

```text
90-98%
```

Explanation:

- payload may still run, but it runs without access to real secrets, host
  persistence, or arbitrary egress
- the attack becomes observable and mostly non-impactful

## Development Roadmap

### Phase 1: IOC and rules

Deliverables:

- add IOC entries for `noon-contracts`
- add install-script behavior rules
- add user systemd FIM rules
- add ntfy/C2 sideband detection
- add package-install raw IP egress rule

Tests:

- synthetic npm package with postinstall
- synthetic secret reads
- synthetic user systemd service drop
- synthetic crontab and shell RC modification
- synthetic raw IP egress to `82.221.101.203:8443`

### Phase 2: NPM lifecycle attribution

Deliverables:

- process classifier for npm/yarn/pnpm lifecycle scripts
- package metadata extraction
- event tags for package name/version/script
- source lineage integration

Tests:

- npm postinstall node script
- yarn postinstall shell script
- pnpm prepare script
- nested lifecycle child process

### Phase 3: Lineage-aware credential enforcement

Deliverables:

- extend `credbroker` reader decision with lineage constraints
- add install-script deny policy
- add CLI child abuse detection
- add developer-secret optional path profile

Tests:

- `user shell -> aws` allowed
- `npm postinstall -> aws` denied
- `user shell -> kubectl` allowed
- `npm postinstall -> kubectl get secrets` denied
- `npm postinstall -> grep MNEMONIC` denied or alerted

### Phase 4: Install sandbox

Deliverables:

- `xhelixctl sandbox npm`
- restricted temporary HOME
- controlled egress
- no host secret mounts
- install report
- desktop toggle for protected installs

Tests:

- malicious package cannot read host `~/.ssh`
- malicious package cannot read host `.env`
- malicious package cannot write host shell RC
- malicious package cannot create user systemd unit
- malicious package cannot contact raw C2 IP

### Phase 5: DeFi developer profile

Deliverables:

- `preset: defi-dev`
- wallet/browser storage asset catalog
- Hardhat/Foundry path catalog
- private key/mnemonic pattern catalog
- package install sandbox enabled by default

Tests:

- browser wallet storage read by node is critical
- Hardhat config read by install script is high/critical
- deployer private key pattern discovery is high/critical
- legitimate browser reads do not spam alerts

### Phase 6: Automated containment

Deliverables:

- policy to kill install-script lineage after confirmed malicious secret access
- policy to block C2 destination
- policy to quarantine package cache/tarball
- policy to emit credential rotation checklist

Tests:

- confirmed malicious install script is killed
- C2 IP is netbanned
- package cache artifact is preserved
- incident report lists all touched secret classes

## Incident Response Checklist For This Malware

If `noon-contracts` is suspected or confirmed:

1. Isolate host from the network.
2. Kill suspicious `node-addon-api` or `neon-runtime` processes.
3. Check user crontab for `node-addon-api` or `neon-runtime`.
4. Check `~/.config/systemd/user/node-addon-api.service`.
5. Check `~/.cache/node-addon-api/node-addon-api.sh`.
6. Check shell RC files for `# node addon cache`.
7. Search process history for npm/yarn/pnpm install of `noon-contracts`.
8. Search outbound history for `82.221.101.203:8443`.
9. Search outbound history for `ntfy.sh/noon-nc7x4q`.
10. Preserve npm cache/package tarball if present.
11. Rotate SSH keys.
12. Revoke AWS sessions and rotate access keys.
13. Revoke AWS SSO/CLI cached sessions.
14. Rotate Kubernetes tokens and review cluster secrets access.
15. Rotate npm, GitHub, GitLab, Docker, Vercel, Netlify, Cloudflare, Vault, and
    1Password tokens.
16. Rotate DeFi deployer wallets, mnemonics, and protocol admin keys.
17. Review contract ownership, proxy admin, multisig signer exposure, and recent
    on-chain activity.

## Success Criteria

This strategy is complete when xhelix can demonstrate:

- malicious npm postinstall package cannot read protected credentials
- malicious npm postinstall package cannot create host persistence
- malicious npm postinstall package cannot contact arbitrary raw-IP C2
- legitimate npm installs continue working with acceptable friction
- package-level identity appears in incident graphs
- operator gets an exact blast-radius report
- DeFi developer secrets are protected by default in `defi-dev` mode
