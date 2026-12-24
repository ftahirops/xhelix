VERSION ?= 0.0.2
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS := -s -w \
	-X github.com/xhelix/xhelix/pkg/version.Version=$(VERSION) \
	-X github.com/xhelix/xhelix/pkg/version.Commit=$(COMMIT)

BIN := xhelix
CTL := xhelixctl
VFY := xhelix-verify
HSH := xhelix-honeysh
SNK := xhelix-sinkhole
DNS := xhelix-dnspoison
WD  := xhelix-watchdog
RPL := xhelix-replay
DIST := dist
CLANG ?= clang
BPF_CPPFLAGS ?=
PACKAGE_MODE ?= full
RELEASE = python3 scripts/release.py
RELEASE_FLAGS = --version '$(VERSION)' --commit '$(COMMIT)'
BINARIES := xhelix xhelixctl xhelix-verify xhelix-launch-helper xhelix-honeysh xhelix-sinkhole xhelix-dnspoison xhelix-watchdog xhelix-replay xhub mynetgate xhelix-bridge xhelix-graph-server

.PHONY: all build test vet clean tidy deb rpm static-check race docs-pdf ebpf vmlinux rules-lint sbom checksums verify-checksums govulncheck modverify supplychain corpus corpus-mega corpus-check xhelix-replay

all: build

# Generate vmlinux.h from the running kernel's BTF.
# Re-run on the target host after kernel upgrades.
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c \
	  > sensors/ebpf/progs/headers/vmlinux.h
	@echo "vmlinux.h: $$(wc -l < sensors/ebpf/progs/headers/vmlinux.h) lines"

# Freshly compile the sensor, LSM, native task-probe and egressguard objects under $(DIST)/bpf. Requires clang's
# BPF backend and libbpf headers; CLANG and BPF_CPPFLAGS may point at a local toolchain.
ebpf:
	BPF_CPPFLAGS='$(BPF_CPPFLAGS)' $(RELEASE) bpf --clang '$(CLANG)' --output '$(DIST)/bpf'

# Compile the Phase I BPF-LSM program. Separate object so kernels
# without BPF-LSM (or in dry-run / load-only mode) can use the main
# xhelix-progs.o without pulling in LSM bindings.
# Output: $(DIST)/bpf/xhelix-lsm.o
# Deploy path: /usr/lib/xhelix/xhelix-lsm.o
ebpf-lsm: ebpf

build:
	$(RELEASE) build --output . $(RELEASE_FLAGS)

xhelix-replay:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(RPL) ./cmd/xhelix-replay

race:
	go test -race -count=1 ./...

static-check: build
	$(RELEASE) static --output .

test:
	go test -race -count=1 ./...

# rules-lint compiles every shipped CEL rule. Catches bugs like
# `has(map[k])` that the engine accepts at parse time but rejects
# at compile time. Wired into deb so bad rules never ship.
rules-lint: build
	$(RELEASE) lint --output .

vet:
	go vet ./...

# --- Phase G.6: supply-chain hygiene ---
# Verify module hashes match go.sum (catches tampered cached modules).
modverify:
	go mod verify

# Govulncheck — known CVEs in our dependency tree. Soft-fail if tool
# missing so a clean clone still builds; CI installs it explicitly.
govulncheck:
	@if command -v govulncheck >/dev/null 2>&1; then \
	  govulncheck ./...; \
	else \
	  echo "govulncheck not installed; skipping (install: go install golang.org/x/vuln/cmd/govulncheck@latest)"; \
	fi

# Emit a Go-module dependency manifest. CycloneDX-grade SBOMs come
# from cyclonedx-gomod; this in-tree target just captures the module
# graph + versions so a release ships a deterministic record even
# without an external SBOM tool installed.
sbom:
	@mkdir -p $(DIST)
	@go list -m -json all > $(DIST)/sbom-modules.json
	@go version > $(DIST)/sbom-build.txt
	@echo "build_flags=-trimpath CGO_ENABLED=0" >> $(DIST)/sbom-build.txt
	@echo "commit=$(COMMIT)" >> $(DIST)/sbom-build.txt
	@echo "version=$(VERSION)" >> $(DIST)/sbom-build.txt
	@echo "sbom: wrote $(DIST)/sbom-modules.json + $(DIST)/sbom-build.txt"

# SHA-256 manifest of shipped binaries. Operators verify post-install.
checksums: build
	@mkdir -p $(DIST)
	@sha256sum $(BINARIES) > $(DIST)/SHA256SUMS
	@echo "checksums: wrote $(DIST)/SHA256SUMS"
	@cat $(DIST)/SHA256SUMS

verify-checksums:
	@test -f $(DIST)/SHA256SUMS || (echo "no $(DIST)/SHA256SUMS — run 'make checksums'"; exit 1)
	sha256sum -c $(DIST)/SHA256SUMS

# dist/SHA256SUMS (packages + SBOM) and dist/sbom.cdx.json (CycloneDX, from
# `go version -m` of the built binaries). Run after `make deb`. Sign with
# scripts/sign-release.sh using an operator-supplied key; verify with
# scripts/verify-release.sh.
.PHONY: release-artifacts
release-artifacts: build
	scripts/release-artifacts.sh '$(VERSION)' '$(COMMIT)' '$(DIST)' $(BINARIES)

# One-shot supply-chain gate: module integrity + vuln scan + SBOM +
# checksums. Wire into release flows.
supplychain: modverify govulncheck sbom checksums
	@echo "supplychain: all gates green"

# --- T13: live-fire attack-simulation harness ---
# Two-tier corpus: `corpus` runs the curated single-host harness
# (~12 stages, ~30s); `corpus-mega` invokes the broader battery
# (~70 scenarios, several minutes). BOTH require:
#   * root (uid 0)         — for credential seeding + namespace ops
#   * a running xhelix     — to actually see detection
#   * /var/log/xhelix      — to read alerts.jsonl
# `corpus-check` validates the preconditions without running anything.

corpus-check:
	@if [ "$$(id -u)" -ne 0 ]; then \
	  echo "corpus: requires sudo (id=$$(id -u))"; exit 2; \
	fi
	@if ! systemctl is-active --quiet xhelix; then \
	  echo "corpus: xhelix service not active — start it first"; exit 2; \
	fi
	@if [ ! -d /var/log/xhelix ]; then \
	  echo "corpus: /var/log/xhelix missing"; exit 2; \
	fi
	@echo "corpus: preconditions ok"

corpus: corpus-check
	@echo "corpus: invoking tests/attack-sim/run-all.sh"
	bash tests/attack-sim/run-all.sh

corpus-mega: corpus-check
	@if [ ! -f tests/attack-sim/comprehensive_2026-05-22/mega_battery.py ]; then \
	  echo "corpus-mega: harness missing"; exit 2; \
	fi
	@echo "corpus-mega: invoking comprehensive battery"
	cd tests/attack-sim/comprehensive_2026-05-22 && python3 mega_battery.py

tidy:
	go mod tidy

clean:
	rm -f $(BINARIES)
	rm -rf $(DIST)

deb:
	BPF_CPPFLAGS='$(BPF_CPPFLAGS)' $(RELEASE) deb --output '$(DIST)' --mode '$(PACKAGE_MODE)' --clang '$(CLANG)' $(RELEASE_FLAGS)

rpm:
	BPF_CPPFLAGS='$(BPF_CPPFLAGS)' $(RELEASE) rpm --output '$(DIST)' --mode '$(PACKAGE_MODE)' --clang '$(CLANG)' $(RELEASE_FLAGS)

.PHONY: packaging-test ebpf-lsm vm-egressguard-build vm-egressguard
packaging-test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p 'release_test.py' -v
	go test -count=1 ./scripts

# This compiles/stages a guest-only fixture, then loads/attaches the production
# egressguard ELF only inside the disposable KVM guest. Requires root controller
# access, /dev/kvm, the installed kernel image and an existing kvm group.
vm-egressguard-build: ebpf
	bash tests/vm/build_egressguard.sh

vm-egressguard: vm-egressguard-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --egressguard

# Caged-server reply regression (docs/NETWORK_ISOLATION_AUDIT_2026-11-29.md §9).
# Guest-only: production egressguard cage; caged server must reply, cage outbound denied.
.PHONY: vm-replyproto-build vm-replyproto
vm-replyproto-build: ebpf
	bash tests/vm/build_replyproto.sh

vm-replyproto: vm-replyproto-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --replyproto

# Phase L0 lineage regression (docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW_2026-11-29.md §9.2).
# Guest-only: production xhelix-progs.o; exec/fork lineage + accept attribution.
.PHONY: vm-lineage-build vm-lineage
vm-lineage-build: ebpf
	bash tests/vm/build_lineage.sh

vm-lineage: vm-lineage-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --lineage

# Phase L2.5 PID-attributed DNS capture regression (roadmap P2).
# Guest-only: production xhelix-progs.o with DNS capture on; local responder on
# 127.0.0.53:53 (UDP+TCP); attribution, spoof rejection, no packet loss.
.PHONY: vm-dnscapture-build vm-dnscapture
vm-dnscapture-build: ebpf
	bash tests/vm/build_dnscapture.sh

vm-dnscapture: vm-dnscapture-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --dnscapture

# Overload profiler: real daemon + eBPF + vps1-shaped load, CPU profile on serial.
# Measurement tool (always PASS if the capture worked), not a regression test.
.PHONY: vm-loadprof-build vm-loadprof
vm-loadprof-build: ebpf
	bash tests/vm/build_loadprof.sh

vm-loadprof: vm-loadprof-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --loadprof

# Workload-cage design proof (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md V1/V2/V5).
.PHONY: vm-cageslice-build vm-cageslice
vm-cageslice-build: ebpf
	bash tests/vm/build_cageslice.sh

vm-cageslice: vm-cageslice-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --cageslice

# Workload-cage design proof under a real systemd PID 1 (design P6 V3). The
# guest is built from the host's installed systemd; nothing on the host changes.
.PHONY: vm-cagesystemd-build vm-cagesystemd
vm-cagesystemd-build: ebpf
	bash tests/vm/build_cagesystemd.sh

vm-cagesystemd: vm-cagesystemd-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --cagesystemd

# Scoped collection proof (docs/SCOPED_LOSSLESS_TELEMETRY_PLAN_2026-12-01.md M1/P1).
.PHONY: vm-scope-build vm-scope
vm-scope-build: ebpf
	bash tests/vm/build_scope.sh

vm-scope: vm-scope-build
	PYTHONDONTWRITEBYTECODE=1 python3 tests/vm/run_preflight.py --scope

# Every kernel proof suite, one after another, stopping at the first failure.
# Each suite leaves a multi-GB rootfs and initramfs in /tmp/xhelix-native-vm;
# this target does NOT delete them (an uncleaned run once filled 28 GB of a
# shared disk), it reports how much space they use so the operator clears them.
VM_SUITES := vm-lineage vm-dnscapture vm-scope vm-egressguard vm-replyproto vm-cageslice vm-cagesystemd
.PHONY: vm-all
vm-all:
	@rc=0; for t in $(VM_SUITES); do \
	  echo "=== $$t"; $(MAKE) --no-print-directory $$t || { rc=$$?; echo "=== $$t FAILED"; break; }; \
	done; \
	echo "=== VM payloads left on disk (clear them when done):"; du -sh /tmp/xhelix-native-vm 2>/dev/null; exit $$rc

docs-pdf:
	@which pandoc >/dev/null 2>&1 || (echo "pandoc required for PDF generation"; exit 1)
	@which wkhtmltopdf >/dev/null 2>&1 || (echo "wkhtmltopdf required for PDF generation"; exit 1)
	@echo "Generating comprehensive documentation PDF..."
	@sed '/github.com\/xhelix\/xhelix\/actions\/workflows/d' README.md > /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/INSTALL.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/ARCHITECTURE.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/USAGE.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/FEATURES.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/CONFIG.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/RULES.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat docs/SECURITY.md >> /tmp/xhelix-docs.md
	@echo -e "\n---\n\n" >> /tmp/xhelix-docs.md
	@cat AGENTS.md >> /tmp/xhelix-docs.md
	@cat CHANGELOG.md >> /tmp/xhelix-docs.md
	@sed 's/^!\[.*\](.*)$$//g' /tmp/xhelix-docs.md > /tmp/xhelix-docs-clean.md
	@pandoc /tmp/xhelix-docs-clean.md \
	  --pdf-engine=wkhtmltopdf \
	  --metadata title="xhelix Documentation" \
	  --metadata author="xhelix authors" \
	  --metadata date="$(shell date +%Y-%m-%d)" \
	  -V margin-top=2cm \
	  -V margin-bottom=2cm \
	  -V margin-left=2cm \
	  -V margin-right=2cm \
	  -o $(DIST)/xhelix-documentation.pdf
	@echo "PDF generated: $(DIST)/xhelix-documentation.pdf"
