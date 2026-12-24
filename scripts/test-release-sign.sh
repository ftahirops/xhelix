#!/bin/bash
# Self-test of release-artifacts / sign-release / verify-release with a
# THROWAWAY key in a temp dir (deleted-by-OS temp, never inside the repo).
#   scripts/test-release-sign.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
fail() { echo "FAIL: $*" >&2; exit 1; }

CGO_ENABLED=0 go build -o "$tmp/xhelix-verify" "$root/cmd/xhelix-verify"
mkdir -p "$tmp/dist"
echo "fake deb payload" > "$tmp/dist/xhelix_test_amd64.deb"
"$root/scripts/release-artifacts.sh" 0.0.0-test deadbeef "$tmp/dist" "$tmp/xhelix-verify" >/dev/null
grep -q CycloneDX "$tmp/dist/sbom.cdx.json" || fail "sbom missing"

openssl genpkey -algorithm ed25519 -out "$tmp/k.pem" 2>/dev/null
openssl pkey -in "$tmp/k.pem" -pubout -out "$tmp/p.pem"
"$root/scripts/sign-release.sh" "$tmp/k.pem" "$tmp/dist/SHA256SUMS" >/dev/null

"$root/scripts/verify-release.sh" "$tmp/p.pem" "$tmp/dist" >/dev/null || fail "good release did not verify"
echo "ok: good release verifies"

# Tampered artifact.
cp -r "$tmp/dist" "$tmp/d2"
echo x >> "$tmp/d2/xhelix_test_amd64.deb"
if "$root/scripts/verify-release.sh" "$tmp/p.pem" "$tmp/d2" >/dev/null 2>&1; then fail "tampered file verified"; fi
echo "ok: tampered file rejected"

# Tampered SHA256SUMS (signature no longer matches).
cp -r "$tmp/dist" "$tmp/d3"
echo "0000  evil" >> "$tmp/d3/SHA256SUMS"
if "$root/scripts/verify-release.sh" "$tmp/p.pem" "$tmp/d3" >/dev/null 2>&1; then fail "tampered sums verified"; fi
echo "ok: tampered SHA256SUMS rejected"

# Tampered signature.
cp -r "$tmp/dist" "$tmp/d4"
printf '\x00' | dd of="$tmp/d4/SHA256SUMS.sig" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
if "$root/scripts/verify-release.sh" "$tmp/p.pem" "$tmp/d4" >/dev/null 2>&1; then fail "tampered signature verified"; fi
echo "ok: tampered signature rejected"

# Wrong key.
openssl genpkey -algorithm ed25519 -out "$tmp/k2.pem" 2>/dev/null
openssl pkey -in "$tmp/k2.pem" -pubout -out "$tmp/p2.pem"
if "$root/scripts/verify-release.sh" "$tmp/p2.pem" "$tmp/dist" >/dev/null 2>&1; then fail "wrong key verified"; fi
echo "ok: wrong key rejected"
echo "PASS (temp dir: $tmp)"
