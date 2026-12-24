#!/bin/bash
# Sign SHA256SUMS with an Ed25519 key the OPERATOR supplies. Writes
# SHA256SUMS.sig next to it (raw 64-byte signature). Generates and stores no keys.
#
#   scripts/sign-release.sh PRIVATE_KEY.pem [SHA256SUMS]
#
# Operator key creation (kept offline, outside this repo):
#   openssl genpkey -algorithm ed25519 -out release.key.pem
#   openssl pkey -in release.key.pem -pubout -out release.pub.pem   # publish this
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 PRIVATE_KEY.pem [SHA256SUMS]" >&2; exit 2; }
key="$1"; sums="${2:-dist/SHA256SUMS}"
[ -f "$key" ]  || { echo "sign-release: no private key at $key" >&2; exit 1; }
[ -f "$sums" ] || { echo "sign-release: no checksum file at $sums" >&2; exit 1; }

openssl pkeyutl -sign -rawin -inkey "$key" -in "$sums" -out "$sums.sig"
echo "sign-release: wrote $sums.sig"
